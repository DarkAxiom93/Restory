"""Pre/Post tool-use hook entry point for every supported coding agent.

Reads a single JSON hook payload from stdin, detects which agent emitted it,
normalizes it to restory's canonical shape, classifies it, records the event in
the session store, and writes back the decision object that *that* agent expects
on stdout. For Claude Code this is::

    danger  -> {"decision": "block",   "reason": <reason>}
    safe    -> {"decision": "approve"}

Other agents differ only in the decision object (e.g. Gemini omits the decision
for the safe case); the mapping lives entirely in :mod:`restory.adapters`, so
this entrypoint stays agent-agnostic.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import allowlist, store
from .adapters import (
    CANONICAL_MUTATING,
    agent_keys,
    all_adapters,
    detect_adapter,
    get_adapter,
)
from .classify import classify
from .config import find_repo_root

ALLOWLIST_TAG = "allowlisted-override"


def _read_payload(stream) -> dict:
    # Read bytes where possible: a Windows pipe decodes as cp1252 by default,
    # which would garble the BOM below and any non-ASCII text.
    buffer = getattr(stream, "buffer", None)
    data = buffer.read().decode("utf-8") if buffer else stream.read()
    if not data:
        return {}
    # Windows pipes (e.g. PowerShell) prepend a UTF-8 BOM; strip it and any
    # surrounding whitespace before parsing.
    data = data.lstrip("﻿").strip()
    if not data:
        return {}
    payload = json.loads(data)
    return payload if isinstance(payload, dict) else {}


def _command_string(payload: dict) -> str:
    """The exact command text the allowlist matches against.

    The allowlist is command-string based, so it only applies to Bash and
    PowerShell tool calls; file operations (Write/Edit) have no command to allowlist and always
    fall through to normal classification.
    """
    if payload.get("tool_name") not in ("Bash", "PowerShell"):
        return ""
    tool_input = payload.get("tool_input") or {}
    return str(tool_input.get("command", ""))


def _evaluate(adapter, raw_payload: dict):
    """Classify and record one tool call.

    Returns ``(payload, result, danger, display_reason)``.
    """
    # Translate the agent's payload to the canonical shape the core
    # (classify/store/snapshot) understands.
    payload = adapter.normalize(raw_payload)

    cwd = payload.get("cwd")
    repo_root = find_repo_root(Path(cwd)) if cwd else None

    result = classify(payload, repo_root=repo_root)

    # User allowlist carve-out: AFTER classification, BEFORE blocking, check
    # whether the user has explicitly, exactly allowlisted this command. If so,
    # approve it but keep a full audit trail (danger stays False since it ran,
    # the original tags are preserved, and an ``allowlisted-override`` tag is
    # added so the timeline/report shows an allowlisted command was let through).
    # The allowlist is read only from the user's own dir — never the repo — and
    # only an exact-command match flips the decision; everything else is
    # untouched and blocks exactly as before. Classification itself is never
    # weakened: we override the *decision*, not the *analysis*.
    tags = result.tags
    danger = result.danger
    reason = result.reason
    if danger:
        command = _command_string(payload)
        if command and allowlist.is_allowlisted(command):
            danger = False
            tags = [*result.tags, ALLOWLIST_TAG]
            reason = f"{ALLOWLIST_TAG}: user-approved, was [{result.reason}]"

    # Always record the event, even for safe calls. A store failure is only a
    # warning: it must not change the decision or skip the snapshot below. The
    # raw agent payload is kept verbatim for provenance; the recorded tool_name
    # is the canonical one.
    event_id = None
    try:
        event_id = store.append_event(
            tool_name=payload.get("tool_name", ""),
            tags=tags,
            danger=danger,
            reason=reason,
            raw=raw_payload,
            repo_root=repo_root,
        )
    except Exception as exc:
        print(f"restory: failed to record event: {exc}", file=sys.stderr)

    # On PostToolUse mutations, snapshot the work tree into the shadow repo
    # (only if watching has already created the shadow). Never break stdout.
    if payload.get("hook_event_name") == "PostToolUse" and payload.get(
        "tool_name"
    ) in CANONICAL_MUTATING:
        try:
            from . import snapshot

            shadow = snapshot.get_shadow(Path(cwd) if cwd else None)
            if shadow.exists():
                shadow.snapshot(event_id if event_id is not None else "unknown")
        except Exception as exc:  # pragma: no cover - defensive
            print(f"restory: snapshot failed: {exc}", file=sys.stderr)

    # Surface the severity in the block reason the agent shows the user, e.g.
    # ``[CRITICAL] mass-delete: ...``. The stored reason (above) stays clean so
    # the report/timeline can render severity in its own column. This operates on
    # the post-allowlist decision: an allowlisted override has danger=False here,
    # so it is approved and correctly carries no severity prefix. The block
    # decision itself still comes from ``danger`` (classification, then the
    # allowlist carve-out) — severity only decorates the displayed reason.
    display_reason = reason
    if danger and result.severity:
        display_reason = f"[{result.severity}] {reason}"

    return payload, result, danger, display_reason


def _render_error(agent: str | None, error: str) -> tuple[dict, int]:
    """The block decision and exit code for an internal error.

    The shape comes from the installed ``--agent``, never from the payload, which
    may be the very thing that failed to parse. With no known agent, emit every
    agent's block keys and exit 2, which Claude Code, Gemini CLI and Cursor all
    treat as a block.
    """
    if agent in agent_keys():
        return get_adapter(agent).render_decision(True, error), 0
    decision = {}
    for adapter in all_adapters():
        decision.update(adapter.render_decision(True, error))
    return decision, 2


def main(agent: str | None = None) -> int:
    # Fail closed: agents treat a crashed hook as non-blocking, so an error in
    # reading or classifying the payload must still produce a block decision.
    result = None
    code = 0
    try:
        raw_payload = _read_payload(sys.stdin)
        adapter = detect_adapter(raw_payload)
        payload, result, danger, display_reason = _evaluate(adapter, raw_payload)
        decision = adapter.render_decision(danger, display_reason)
    except Exception as exc:
        error = f"restory internal error: {type(exc).__name__}"
        print(f"restory: {error}: {exc}", file=sys.stderr)
        decision, code = _render_error(agent, error)

    sys.stdout.write(json.dumps(decision))
    sys.stdout.write("\n")
    sys.stdout.flush()

    # Optional, opt-in desktop notification on a BLOCK decision only. Fired
    # *after* the decision is flushed so it can never delay or corrupt the
    # stdout contract, and fully wrapped so a notifier failure can never crash
    # the hook. Approves are intentionally silent (would be spam).
    if result is not None and result.danger:
        try:
            from . import notify

            notify.notify_block(result, payload)
        except Exception as exc:  # pragma: no cover - defensive; must not break hook
            print(f"restory: notification failed: {exc}", file=sys.stderr)

    return code


if __name__ == "__main__":
    raise SystemExit(main())
