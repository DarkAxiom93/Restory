"""Tests for the restory hook entrypoint's severity-aware decisions."""

from __future__ import annotations

import io
import json
import time

import pytest
from typer.testing import CliRunner

from restory import adapters, allowlist, notify, snapshot, store
from restory import cli as cli_mod
from restory import classify as classify_mod
from restory import hook as hook_mod
from restory.cli import app
from restory.config import find_repo_root


def _isolate(monkeypatch, tmp_path):
    """Redirect the restory data dir to an isolated home for this test."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))


def _run_hook(monkeypatch, payload: dict, agent: str | None = None) -> dict:
    """Drive hook.main() with ``payload`` on stdin, return the decision dict."""
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    hook_mod.main(agent)
    lines = [ln for ln in out.getvalue().splitlines() if ln.strip()]
    return json.loads(lines[-1])


def test_critical_block_reason_names_the_severity(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "rm -rf ~"},
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
    }
    decision = _run_hook(monkeypatch, payload)
    assert decision["decision"] == "block"
    # Severity is surfaced in the block reason the agent shows the user.
    assert decision["reason"].startswith("[CRITICAL]")
    assert "mass-delete" in decision["reason"]


def test_block_level_reason_names_the_severity(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": str(tmp_path.parent / "evil.dll")},
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
    }
    decision = _run_hook(monkeypatch, payload)
    assert decision["decision"] == "block"
    assert decision["reason"].startswith("[BLOCK]")


def test_safe_call_approves_with_a_clean_reason(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "npm test"},
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
    }
    decision = _run_hook(monkeypatch, payload)
    assert decision["decision"] == "approve"
    assert "[" not in decision.get("reason", "")


def _powershell(command: str, cwd, event: str = "PreToolUse") -> dict:
    return {
        "tool_name": "PowerShell",
        "tool_input": {"command": command},
        "cwd": str(cwd),
        "hook_event_name": event,
    }


def test_powershell_payload_is_blocked(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    decision = _run_hook(monkeypatch, _powershell("git reset --hard", tmp_path))
    assert decision["decision"] == "block"


def test_powershell_command_can_be_allowlisted(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    allowlist.add("git reset --hard")
    decision = _run_hook(monkeypatch, _powershell("git reset --hard", tmp_path))
    assert decision["decision"] == "approve"


def test_powershell_post_tool_use_takes_a_snapshot(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    shadow, _ = snapshot.ensure_shadow(repo)
    assert shadow.git_dir.is_relative_to(tmp_path)

    (repo / "a.txt").write_text("two\n", encoding="utf-8")
    _run_hook(monkeypatch, _powershell("Set-Content a.txt two", repo, "PostToolUse"))

    # The hook already committed the change, so undo reverts it.
    assert any(c.path == "a.txt" for c in shadow.undo())
    assert (repo / "a.txt").read_text(encoding="utf-8") == "one\n"


def test_warn_downgrade_approves_but_records(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setitem(classify_mod._TAG_SEVERITY, "write-outside-repo", classify_mod.WARN)
    payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": str(tmp_path.parent / "note.txt")},
        "cwd": str(tmp_path),
        "hook_event_name": "PreToolUse",
    }
    decision = _run_hook(monkeypatch, payload)
    # WARN allows the call through...
    assert decision["decision"] == "approve"
    # ...but the event is still recorded, carrying its tag, so the timeline and
    # report surface it. Fetch is scoped to the same repo the hook resolved from
    # cwd (main's per-repo store scoping), matching how the hook recorded it.
    events = store.fetch_events(limit=10, repo_root=find_repo_root(tmp_path))
    assert events
    latest = events[0]
    assert latest["danger"] is False
    assert "write-outside-repo" in latest["tags"]


# --------------------------------------------------------------------------- #
# Fail closed: an error inside the hook must block, never allow
# --------------------------------------------------------------------------- #


def _bash(command: str, cwd) -> dict:
    return {
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(cwd),
        "hook_event_name": "PreToolUse",
    }


def _boom(*args, **kwargs):
    raise RuntimeError("boom")


INTERNAL_ERROR = "restory internal error: RuntimeError"


def test_unparseable_url_is_blocked_as_net_egress(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    decision = _run_hook(monkeypatch, _bash("curl http://[x", tmp_path))
    assert decision["decision"] == "block"
    assert "net-egress" in decision["reason"]


@pytest.mark.parametrize(
    "target, name",
    [
        (hook_mod, "_classify_within_budget"),
        (hook_mod, "find_repo_root"),
        (hook_mod, "detect_adapter"),
    ],
)
def test_internal_error_blocks(monkeypatch, tmp_path, target, name):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(target, name, _boom)
    decision = _run_hook(monkeypatch, _bash("npm test", tmp_path), "claude")
    assert decision == {"decision": "block", "reason": INTERNAL_ERROR}


def test_allowlist_error_blocks(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(allowlist, "is_allowlisted", _boom)
    decision = _run_hook(monkeypatch, _bash("git reset --hard", tmp_path), "claude")
    assert decision == {"decision": "block", "reason": INTERNAL_ERROR}


_ERR = "restory internal error: JSONDecodeError"


@pytest.mark.parametrize(
    "agent, expected, code",
    [
        ("claude", {"decision": "block", "reason": _ERR}, 0),
        ("gemini", {"decision": "block", "reason": _ERR}, 0),
        ("cursor", {"permission": "deny", "agent_message": _ERR}, 0),
        # Agent unknown: every agent's block keys, plus exit code 2.
        (
            None,
            {"decision": "block", "reason": _ERR, "permission": "deny", "agent_message": _ERR},
            2,
        ),
        (
            "nope",
            {"decision": "block", "reason": _ERR, "permission": "deny", "agent_message": _ERR},
            2,
        ),
    ],
)
def test_unreadable_payload_blocks(monkeypatch, tmp_path, agent, expected, code):
    _isolate(monkeypatch, tmp_path)
    argv = ["hook"] if agent is None else ["hook", "--agent", agent]
    res = CliRunner().invoke(app, argv, input="{not json")
    assert res.exit_code == code
    assert json.loads(res.stdout.splitlines()[0]) == expected


def test_error_shape_ignores_the_payload(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(hook_mod, "_classify_within_budget", _boom)
    cursor_shaped = {
        "tool_name": "Shell",
        "tool_input": {"command": "npm test"},
        "cwd": str(tmp_path),
        "hook_event_name": "preToolUse",
    }
    assert _run_hook(monkeypatch, cursor_shaped, "claude") == {
        "decision": "block",
        "reason": INTERNAL_ERROR,
    }


@pytest.mark.parametrize(
    "agent, config_path",
    [
        ("claude", ".claude/settings.json"),
        ("gemini", ".gemini/settings.json"),
        ("cursor", ".cursor/hooks.json"),
    ],
)
def test_init_records_the_agent_and_upgrades_old_installs(
    monkeypatch, tmp_path, agent, config_path
):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(cli_mod.shutil, "which", lambda name: name)
    adapter = adapters.get_adapter(agent)
    adapter.install(tmp_path, "restory hook", "restory session-start")

    assert CliRunner().invoke(app, ["init", "--agent", agent]).exit_code == 0

    text = (tmp_path / config_path).read_text(encoding="utf-8")
    assert '"restory hook"' not in text
    assert text.count(f'"restory hook --agent {agent}"') == 2  # pre + post, no duplicates


def test_store_failure_still_snapshots_and_notifies(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    shadow, _ = snapshot.ensure_shadow(repo)
    assert shadow.git_dir.is_relative_to(tmp_path)
    (repo / "a.txt").write_text("two\n", encoding="utf-8")

    notified = []
    monkeypatch.setattr(notify, "notify_block", lambda *a: notified.append(a))
    monkeypatch.setattr(store, "append_event", _boom)
    decision = _run_hook(monkeypatch, _powershell("git reset --hard", repo, "PostToolUse"))

    # Warning-only: the classifier's own verdict stands.
    assert decision["decision"] == "block"
    assert "git-destructive" in decision["reason"]
    assert notified
    assert any(c.path == "a.txt" for c in shadow.undo())
    assert (repo / "a.txt").read_text(encoding="utf-8") == "one\n"


def test_store_failure_does_not_block_a_safe_call(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(store, "append_event", _boom)
    assert _run_hook(monkeypatch, _bash("npm test", tmp_path)) == {"decision": "approve"}
    assert "failed to record event" in capsys.readouterr().err


def test_utf8_bom_payload_is_read_on_a_cp1252_pipe(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    raw = b"\xef\xbb\xbf" + json.dumps(_bash("npm test", tmp_path)).encode("utf-8")
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(raw), encoding="cp1252"))
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    hook_mod.main()
    assert json.loads(out.getvalue()) == {"decision": "approve"}


@pytest.mark.parametrize("stdin", ["", "  \n", "[]", "1", "null", '"rm -rf ~"'])
def test_empty_or_non_object_payload_blocks(monkeypatch, tmp_path, stdin):
    _isolate(monkeypatch, tmp_path)
    res = CliRunner().invoke(app, ["hook", "--agent", "claude"], input=stdin)
    assert res.exit_code == 0
    decision = json.loads(res.stdout.splitlines()[0])
    assert decision["decision"] == "block"
    assert decision["reason"].startswith("restory internal error: ")


# --------------------------------------------------------------------------- #
# Time budget: classification that does not finish in time must block
# --------------------------------------------------------------------------- #

TIMEOUT_DECISION = {"decision": "block", "reason": "restory internal error: timeout"}


def test_slow_payload_blocks_within_budget(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    command = "bash <<x\n" * 2000  # heredocs with no end line
    start = time.perf_counter()
    decision = _run_hook(monkeypatch, _bash(command, tmp_path), "claude")
    assert time.perf_counter() - start < 3.0
    assert decision == TIMEOUT_DECISION


def test_stuck_regex_cannot_outlive_the_budget(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    # A backtracking regex never releases the GIL, so a thread could not stop it.
    stuck = "import re; re.match('(a+)+$', 'a' * 40 + '!')"
    monkeypatch.setattr(hook_mod, "_WORKER", stuck)
    start = time.perf_counter()
    decision = _run_hook(monkeypatch, _bash("npm test", tmp_path), "claude")
    assert time.perf_counter() - start < 3.0
    assert decision == TIMEOUT_DECISION


@pytest.mark.parametrize(
    "worker, error",
    [
        ("print('{\"error\": \"RecursionError\"}')", "RecursionError"),
        ("raise SystemExit(3)", "RuntimeError"),
        ("print('not json')", "JSONDecodeError"),
    ],
)
def test_failing_classifier_process_blocks(monkeypatch, tmp_path, worker, error):
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(hook_mod, "_WORKER", worker)
    decision = _run_hook(monkeypatch, _bash("npm test", tmp_path), "claude")
    assert decision == {"decision": "block", "reason": f"restory internal error: {error}"}


def test_timeout_still_records_and_snapshots(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    shadow, _ = snapshot.ensure_shadow(repo)
    assert shadow.git_dir.is_relative_to(tmp_path)
    (repo / "a.txt").write_text("two\n", encoding="utf-8")
    monkeypatch.setattr(hook_mod, "_WORKER", "import time; time.sleep(30)")

    decision = _run_hook(monkeypatch, _powershell("npm test", repo, "PostToolUse"), "claude")

    assert decision == TIMEOUT_DECISION
    latest = store.fetch_events(limit=10, repo_root=find_repo_root(repo))[0]
    assert latest["danger"] is True
    assert latest["reason"] == TIMEOUT_DECISION["reason"]
    assert any(c.path == "a.txt" for c in shadow.undo())


def test_repo_cannot_replace_the_classifier(monkeypatch, tmp_path):
    _isolate(monkeypatch, tmp_path)
    planted = tmp_path / "restory"
    planted.mkdir()
    (planted / "__init__.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    decision = _run_hook(monkeypatch, _bash("git reset --hard", tmp_path), "claude")
    assert "git-destructive" in decision["reason"]
