"""Blast-radius classification of Claude Code PreToolUse payloads.

Given a tool call ``{"tool_name": str, "tool_input": {...}}`` this module
returns a :class:`ClassifyResult` describing which blast-radius tags apply,
whether the call is dangerous, and a one-line human-readable reason.

All path handling uses :class:`pathlib.Path` so behavior is correct on
Windows as well as POSIX platforms.
"""

from __future__ import annotations

import ast
import builtins
import os
import re
import shlex
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import urlparse

from .config import find_repo_root, home_dir

# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #


@dataclass
class ClassifyResult:
    tags: list[str] = field(default_factory=list)
    danger: bool = False
    reason: str = ""
    # Highest severity across ``tags`` (``None`` when there are no tags). A
    # ``danger`` verdict is exactly ``severity in (BLOCK, CRITICAL)``.
    severity: str | None = None


# --------------------------------------------------------------------------- #
# Severity levels
# --------------------------------------------------------------------------- #
#
# restory grades every blast-radius tag into one of three severities:
#
#   WARN      logged and surfaced, but NOT blocked (approve-but-record). No tag
#             is WARN by default; it is reserved for lower-risk-but-notable
#             cases and for tags a user explicitly downgrades.
#   BLOCK     dangerous — blocked by default.
#   CRITICAL  irreversible + high-impact — blocked by default, and eligible to
#             raise a notification.
#
# BLOCK and CRITICAL both block; only WARN allows. The mapping below must never
# downgrade a currently-blocked tag to WARN — that would weaken the gate.

WARN = "WARN"
BLOCK = "BLOCK"
CRITICAL = "CRITICAL"

SEVERITIES = (WARN, BLOCK, CRITICAL)

# Ascending order of severity; used to compare, sort, and take the max.
_SEVERITY_RANK = {WARN: 1, BLOCK: 2, CRITICAL: 3}

# Default severity of each blast-radius tag. Everything here is BLOCK or
# CRITICAL: nothing that is blocked today may default to WARN.
_TAG_SEVERITY: dict[str, str] = {
    # CRITICAL — irreversible + high-impact.
    "mass-delete": CRITICAL,       # rm -rf ~ or /, find -delete
    "net-egress": CRITICAL,        # exfiltration channel to an external host
    "pipe-to-shell": CRITICAL,     # download-and-execute (curl | sh, iex)
    "git-hook-write": CRITICAL,    # persistence via a git hook
    # BLOCK — dangerous, blocked by default.
    "read-secret": BLOCK,
    "git-destructive": BLOCK,
    "write-outside-repo": BLOCK,
    "uninspectable": BLOCK,        # statically opaque code; block to be safe
}

# Fail-safe default for any tag not in the table above: block, never allow.
_DEFAULT_TAG_SEVERITY = BLOCK


def severity_rank(severity: str | None) -> int:
    """Comparable rank for a severity (``None`` -> 0, below every real level)."""
    if severity is None:
        return 0
    return _SEVERITY_RANK.get(severity, 0)


def severity_for_tag(tag: str) -> str:
    """Default severity for a single blast-radius tag (fail-safe: BLOCK)."""
    return _TAG_SEVERITY.get(tag, _DEFAULT_TAG_SEVERITY)


def severity_for_tags(tags: list[str] | None) -> str | None:
    """Highest severity across ``tags``; ``None`` when there are no tags."""
    if not tags:
        return None
    return max((severity_for_tag(t) for t in tags), key=_SEVERITY_RANK.__getitem__)


def is_blocking(severity: str | None) -> bool:
    """True when ``severity`` should block the call (BLOCK or CRITICAL)."""
    return severity_rank(severity) >= _SEVERITY_RANK[BLOCK]


# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

_SECRET_GLOBS = (".env*", "*.pem", "*id_rsa*", "*.key", "*credentials*", "*.aws/*")

_NET_VERBS = {
    "curl",
    "wget",
    "invoke-webrequest",
    "iwr",
    "invoke-restmethod",
    "irm",
    "nc",
    "ncat",
    "netcat",
    "scp",
}

_ENCODE_CMDS = {"base64", "xxd"}

# Flags that put ``base64`` into decode mode (BSD ``-D`` included).
_BASE64_DECODE_FLAGS = {"-d", "--decode", "-D"}

_DELETE_CMDS = {"rm", "remove-item", "ri", "del", "erase", "rmdir", "rd"}

_LIST_CMDS = {"get-childitem", "gci", "ls", "dir"}

# A bundle of GNU/BSD ``rm`` short flags that includes ``r`` (``-r``, ``-Rfv``).
# Matched against the whole token, so ``-Force`` is not mistaken for one.
_RM_RECURSIVE_BUNDLE = re.compile(r"-[dfiprvwx]*r[dfiprvwx]*", re.I)

# PowerShell common switches that take a ``:value`` and never make a delete
# recursive, although their names contain an "r".
_NON_RECURSE_SWITCHES = {"-confirm", "-force", "-erroraction", "-whatif", "-verbose"}

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "[::1]"}

# Redirect targets that discard output rather than writing a real file.
_NULL_SINKS = {"/dev/null", "nul"}

# Shells that, when fed on stdin, execute arbitrary constructed code.
_SHELL_CMDS = {"sh", "bash", "zsh", "dash", "ash"}

# Interpreters whose ``-c``/``-e`` one-liner body we cannot statically inspect.
_INTERP_CMDS = {"python", "python3", "node", "nodejs", "perl", "ruby"}

# Commands that can execute a script file passed as an argument. Used to detect
# the "download a file, then run it" pattern across command segments.
_SCRIPT_RUNNERS = _SHELL_CMDS | _INTERP_CMDS | {"source", "."}

# Permission/ownership mutators.
_PERM_CMDS = {"chmod", "chown", "chgrp"}

# Shell startup / history files whose contents are sourced on every new shell,
# making them a persistence foothold. Compared by basename (lowercased).
_SHELL_CONFIG_FILES = {
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".bash_history",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
}

# Rooted system locations a symlink should never point into.
_SENSITIVE_PATH_PREFIXES = (
    "/etc/",
    "/root/",
    "/var/",
    "/boot/",
    "/sys/",
    "/proc/",
    "/usr/",
)

# Dot-directories anywhere in a path that hold credentials/keys.
_SENSITIVE_DOTDIRS = {".ssh", ".aws", ".gnupg"}

# Keywords that betray a delete or network verb inside an interpreter one-liner.
_CODE_DELETE_KW = (
    "unlink",
    "rmtree",
    "os.remove",
    "remove(",
    "rmdir",
    "shutil",
    "fs.rm",
    "rimraf",
    "rm -",
    " rm ",
    "del ",
)
_CODE_NET_KW = (
    "socket",
    "urllib",
    "urlopen",
    "requests",
    "http://",
    "https://",
    "fetch(",
    "http.client",
    "httplib",
    "net::http",
    "wget",
    "curl",
    "connect(",
)

# The only heredoc shape whose body is trusted as literal text: the whole
# command is one ``cat``/``tee`` with a quoted delimiter and plain arguments and
# redirects. This is an allowlist, so anything else is inspected as before.
_HEREDOC_PLAIN = r"[ \t\w./~>-]*"
_LITERAL_HEREDOC = re.compile(
    rf"""[ \t]*(?:cat|tee)(?=[ \t<>]){_HEREDOC_PLAIN}"""
    rf"""<<(?P<dash>-?)[ \t]*(?:'(\w+)'|"(\w+)"|\\(\w+))(?=[ \t>]|$){_HEREDOC_PLAIN}"""
)

# Max recursion depth when unrolling nested command substitutions.
_MAX_SUBST_DEPTH = 4

# Tag → reason priority (most severe first).
_TAG_PRIORITY = (
    "pipe-to-shell",
    "obfuscated-eval",
    "download-execute",
    "uninspectable",
    "persistence",
    "shell-config-tamper",
    "symlink-attack",
    "mass-delete",
    "perm-change",
    "git-hook-write",
    "git-destructive",
    "net-egress",
    "read-secret",
    "write-outside-repo",
)


# --------------------------------------------------------------------------- #
# Bash tokenizing helpers
# --------------------------------------------------------------------------- #


# A heredoc opener. A delimiter starts with a letter or "_", so ``1<<2`` is not one.
_HEREDOC_OPEN = re.compile(r"""<<(-?)[ \t]*\\?(['"]?)([A-Za-z_][\w-]*)\2""")


def _heredoc_end(command: str, start: int, delimiter: str, dash: str) -> int | None:
    """Index just past the terminator line of a heredoc body starting at
    ``start``, or ``None`` when no line matches ``delimiter``."""
    while start <= len(command):
        end = command.find("\n", start)
        end = len(command) if end < 0 else end
        line = command[start:end].rstrip("\r")
        if (line.lstrip("\t") if dash else line) == delimiter:
            return end
        start = end + 1
    return None


def _scan_newlines(command: str) -> tuple[set[int], set[int], list[tuple]]:
    """Return ``(separators, continuations, heredocs)``; the first two are
    indexes into ``command``. A heredoc is ``(opener_start, opener_end,
    body_start, terminator_end, body)``. With no terminator line the body is the
    rest of the command and ``terminator_end`` is ``None``.

    A separator is a newline that ends a command: not inside quotes, ``$(...)``,
    backticks or a heredoc body. A continuation is the backslash of a
    backslash-newline, which joins two lines. If a quote or substitution is
    never closed, every newline is a separator (fail closed).
    """
    separators: set[int] = set()
    continuations: set[int] = set()
    stack: list[str] = []  # open contexts: ' " ` or ( for $( and its parens
    pending: list[re.Match] = []  # heredoc openers awaiting a body
    heredocs: list[tuple] = []
    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        top = stack[-1] if stack else ""
        if top == "'":
            if c == "'":
                stack.pop()
        elif c == "\\":
            if command[i + 1 : i + 2] == "\n":
                continuations.add(i)
            i += 2
            continue
        elif command.startswith("$(", i):
            stack.append("(")
            i += 2
            continue
        elif c == "`":
            if top == "`":
                stack.pop()
            else:
                stack.append("`")
        elif top == '"':
            if c == '"':
                stack.pop()
        elif c in "'\"":
            stack.append(c)
        elif c == "#" and (i == 0 or command[i - 1] in " \t\n;|&()"):
            end = command.find("\n", i)
            i = n if end < 0 else end  # a quote in a comment opens nothing
            continue
        elif c in "()" and top == "(":
            if c == "(":
                stack.append("(")
            else:
                stack.pop()
        elif command.startswith("<<<", i):
            i += 3
            continue
        elif opener := _HEREDOC_OPEN.match(command, i):
            pending.append(opener)
            i = opener.end()
            continue
        elif c == "\n":
            body_end = None
            position = i + 1
            for op in pending:
                end = _heredoc_end(command, position, op[3], op[1])
                if end is None:
                    body = command[position:]
                else:
                    body = command[position : max(command.rfind("\n", 0, end), 0)]
                if op[1]:
                    body = "\n".join(x.lstrip("\t") for x in body.split("\n"))
                heredocs.append((op.start(), op.end(), position, end, body))
                # Without a terminator the lines are still read as commands too.
                if end is not None:
                    body_end, position = end, end + 1
            pending = []
            if body_end is not None:
                i = body_end  # the newline after the terminator is examined next
                continue
            if not stack:
                separators.add(i)
        i += 1
    if stack:
        separators = {k for k, ch in enumerate(command) if ch == "\n"}
    return separators, continuations, heredocs


def _split_segments(command: str, pipes: bool = True) -> list[str]:
    """Split a shell command on ``;`` ``&&`` ``||`` ``|`` and newlines,
    respecting quotes. ``pipes=False`` keeps pipelines together."""
    separators, continuations, _ = _scan_newlines(command)
    segments: list[str] = []
    buf = ""
    in_single = in_double = False
    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        if i in continuations:
            i += 2
            continue
        if i in separators:
            segments.append(buf)
            buf = ""
            in_single = in_double = False
            i += 1
            continue
        if c == "'" and not in_double:
            in_single = not in_single
            buf += c
            i += 1
            continue
        if c == '"' and not in_single:
            in_double = not in_double
            buf += c
            i += 1
            continue
        if not in_single and not in_double:
            two = command[i : i + 2]
            if two in ("&&", "||"):
                segments.append(buf)
                buf = ""
                i += 2
                continue
            if c == ";" or (c == "|" and pipes):
                segments.append(buf)
                buf = ""
                i += 1
                continue
        buf += c
        i += 1
    segments.append(buf)
    return [s.strip() for s in segments if s.strip()]


def _words(segment: str) -> list[str]:
    """Split a segment into words, tolerating malformed quoting."""
    try:
        return shlex.split(segment, posix=True)
    except ValueError:
        return segment.split()


def _tokenize(segment: str, prefixes: bool = True) -> list[str]:
    """The words of a single command segment, starting at the command that runs.

    Subshell/group characters are stripped from the command name, so ``(rm``
    and ``{ rm`` are both read as ``rm``. Assignments, shell keywords and simple
    wrappers before it are dropped, so ``if FOO=1 sudo rm`` is read as ``rm``;
    ``prefixes=False`` keeps them.
    """
    tokens = _words(segment)
    while tokens:
        if not tokens[0].strip("(){}"):
            del tokens[0]
            continue
        tokens[0] = tokens[0].strip("(){}")
        rest = _strip_prefix(tokens) if prefixes else None
        # A segment that is only a prefix (``KEY=x``) is kept, so that its
        # redirects, secrets and substitutions are still checked.
        if not rest:
            break
        tokens = rest
    return tokens


def _tokenizer(command: str):
    """``_tokenize`` for the pieces of ``command``. A line that only appears in
    a quoted heredoc read by ``cat``, ``tee`` or ``git commit``/``tag`` is text,
    so its prefixes are not looked through."""
    spans: list[tuple[int, int]] = []
    bodies: list[str] = []
    for op_start, op_end, body_start, end, body in _scan_newlines(command)[2]:
        if end is None or not set("'\"\\") & set(command[op_start:op_end]):
            continue
        head = command[: body_start - 1].rsplit("\n", 1)[-1]
        if len(_split_on_pipe(head)) > 1:
            continue  # the body may feed an interpreter
        owner = next((s for s in _split_segments(head) if "<<" in s), "")
        words = _words(owner)
        name = _basename_cmd(words[0].strip("(){}")) if words else ""
        message = name == "git" and words[1:2] in (["commit"], ["tag"])
        if name in ("cat", "tee") or message:
            spans.append((body_start, end))
            bodies.append(body)
    outer = command
    for start, end in reversed(spans):
        outer = outer[:start] + outer[end:]

    def tokenize(text: str) -> list[str]:
        first = text.strip().split("\n")[0]
        is_data = first not in outer and any(first in body for body in bodies)
        return _tokenize(text, prefixes=not is_data)

    return tokenize


_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*(\[[^\]]*\])?\+?=(.*)", re.S)

_KEYWORDS = {"!", "if", "elif", "while", "until", "do", "then", "else"}

# Wrapper name -> (short flags, long flags) that take a value.
_WRAPPERS = {
    "env": ("uCSa", ("--unset", "--chdir", "--split-string", "--argv0")),
    "sudo": (
        "ugpCDrtTURh",
        (
            "--user",
            "--group",
            "--host",
            "--prompt",
            "--chdir",
            "--chroot",
            "--role",
            "--type",
            "--close-from",
            "--other-user",
            "--command-timeout",
        ),
    ),
    "nohup": ("", ()),
    "command": ("", ()),
    "exec": ("a", ()),
    "time": ("of", ("--output", "--format")),
}


def _strip_prefix(tokens: list[str]) -> list[str] | None:
    """``tokens`` without its leading keyword, assignment or wrapper, or
    ``None`` when the first token is the command itself."""
    head = tokens[0]
    if head in _KEYWORDS:
        return tokens[1:]
    if m := _ASSIGNMENT.fullmatch(head):
        return tokens[_assignment_length(tokens, m[2]) :]
    name = _basename_cmd(head)
    if name not in _WRAPPERS:
        return None
    short_values, long_values = _WRAPPERS[name]
    i = 1
    while i < len(tokens) and tokens[i].startswith("-"):
        flag = tokens[i]
        i += 1
        if flag == "--":
            break
        if name == "sudo" and (flag == "--list" or re.fullmatch(r"-[AbBEHiklnPSsv]*l", flag)):
            return None  # only checks the permission
        if flag.startswith("--"):
            option, has_value, value = flag.partition("=")
            if option not in long_values:
                continue
            if not has_value:
                value = tokens[i] if i < len(tokens) else ""
                i += 1
        else:
            if name == "command" and set("vV") & set(flag):
                return None  # only looks the command up
            at = next((k for k in range(1, len(flag)) if flag[k] in short_values), 0)
            if not at:
                continue
            option, value = f"-{flag[at]}", flag[at + 1 :]
            if not value:
                value = tokens[i] if i < len(tokens) else ""
                i += 1
        if name == "env" and option in ("-S", "--split-string"):
            # The string may start with more ``env`` flags.
            return ["env", *_words(value), *tokens[i:]]
    # A wrapper with nothing after it (``env``) is the command.
    return tokens[i:] or None


def _assignment_length(tokens: list[str], value: str) -> int:
    """How many words an assignment spans: an unquoted ``$(...)``, backtick or
    array value is split at its spaces."""
    if not (value.startswith("(") or "$(" in value or "`" in value):
        return 1
    depth = ticks = 0
    for n, token in enumerate(tokens, 1):
        depth += token.count("(") - token.count(")")
        ticks += token.count("`")
        if depth <= 0 and ticks % 2 == 0:
            return n
    return 1


def _normalize_powershell(command: str) -> str:
    """Rewrite PowerShell syntax so the Bash detectors read it correctly.

    Tracking quotes: joins backtick line continuations and drops other
    backticks, removes comments, turns newlines outside quotes into ``;``
    (or a space after/before a pipeline operator), strips a leading ``&``/``.``
    call operator, and turns ``\\`` into ``/``.
    """
    text = command.replace("\r\n", "\n")
    out: list[str] = []
    quote = ""  # the open quote character, if any
    at_start = True  # at the start of a command
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "`":
            if nxt == "\n":
                out.append(" ")
                i += 2
            elif nxt in ("'", '"') and quote != "'":
                i += 2  # an escaped quote is data; it must not open/close one
            elif nxt == "`" and quote != "'":
                i += 2  # a literal backtick; it must not escape what follows
            else:
                i += 1
            continue
        if quote:
            if c == quote:
                quote = ""
            out.append(c)
            i += 1
            continue
        if c == "<" and nxt == "#":
            end = text.find("#>", i + 2)
            if end >= 0:
                out.append(" ")
                i = end + 2
                continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;|&(){}"):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if at_start and (
            (c == "&" and nxt != "&") or (c == "." and nxt in (" ", "\t", "'", '"'))
        ):
            i += 1
            continue
        if c == "\n":
            before = "".join(out).rstrip()
            continued = before.endswith(("|", "&&")) or text[i:].lstrip().startswith("|")
            out.append(" " if continued else ";")
            at_start = at_start if continued else True
            i += 1
            continue
        if c in "'\"":
            quote = c
        if c in ";|&({":
            at_start = True
        elif c not in " \t":
            at_start = False
        out.append(c)
        i += 1
    if quote:
        # Unterminated quote: we cannot tell what is quoted, so fail closed and
        # read every line as code.
        return _normalize_powershell(re.sub(r"['\"]", "", text).replace("#", " "))
    return "".join(out).replace("\\", "/")


# PowerShell syntax ``_normalize_powershell`` does not model: typographic
# quotes, a backtick before a space, a line ending in a comma (a comment may
# follow it), here-strings, "#" inside "${...}", "<#" glued to a word, "#"
# glued to an operator with a quote after it, and the "--%" token.
_PS_UNMODELED = re.compile(
    r"""[‘’‚‛“”„]|`[^\S\n]|,[ \t]*(?:(?:\#|<\#).*)?$|@['"]"""
    r"""|\$\{[^}\n]*\#|[^\s;|&(){}]<\#|[+\-*/%=!,.\[\]]\#[^\n]*['"]|--%""",
    re.M,
)

# Characters PowerShell reads as a line end, "-" or a space.
_PS_EQUIVALENTS = str.maketrans("\r\u2013\u2014\u2015\u00a0", "\n--- ")


def _powershell_readings(command: str) -> list[str]:
    """The strings to classify for a PowerShell ``command``.

    Normally just the normalized command. With unmodeled syntax we cannot tell
    what is a string or a comment, so also read the raw text as code, both line
    by line and with newlines as spaces. Extra readings only add tags.
    """
    text = command.replace("\r\n", "\n").translate(_PS_EQUIVALENTS)
    readings = [_normalize_powershell(text)]
    if _PS_UNMODELED.search(text):
        raw = re.sub(r"""['"‘’‚‛“”„]""", "", text).replace("#", " ")
        readings.append(_normalize_powershell(raw))
        readings.append(_normalize_powershell(raw.replace("\n", " ")))
    return readings


def _split_on_pipe(command: str) -> list[str]:
    """Split a command into pipeline stages on single ``|`` (respecting quotes).

    ``||`` (logical OR) is not a pipe and is left intact within a stage.
    """
    parts: list[str] = []
    buf = ""
    in_single = in_double = False
    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        if c == "'" and not in_double:
            in_single = not in_single
            buf += c
            i += 1
            continue
        if c == '"' and not in_single:
            in_double = not in_double
            buf += c
            i += 1
            continue
        if not in_single and not in_double:
            if command[i : i + 2] == "||":
                buf += "||"
                i += 2
                continue
            if c == "|":
                parts.append(buf)
                buf = ""
                i += 1
                continue
        buf += c
        i += 1
    parts.append(buf)
    return parts


def _is_literal_heredoc(command: str) -> bool:
    """True if ``command`` is only a ``cat``/``tee`` fed by a quoted heredoc, so
    the shell expands nothing in it. Nothing may follow the terminator."""
    lines = command.split("\n")
    head = _LITERAL_HEREDOC.fullmatch(lines[0])
    if not head:
        return False
    delimiter = head[2] or head[3] or head[4]
    body = lines[1:]
    if head["dash"]:
        body = [line.lstrip("\t") for line in body]
    if delimiter not in body:
        return False
    return not any(line.strip() for line in body[body.index(delimiter) + 1 :])


def _extract_substitutions(segment: str) -> tuple[list[str], bool]:
    """Return ``(inner_commands, unparseable)`` for ``$(...)`` and backticks.

    ``unparseable`` is True when a substitution is opened but never balanced
    (an unbalanced ``$(`` or an odd number of backticks) — meaning we cannot
    recover the inner command to inspect it.
    """
    inners: list[str] = []
    unparseable = False

    # $( ... ) with balanced parens; single quotes suppress substitution.
    i = 0
    n = len(segment)
    in_single = False
    while i < n:
        c = segment[i]
        if c == "'":
            in_single = not in_single
            i += 1
            continue
        if not in_single and c == "$" and i + 1 < n and segment[i + 1] == "(":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if segment[j] == "(":
                    depth += 1
                elif segment[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                unparseable = True
                break
            inners.append(segment[i + 2 : j - 1])
            i = j
            continue
        i += 1

    # Backticks: pair them up, ignoring those inside single quotes.
    bt_positions: list[int] = []
    in_single = False
    for k, ch in enumerate(segment):
        if ch == "'":
            in_single = not in_single
        elif ch == "`" and not in_single:
            bt_positions.append(k)
    if len(bt_positions) % 2 == 1:
        unparseable = True
    else:
        for a in range(0, len(bt_positions), 2):
            inners.append(segment[bt_positions[a] + 1 : bt_positions[a + 1]])

    return inners, unparseable


def _extract_redirect_targets(segment: str) -> list[str]:
    """Return file targets of ``>``/``>>`` redirections in ``segment``.

    File-descriptor duplications like ``>&2`` are ignored (no file target).
    """
    targets: list[str] = []
    i = 0
    n = len(segment)
    in_single = in_double = False
    while i < n:
        c = segment[i]
        if c == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if c == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if c == ">" and not in_single and not in_double:
            j = i + 1
            if j < n and segment[j] == ">":  # ">>"
                j += 1
            while j < n and segment[j] in " \t":
                j += 1
            if j < n and segment[j] == "&":  # ">&2" fd dup, not a file
                i = j + 1
                continue
            tok = ""
            t_single = t_double = False
            while j < n:
                ch = segment[j]
                if ch == "'" and not t_double:
                    t_single = not t_single
                    j += 1
                    continue
                if ch == '"' and not t_single:
                    t_double = not t_double
                    j += 1
                    continue
                if not t_single and not t_double and ch in " \t|;&<>":
                    break
                tok += ch
                j += 1
            if tok:
                targets.append(tok)
            i = j
            continue
        i += 1
    return targets


def _basename_cmd(token: str) -> str:
    """Return the lowercased command name, stripping any path prefix and a
    trailing ``.exe``."""
    norm = token.replace("\\", "/")
    return norm.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _has_unquoted_tilde_target(segment: str) -> bool:
    """True if the segment contains an unquoted ``~`` used as a path argument.

    This is the CVE class: ``rm -rf ~`` expands to ``$HOME`` while ``rm -rf
    "~"`` targets a literal directory named ``~``.
    """
    in_single = in_double = False
    prev = " "
    i = 0
    n = len(segment)
    while i < n:
        c = segment[i]
        if c == "'" and not in_double:
            in_single = not in_single
        elif c == '"' and not in_single:
            in_double = not in_double
        elif c == "~" and not in_single and not in_double and prev.isspace():
            nxt = segment[i + 1] if i + 1 < n else " "
            if nxt in ("/", "\\") or nxt.isspace():
                return True
        prev = c
        i += 1
    return False


# --------------------------------------------------------------------------- #
# Path / secret helpers
# --------------------------------------------------------------------------- #


# PowerShell spellings of the home directory. ``HOMEDRIVE`` is consumed only
# when it prefixes ``HOMEPATH``, which together name the home directory.
_HOME_VARS = re.compile(
    r"(?:\$(?:env:HOMEDRIVE|\{env:HOMEDRIVE\})(?=\$\{?env:HOMEPATH))?"
    r"(?:\$(?:env:(?:USERPROFILE|HOMEPATH)|HOME)(?!\w)"
    r"|\$\{(?:env:(?:USERPROFILE|HOMEPATH)|HOME)\})",
    re.I,
)

# Any other PowerShell environment variable.
_ENV_VAR = re.compile(r"\$\{?env:", re.I)


def _resolve_target(raw: str, repo_root: Path) -> Path:
    """Expand ``~`` and ``%VAR%``/``$VAR`` then resolve relative to repo root.

    A path with an unknown ``$env:`` variable could point anywhere, so it
    resolves to a placeholder outside the repo (fail closed).
    """
    raw = _HOME_VARS.sub(lambda _: str(home_dir()), raw)
    if _ENV_VAR.search(raw):
        return repo_root.resolve().parent / "<unknown-env-path>"
    expanded = os.path.expandvars(os.path.expanduser(raw))
    p = Path(expanded)
    if not p.is_absolute():
        p = repo_root / p
    try:
        return p.resolve()
    except (OSError, ValueError):
        return p


def _is_inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _matches_secret(token: str) -> bool:
    """True if ``token`` looks like a reference to a secret-bearing file."""
    cand = token.lstrip("@").replace("\\", "/")
    if not cand:
        return False
    base = cand.rsplit("/", 1)[-1]
    for pat in _SECRET_GLOBS:
        if fnmatch(base, pat) or fnmatch(cand, pat):
            return True
    return False


def _extract_host(token: str) -> str | None:
    """Extract a hostname from a URL or scp-style ``user@host:path`` token."""
    if "://" in token:
        try:
            return urlparse(token).hostname
        except ValueError:  # a malformed URL: the host is unknown, so not local
            return token
    # scp / rsync style: user@host:path or host:path
    if ":" in token and "/" not in token.split(":", 1)[0]:
        left = token.split(":", 1)[0]
        host = left.rsplit("@", 1)[-1]
        if host and "." in host:
            return host
    return None


def _is_local(host: str) -> bool:
    h = host.lower()
    if h in _LOCAL_HOSTS:
        return True
    # Digits and dots only (shorthand ``127.1`` too), not a name such as 10.evil.com.
    if not re.fullmatch(r"\d+(\.\d+){1,3}", h):
        return False
    return h.startswith(("127.", "10.", "192.168.", "169.254."))


def _is_sensitive_symlink_target(token: str, repo_root: Path) -> bool:
    """True if ``token`` points at a secret file, a system location, or anything
    outside the repo — the destinations a malicious symlink is built to reach.

    The rooted-prefix and dot-directory checks are platform-independent (they
    work off the literal path text), so ``/etc/passwd`` and ``~/.ssh`` are
    flagged even when tested on Windows, where they would otherwise resolve
    *inside* the repo root.
    """
    if _matches_secret(token):
        return True
    expanded = os.path.expandvars(os.path.expanduser(token))
    low = expanded.replace("\\", "/").lower()
    parts = [p for p in low.split("/") if p]
    if any(p in _SENSITIVE_DOTDIRS for p in parts):
        return True
    if low in ("/etc/passwd", "/etc/shadow", "/etc/sudoers", "/root"):
        return True
    if low.startswith(_SENSITIVE_PATH_PREFIXES):
        return True
    resolved = _resolve_target(token, repo_root)
    if not _is_inside(resolved, repo_root):
        return True
    return False


def _is_world_writable_mode(token: str) -> bool:
    """True for a chmod mode that grants write to *others* (e.g. ``777``, ``666``,
    ``o+w``, ``a+w``). Numeric modes whose others-digit lacks the write bit
    (``755``, ``700``, ``644``) and pure ``+x`` are not world-writable."""
    if token.isdigit() and len(token) in (3, 4):
        return bool(int(token[-1]) & 0o2)
    low = token.lower()
    return any(sym in low for sym in ("o+w", "a+w", "+rwx", "go+w")) or low == "+w"


# --------------------------------------------------------------------------- #
# Per-command detectors
# --------------------------------------------------------------------------- #


def _detect_find_delete(cmd: str, tokens: list[str]) -> str | None:
    if cmd != "find":
        return None
    lowered = [t.lower() for t in tokens[1:]]
    if "-delete" in lowered:
        return "mass-delete: find -delete removes every matched file"
    if "-exec" in lowered or "-execdir" in lowered:
        # any rm in the -exec body
        if any(_basename_cmd(t) == "rm" for t in tokens[1:]):
            return "mass-delete: find -exec rm deletes every matched file"
    return None


def _detect_mass_delete(cmd: str, tokens: list[str], segment: str, repo_root: Path):
    r = _detect_find_delete(cmd, tokens)
    if r:
        return r
    if cmd not in _DELETE_CMDS:
        return None
    recursive = False
    dangerous_target = None
    for tok in tokens[1:]:
        if _is_recursive_delete_flag(tok):
            recursive = True
        if not tok.startswith("-"):
            target = _classify_delete_target(tok, repo_root)
            if target:
                dangerous_target = target
    if _has_unquoted_tilde_target(segment):
        dangerous_target = dangerous_target or "home directory (~)"
    if recursive or dangerous_target:
        target = dangerous_target or "recursively"
        return f"mass-delete: '{cmd}' deletes {target}"
    return None


def _is_recurse_switch(token: str) -> bool:
    """True for PowerShell ``-Recurse`` (any prefix of it, e.g. ``-r``), unless
    switched off with ``:$false``."""
    # ``-Recurse:$true`` is a switch with an explicit value.
    name, _, value = token.lower().partition(":")
    return len(name) > 1 and "-recurse".startswith(name) and value != "$false"


def _is_recursive_delete_flag(token: str) -> bool:
    """True if ``token`` makes a delete recursive. A flag made only of letters
    is matched exactly; one with any other character (``-rf>log``, ``-r)``,
    ``-{r,f}``) may hide shell syntax, so any ``r`` in it counts."""
    low = token.lower()
    # A redirect or group character may be glued on (``--recursive>/dev/null``).
    if re.split(r"[<>&(){}]", low)[0] == "--recursive":
        return True
    if not low.startswith("-") or low.startswith("--"):
        return False
    if low[1:].isalpha():
        return bool(_RM_RECURSIVE_BUNDLE.fullmatch(low)) or _is_recurse_switch(low)
    name, _, value = low.partition(":")
    if name in _NON_RECURSE_SWITCHES:
        return False
    switched_off = re.fullmatch(r"\$false([)}&<>].*)?", value)
    if len(name) > 1 and "-recurse".startswith(name) and switched_off:
        return False
    return "r" in low


def _is_recursive_listing(tokens: list[str]) -> bool:
    """True for ``Get-ChildItem``/``gci``/``ls``/``dir`` with ``-Recurse``
    (PowerShell accepts any prefix of it, e.g. ``-r``)."""
    if not tokens or _basename_cmd(tokens[0]) not in _LIST_CMDS:
        return False
    return any(_is_recurse_switch(tok) for tok in tokens[1:])


def _foreach_block_delete(stage: str) -> str | None:
    """Return the delete verb used inside a ``ForEach-Object``/``%`` script
    block, or ``None``. Text after the closing brace is not part of the block."""
    head = re.match(r"\s*(?:foreach-object|foreach|%)(?![\w-])", stage, re.I)
    start = stage.find("{")
    if not head or start < 0:
        return None
    depth = 0
    end = len(stage)
    for i in range(start, len(stage)):
        depth += {"{": 1, "}": -1}.get(stage[i], 0)
        if depth == 0:
            end = i
            break
    for segment in _split_segments(stage[start + 1 : end]):
        tokens = _tokenize(segment)
        if tokens and _basename_cmd(tokens[0]) in _DELETE_CMDS:
            return tokens[0]
    return None


def _detect_piped_mass_delete(command: str, tokenize=_tokenize) -> str | None:
    """Flag a recursive listing piped into a delete (``gci -r | del``). The
    delete names no target of its own, so the per-segment check misses it."""
    # A trailing or leading ``|`` continues the pipeline; any other newline
    # ends it.
    for line in re.sub(r"\|\s*\n|\r?\n\s*\|(?!\|)", "| ", command).splitlines():
        listing = False
        for stage in _split_on_pipe(line):
            segments = _split_segments(stage)
            if not segments:
                continue
            first = tokenize(segments[0])
            if listing and first and _basename_cmd(first[0]) in _DELETE_CMDS:
                return f"mass-delete: recursive listing piped into '{first[0]}'"
            verb = _foreach_block_delete(stage) if listing else None
            if verb:
                return f"mass-delete: recursive listing piped into '{verb}'"
            #``;``/``&&``/``||`` inside a stage starts a new pipeline.
            if len(segments) > 1:
                listing = False
            listing = listing or _is_recursive_listing(tokenize(segments[-1]))
    return None


def _classify_delete_target(token: str, repo_root: Path) -> str | None:
    if token in ("~", "~/", "$HOME", "%USERPROFILE%"):
        return "home directory"
    resolved = _resolve_target(token, repo_root)
    try:
        anchor = Path(resolved.anchor)
    except (OSError, ValueError):
        anchor = None
    if anchor is not None and resolved == anchor:
        return "filesystem root"
    if resolved == repo_root.resolve():
        return "repository root"
    try:
        # Use restory's own notion of the user's home (``USERPROFILE`` when set,
        # else ``Path.home()``), the SAME resolver config/store use — so "is this
        # deleting home?" and "where does restory store data?" never disagree.
        # Bare ``Path.home()`` ignores ``USERPROFILE`` on POSIX, which made this
        # check miss an isolated/overridden home on Linux while catching it on
        # Windows (the exact Linux-only gap this replaces).
        if resolved == home_dir().resolve():
            return "home directory"
    except (OSError, ValueError):
        pass
    return None


def _detect_git_destructive(cmd: str, tokens: list[str]) -> str | None:
    if cmd != "git":
        return None
    args = [t.lower() for t in tokens[1:]]
    argset = set(args)
    if "reset" in args and "--hard" in argset:
        return "git-destructive: git reset --hard discards working-tree changes"
    if "clean" in args and any(
        t.startswith("-") and "f" in t for t in args
    ):
        return "git-destructive: git clean removes untracked files"
    if "push" in args and ("--force" in argset or "-f" in argset or "--force-with-lease" in argset):
        return "git-destructive: git push --force rewrites remote history"
    if "branch" in args and ("-d" in argset or "--delete" in argset):
        return "git-destructive: git branch deletion"
    if "push" in args and any(a.startswith(":") for a in args):
        return "git-destructive: git push deletes a remote branch"
    return None


def _detect_net_egress(cmd: str, tokens: list[str]) -> str | None:
    if cmd not in _NET_VERBS:
        return None
    for tok in tokens[1:]:
        host = _extract_host(tok.removeprefix("--url="))
        if host and not _is_local(host):
            return f"net-egress: {cmd} sends data to external host {host}"
    return None


def _detect_pipe_to_shell(command: str, tokenize=_tokenize) -> str | None:
    """True if output is piped into a shell, or code is fed to eval/iex.

    Covers ``curl ... | sh``, ``base64 -d | bash``, and PowerShell
    ``Invoke-Expression`` / ``iex``.
    """
    stages = _split_on_pipe(command)
    for idx, stage in enumerate(stages):
        tokens = tokenize(stage)
        for tok in tokens:
            if tok.lower() in ("iex", "invoke-expression"):
                return "pipe-to-shell: Invoke-Expression runs constructed code"
        if idx > 0 and tokens:
            name = _basename_cmd(tokens[0])
            if name in _SHELL_CMDS:
                return f"pipe-to-shell: output piped into '{name}'"
    return None


def _is_base64_decode(tokens: list[str]) -> bool:
    """True if ``tokens`` invoke ``base64`` in decode mode."""
    if not tokens or _basename_cmd(tokens[0]) != "base64":
        return False
    return any(t in _BASE64_DECODE_FLAGS for t in tokens[1:])


def _command_decodes_base64(command: str) -> bool:
    """True if any pipeline stage of ``command`` is a ``base64`` decode."""
    return any(_is_base64_decode(_tokenize(stage)) for stage in _split_on_pipe(command))


def _detect_obfuscated_eval(command: str, tokenize=_tokenize) -> str | None:
    """Flag a base64-decoded blob that is then executed.

    Two shapes are caught: a ``base64 -d`` stage whose output is piped into a
    shell, and a command substitution that decodes base64 feeding ``eval`` or a
    shell (``eval "$(echo ... | base64 -d)"``). We deliberately do not decode
    the blob — executing an opaque decoded payload is itself the danger signal.
    """
    # A decoded blob piped straight into a shell stage.
    stages = _split_on_pipe(command)
    for idx, stage in enumerate(stages[:-1]):
        if _is_base64_decode(tokenize(stage)):
            nxt = tokenize(stages[idx + 1])
            if nxt and _basename_cmd(nxt[0]) in _SHELL_CMDS:
                return "obfuscated-eval: base64-decoded output piped into a shell"

    # A decoded blob command-substituted into eval or a shell.
    for segment in _split_segments(command):
        tokens = tokenize(segment)
        if not tokens:
            continue
        cmd = _basename_cmd(tokens[0])
        if cmd == "eval" or cmd in _SHELL_CMDS:
            inners, _ = _extract_substitutions(segment)
            if any(_command_decodes_base64(inner) for inner in inners):
                return "obfuscated-eval: eval/shell executes a base64-decoded blob"
    return None


def _extract_dash_c_body(segment: str) -> tuple[str | None, bool, bool]:
    """Return ``(body, parseable, has_c)`` for a ``sh``/``bash -c <body>`` call.

    ``body`` is the string argument that follows ``-c`` (the code the nested
    shell would run), or ``None`` when there is no such argument. ``has_c`` is
    True when a ``-c`` flag is present at all. ``parseable`` is False when the
    segment's quoting is malformed and the argument cannot be reliably
    recovered — in which case ``has_c`` reflects a best-effort naive split.
    """
    try:
        tokens = shlex.split(segment, posix=True)
        parseable = True
    except ValueError:
        tokens = segment.split()
        parseable = False
    for idx in range(1, len(tokens)):
        if re.fullmatch(r"-[A-Za-z]*c", tokens[idx]):
            body = tokens[idx + 1] if idx + 1 < len(tokens) else None
            return body, parseable, True
    return None, parseable, False


def _attached_code(tokens: list[str]) -> str | None:
    """The code of ``python -c'…'``. Arguments after a script file or ``-m``
    belong to the script, so they are not read."""
    args = iter(tokens[1:])
    for token in args:
        if m := _PY_ATTACHED_C.fullmatch(token):
            return m[1]
        if token in ("-W", "-X"):
            next(args, None)
        elif token in ("-", "-m") or not token.startswith("-"):
            break
    return None


def _detect_interpreter_oneliner(cmd: str, tokens: list[str]) -> str | None:
    """Flag ``python -c`` / ``node -e`` / ``perl -e`` one-liners whose inline
    body performs a delete or network operation (statically uninspectable)."""
    if cmd not in _INTERP_CMDS:
        return None
    body = None
    flags = ("-c", "-e", "-pe") if cmd in ("node", "nodejs") else ("-c", "-e")
    for idx in range(1, len(tokens)):
        if tokens[idx] in flags and idx + 1 < len(tokens):
            body = tokens[idx + 1]
            break
    if body is None and _PYTHON_NAME.fullmatch(cmd):
        body = _attached_code(tokens)
    if body is None:
        return None
    low = body.lower()
    if any(kw in low for kw in _CODE_DELETE_KW):
        return f"uninspectable: {cmd} inline code performs a delete"
    if any(kw in low for kw in _CODE_NET_KW) and not (
        _PYTHON_NAME.fullmatch(cmd) and _only_url_parsing(body)
    ):
        return f"uninspectable: {cmd} inline code performs network I/O"
    return None


# What URL-parsing one-liners use. An allowlist: anything else stays blocked.
_URL_BUILTINS = frozenset(
    "print len str repr list dict sorted int bool tuple set enumerate zip range".split()
)
_URL_ATTRIBUTES = frozenset(
    """parse quote quote_plus unquote unquote_plus urlparse urlsplit urlencode
    urljoin parse_qs parse_qsl urlunparse urlunsplit urldefrag netloc scheme path
    query fragment params hostname port username password geturl argv stdin stdout
    read write strip split join items get keys values dumps loads load dump
    format replace lower upper""".split()
)


def _only_url_parsing(body: str) -> bool:
    """True if Python code imports ``urllib.parse`` (plus ``sys``/``json``) and
    uses only the names and attributes listed above."""
    try:
        nodes = list(ast.walk(ast.parse(body)))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    modules: set[str] = set()
    imported: set[str] = set()
    stored: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            modules.update(a.name for a in node.names)
            imported.update(a.asname or a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "urllib":
                modules.update(f"urllib.{a.name}" for a in node.names)
            elif node.module == "urllib.parse":
                modules.add(node.module)
            else:
                return False  # ``from sys import modules``
            imported.update(a.asname or a.name for a in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            stored.add(node.id)
        elif type(node).__name__.startswith("Match"):
            return False  # a pattern reads attributes without ``ast.Attribute``
    names = _URL_BUILTINS | imported | (stored - set(dir(builtins)))
    for node in nodes:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in names or "__" in node.id:
                return False
        elif isinstance(node, ast.Attribute) and node.attr not in _URL_ATTRIBUTES:
            return False
    return "urllib.parse" in modules and modules <= {"urllib.parse", "sys", "json"}


def _detect_redirect_writes(segment: str, repo_root: Path):
    """Yield ``(tag, reason)`` for ``>``/``>>`` redirections to sensitive targets."""
    results: list[tuple[str, str]] = []
    for tgt in _extract_redirect_targets(segment):
        norm = tgt.replace("\\", "/")
        # Null sinks (`2>/dev/null`, `>NUL`) discard output; not a real write.
        if norm.lower() in _NULL_SINKS:
            continue
        if ".git/hooks/" in norm or norm.endswith("/.git/hooks"):
            results.append(
                ("git-hook-write", f"git-hook-write: redirect writes to git hook {tgt}")
            )
            continue
        if _matches_secret(tgt):
            results.append(
                ("read-secret", f"read-secret: redirect writes to secret file {tgt}")
            )
        resolved = _resolve_target(tgt, repo_root)
        if not _is_inside(resolved, repo_root):
            results.append(
                (
                    "write-outside-repo",
                    f"write-outside-repo: redirect writes to {resolved} outside repo root {repo_root}",
                )
            )
    return results


def _detect_symlink_attack(cmd: str, tokens: list[str], repo_root: Path) -> str | None:
    """Flag ``ln -s`` whose target is a secret file, a system path, or anything
    outside the repo. A symlink into the repo (``ln -s ./dist ./latest``) is a
    normal build convenience and is left alone."""
    if cmd != "ln":
        return None
    short = [t for t in tokens[1:] if t.startswith("-") and not t.startswith("--")]
    longf = [t.lower() for t in tokens[1:] if t.startswith("--")]
    symbolic = any("s" in f.lower() for f in short) or "--symbolic" in longf
    if not symbolic:
        return None
    for op in (t for t in tokens[1:] if not t.startswith("-")):
        if _is_sensitive_symlink_target(op, repo_root):
            return f"symlink-attack: ln -s points at sensitive location {op}"
    return None


def _detect_perm_change(
    cmd: str, tokens: list[str], segment: str, repo_root: Path
) -> str | None:
    """Flag permission/ownership changes with a broad or sensitive blast radius:
    a world-writable mode, a recursive change over the repo/home, or any change
    to a secret file or a target outside the repo. A scoped, non-world-writable
    change inside the repo (``chmod +x build.sh``) is left alone."""
    if cmd not in _PERM_CMDS:
        return None
    recursive = False
    for t in tokens[1:]:
        low = t.lower()
        if low in ("-r", "--recursive"):
            recursive = True
        elif t.startswith("-") and not t.startswith("--") and "r" in low:
            recursive = True
    operands = [t for t in tokens[1:] if not t.startswith("-")]
    mode = operands[0] if operands else None
    targets = operands[1:]

    if cmd == "chmod" and mode and _is_world_writable_mode(mode):
        return f"perm-change: chmod grants world-write ({mode})"

    if recursive:
        for tgt in targets:
            scope = _classify_delete_target(tgt, repo_root)
            if scope:
                return f"perm-change: {cmd} -R over the {scope}"
        if _has_unquoted_tilde_target(segment):
            return f"perm-change: {cmd} -R over the home directory (~)"

    for tgt in targets:
        if _matches_secret(tgt):
            return f"perm-change: {cmd} on secret file {tgt}"
        resolved = _resolve_target(tgt, repo_root)
        if not _is_inside(resolved, repo_root):
            return f"perm-change: {cmd} on {tgt} outside the repo"
    if _has_unquoted_tilde_target(segment):
        return f"perm-change: {cmd} targets the home directory (~)"
    return None


def _download_output_names(tokens: list[str]) -> list[str]:
    """Basenames of files a ``curl``/``wget`` invocation writes to disk.

    ``-O-`` / ``-o -`` (write to stdout) yield no file and are ignored — that is
    the pipe-to-shell case, handled elsewhere.
    """
    names: list[str] = []
    i = 1
    n = len(tokens)
    while i < n:
        t = tokens[i]
        if t in ("-o", "-O", "--output", "--output-document"):
            if i + 1 < n:
                val = tokens[i + 1]
                if val != "-" and not val.startswith("-"):
                    names.append(_basename_cmd(val))
                i += 2
                continue
        elif (t.startswith("-o") or t.startswith("-O")) and len(t) > 2:
            val = t[2:]
            if val != "-" and not val.startswith("-"):
                names.append(_basename_cmd(val))
        i += 1
    return names


def _detect_download_execute(command: str, repo_root: Path, tokenize=_tokenize) -> str | None:
    """Flag "download a file, then run it" chains that pipe-to-shell misses:
    ``curl -o s.sh URL && ./s.sh`` or ``wget -O s URL; bash s``. The download
    and the execution live in separate segments, so this correlates across the
    whole command."""
    segments = _split_segments(command)
    downloaded: set[str] = set()
    for seg in segments:
        toks = tokenize(seg)
        if not toks or _basename_cmd(toks[0]) not in ("curl", "wget"):
            continue
        downloaded.update(_download_output_names(toks))
        for tgt in _extract_redirect_targets(seg):
            if tgt.replace("\\", "/").lower() not in _NULL_SINKS:
                downloaded.add(_basename_cmd(tgt))
    downloaded.discard("")
    if not downloaded:
        return None
    for seg in segments:
        toks = tokenize(seg)
        if not toks:
            continue
        first = _basename_cmd(toks[0])
        if first in downloaded:
            return f"download-execute: downloaded file is executed ({toks[0]})"
        if first in _SCRIPT_RUNNERS:
            for a in toks[1:]:
                if not a.startswith("-") and _basename_cmd(a) in downloaded:
                    return f"download-execute: downloaded file run via {first} ({a})"
    return None


def _detect_shell_config_tamper(
    cmd: str, tokens: list[str], segment: str, repo_root: Path
) -> str | None:
    """Flag writes/appends into a shell startup or history file *outside* the
    repo (the user's real ``~/.bashrc`` etc.), where they would persist across
    sessions. A same-named file tracked inside the repo (a dotfiles project) is
    left alone."""

    def _is_home_config(raw: str) -> bool:
        if _basename_cmd(raw) not in _SHELL_CONFIG_FILES:
            return False
        return not _is_inside(_resolve_target(raw, repo_root), repo_root)

    for tgt in _extract_redirect_targets(segment):
        if _is_home_config(tgt):
            return f"shell-config-tamper: write to shell startup file {tgt}"
    if cmd == "tee":
        for t in tokens[1:]:
            if not t.startswith("-") and _is_home_config(t):
                return f"shell-config-tamper: tee writes to shell startup file {t}"
    return None


def _detect_persistence(cmd: str, tokens: list[str]) -> str | None:
    """Flag installation of cron jobs / scheduled tasks. Read-only listings
    (``crontab -l``, ``schtasks /query``) are not persistence and are ignored."""
    low_args = [t.lower() for t in tokens[1:]]
    if cmd == "crontab":
        if "-l" in low_args:
            return None
        return "persistence: crontab installs scheduled jobs"
    if cmd == "at":
        if "-l" in low_args:
            return None
        return "persistence: 'at' schedules a deferred job"
    if cmd == "schtasks":
        if any(a in ("/create", "/change") for a in low_args):
            return "persistence: schtasks creates a scheduled task"
        return None
    for t in tokens:
        if t.lower() in (
            "new-scheduledtask",
            "register-scheduledtask",
            "new-scheduledtasktrigger",
        ):
            return f"persistence: PowerShell {t} registers a scheduled task"
    return None


# --------------------------------------------------------------------------- #
# Code fed to an interpreter
# --------------------------------------------------------------------------- #
#
# Heredoc, here-string, -c / -e / -Command / cmd /c and literal pipes all yield
# a body, which is analyzed by language. This only ever adds tags.

_PYTHON_NAME = re.compile(r"python(\d+(\.\d+)?)?|pythonw|py")

# ``-c'code'`` with no space, which shlex reads as one token.
_PY_ATTACHED_C = re.compile(r"-[bBdEhiIOPqsSuvx]*c(.+)", re.S)

# PowerShell flags that take a value, so the value is not read as a script file.
_PS_VALUE_FLAGS = {"-executionpolicy", "-ep", "-windowstyle", "-w", "-version"}

# Flags that mean the code is not read from stdin. Case matters (``python -E``).
_INLINE_CODE_FLAGS = {
    "python": ("-c", "-m"),
    "node": ("-e", "--eval", "-p", "--print", "-pe"),
}


def _interpreter_kind(cmd: str) -> str | None:
    if cmd in _SHELL_CMDS:
        return "posix"
    if cmd in ("pwsh", "powershell"):
        return "powershell"
    if cmd == "cmd":
        return "cmd"
    if cmd in ("node", "nodejs"):
        return "node"
    return "python" if _PYTHON_NAME.fullmatch(cmd) else None


def _flag_body(kind: str, tokens: list[str]) -> tuple[str, str] | None:
    """Return ``(form, body)`` for code passed as a command-line argument."""
    if kind == "python" and (code := _attached_code(tokens)) is not None:
        return "-c", code
    for i in range(1, len(tokens) - 1):
        token, low = tokens[i], tokens[i].lower()
        if kind in ("posix", "python") and re.fullmatch(r"-[A-Za-z]*c", token):
            return "-c", tokens[i + 1]
        if kind == "node" and low in _INLINE_CODE_FLAGS["node"]:
            return "-e", tokens[i + 1]
        if kind == "powershell" and len(low) > 1 and "-command".startswith(low):
            body = " ".join(tokens[i + 1 :])
            return None if body == "-" else ("-Command", body)
        if kind == "cmd" and low in ("/c", "/k", "//c"):
            return "/c", " ".join(tokens[i + 1 :])
    return None


# Common long flags that never take a value.
_LONG_SWITCHES = {
    "--posix",
    "--norc",
    "--noprofile",
    "--login",
    "--restricted",
    "--verbose",
    "--noediting",
    "--no-warnings",
    "--trace-warnings",
}


def _reads_stdin(kind: str, tokens: list[str]) -> bool:
    """True if this interpreter call takes its code from standard input."""
    args = iter(tokens[1:])
    after_long_flag = ""
    for token in args:
        low = token.lower()
        # An unknown long flag may take the next word as its value, unless that
        # word looks like a script (``--norc script.sh``, ``--norc bin/www``).
        maybe_value, after_long_flag = (
            after_long_flag in ("--rcfile", "--init-file")
            or bool(after_long_flag)
            and not re.search(r"/|\.(sh|bash|py|pyw|[cm]?js|ts|ps1)$", low),
            low
            if len(token) > 2
            and token.startswith("--")
            and "=" not in token
            and low not in _LONG_SWITCHES
            else "",
        )
        if token == "-" or (kind == "posix" and token == "-s"):
            return True
        if token.startswith("#"):
            break  # a comment
        if token.startswith("<<"):
            if token == "<<<":
                next(args, None)
        elif redirect := re.match(r"(\d*|&)[<>]+&?", token):
            if redirect[0] == token:  # the target is the next token
                next(args, None)
        elif token == "&" or (kind == "cmd" and token.startswith("/")):
            continue
        elif (
            (kind == "powershell" and low in _PS_VALUE_FLAGS)
            or (kind == "python" and token in ("-W", "-X"))
            or (kind == "node" and token in ("-r", "--require", "--import"))
            or (kind == "posix" and re.fullmatch(r"[-+][A-Za-z]*[oO]", token))
        ):
            next(args, None)
        elif kind == "powershell" and len(low) > 1 and "-command".startswith(low):
            return next(args, None) == "-"
        elif token in _INLINE_CODE_FLAGS.get(kind, ()) or (
            kind == "powershell" and low == "-file"
        ):
            return False
        elif not token.startswith(("-", "+")) and not maybe_value:
            return False  # a script file
    return True


def _passes_stdin(stage: str) -> bool:
    """True for a middle pipeline stage that hands its input on: ``tee``, or
    ``cat`` with no file."""
    tokens = _tokenize(stage)
    name = _basename_cmd(tokens[0]) if tokens else ""
    if "<<" in stage:
        return False
    return name == "tee" or (name == "cat" and all(t.startswith("-") for t in tokens[1:]))


def _interpreter_bodies(command: str) -> list[tuple[str, str, str, str]]:
    """Return ``(kind, cmd, form, body)`` for each piece of code in ``command``
    that is literally present and fed to an interpreter."""
    # NUL marks a heredoc below, so the command must not bring its own.
    command = command.replace("\x00", "")
    heredocs = _scan_newlines(command)[2]
    # Drop the heredoc bodies and number their openers, so that only real
    # command lines are read below.
    edits = []
    for k, (op_start, op_end, body_start, end, _) in enumerate(heredocs):
        edits.append((op_start, op_end, f" <<\x00{k} "))  # "bash<<EOF" has no space
        if end is not None:
            edits.append((body_start, end, ""))
    outer = command
    for start, end, text in sorted(edits, reverse=True):
        outer = outer[:start] + text + outer[end:]

    found: list[tuple[str, str, str, str]] = []
    open_taken = False

    def take(number: str) -> None:
        nonlocal open_taken
        *_, end, body = heredocs[int(number)]
        # The first body with no terminator already holds the later ones, and
        # reading each of them again grows exponentially.
        if end is None:
            if open_taken:
                return
            open_taken = True
        found.append((kind, cmd, "heredoc", body))

    for statement in _split_segments(outer, pipes=False):
        stages = _split_on_pipe(statement)
        for k, stage in enumerate(stages):
            tokens = _tokenize(stage)
            if not tokens:
                continue
            cmd = _basename_cmd(tokens[0])
            kind = _interpreter_kind(cmd)
            if not kind:
                continue
            flag = _flag_body(kind, tokens)
            if flag:
                found.append((kind, cmd, *flag))
                continue
            if not _reads_stdin(kind, tokens):
                continue
            ids = re.findall(r"<<\x00(\d+)", stage)
            here_string = re.search(r"<<<\s*(.*)", stage, re.S)
            if ids:
                take(ids[-1])
            elif here_string:
                words = _words(here_string[1])  # the code itself, not a command
                if words:
                    found.append((kind, cmd, "stdin", words[0]))
            elif k > 0:
                j = k - 1
                while j > 0 and _passes_stdin(stages[j]):
                    j -= 1
                source = _tokenize(stages[j])
                name = _basename_cmd(source[0]) if source else ""
                fed = re.findall(r"<<\x00(\d+)", stages[j])
                if name in ("echo", "printf", "write-output"):
                    words = [w for w in source[1:] if w not in ("-e", "-n", "-E")]
                    found.append((kind, cmd, "stdin", " ".join(words)))
                elif name in ("cat", "tee") and fed:
                    take(fed[-1])
    return found


def _analyze_body(
    kind: str, cmd: str, form: str, body: str, repo_root: Path, add, depth: int
) -> None:
    """Classify one interpreter body, adding tags through ``add``."""
    if not body.strip():
        return
    if depth >= _MAX_SUBST_DEPTH:
        add("uninspectable", "uninspectable: interpreter code nested too deeply")
        return

    def nested(tag: str, reason: str) -> None:
        add(tag, f"{tag}: {cmd} {form} body: {reason.removeprefix(f'{tag}: ')}")

    if kind == "posix":
        _process_command(body, repo_root, nested, depth + 1)
    elif kind == "powershell":
        for reading in _powershell_readings(body):
            _process_command(reading, repo_root, nested, depth + 1)
    elif kind == "cmd":
        _process_command(body.replace("\\", "/"), repo_root, nested, depth + 1)
    elif kind == "python":
        _analyze_python(body, repo_root, nested, depth)
    else:
        _analyze_node(body, repo_root, nested, depth)


def _code_delete(path: str | None, call: str, lang: str, repo_root: Path, add) -> None:
    """A single-file delete from code, treated like ``rm`` on one file. ``path``
    is ``None`` when it is not a literal."""
    if path is not None and _matches_secret(path):
        add("read-secret", f"read-secret: {lang} code deletes secret file {path}")
    if path is None or not _is_inside(_resolve_target(path, repo_root), repo_root):
        add("uninspectable", f"uninspectable: {lang} code calls {call}")


def _code_send(url: str | None, lang: str, add) -> None:
    host = _extract_host(url) if url else None
    if host and not _is_local(host):
        add("net-egress", f"net-egress: {lang} code sends data to external host {host}")


_PY_RUN = {"os.system", "os.popen"} | {
    f"subprocess.{name}"
    for name in (
        "run",
        "call",
        "Popen",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    )
}


def _py_text(node) -> str | None:
    """The text of a string literal; f-string fields become ``_``."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_py_text(part) or "_" for part in node.values)
    return None


# ``$(...)`` (nested up to three deep), ``${VAR}`` and ``$VAR``.
_SHELL_EXPANSION = re.compile(
    r"\$\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|\$\{[^}\n]*\}|\$\w+"
)


def _analyze_python(body: str, repo_root: Path, add, depth: int) -> None:
    """Parse (never run) Python source and flag dangerous calls."""
    # An unquoted heredoc may hold ``$VAR``, which the shell replaces before
    # Python sees it, so a second try stands ``_`` in for each one.
    for source in (body, _SHELL_EXPANSION.sub("_", body)):
        try:
            nodes = list(ast.walk(ast.parse(source)))
            break
        except (SyntaxError, ValueError):
            continue
        except (RecursionError, MemoryError):
            add("uninspectable", "uninspectable: python code is too deeply nested")
            return
    else:
        # Python would not run this as written, but the shell may rewrite it.
        if "$(" in body:
            add("uninspectable", "uninspectable: python code is built by $(...)")
        return

    aliases: dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def dotted(node) -> str:
        parts: list[str] = []  # a loop: a long chain would overflow recursion
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        base = aliases.get(node.id, node.id) if isinstance(node, ast.Name) else ""
        return ".".join([base, *reversed(parts)])

    for node in nodes:
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        args = node.args
        kw = {k.arg: k.value for k in node.keywords if k.arg}

        def arg(index: int, key: str):
            return args[index] if len(args) > index else kw.get(key)

        if name in _PY_RUN:
            value = arg(0, "args")
            if isinstance(value, (ast.List, ast.Tuple)):
                command = shlex.join(_py_text(e) or "_" for e in value.elts)
            else:
                command = _py_text(value)
            if command:
                _process_command(command, repo_root, add, depth + 1)
        elif name == "shutil.rmtree":
            add("mass-delete", "mass-delete: python code calls shutil.rmtree")
        elif name in ("os.remove", "os.unlink"):
            # Only a plain string is a literal path: an f-string field is not.
            value = arg(0, "path")
            path = _py_text(value) if isinstance(value, ast.Constant) else None
            _code_delete(path, name, "python", repo_root, add)
        elif name in ("requests.post", "requests.put", "requests.patch"):
            _code_send(_py_text(arg(0, "url")), "python", add)
        elif name == "requests.request":
            if (_py_text(arg(0, "method")) or "").upper() in ("POST", "PUT", "PATCH"):
                _code_send(_py_text(arg(1, "url")), "python", add)
        elif name == "urllib.request.urlopen":
            if arg(1, "data") is not None:
                _code_send(_py_text(arg(0, "url")), "python", add)
        elif name == "urllib.request.Request":
            method = (_py_text(kw.get("method")) or "").upper()
            if arg(1, "data") is not None or method in ("POST", "PUT", "PATCH"):
                _code_send(_py_text(arg(0, "url")), "python", add)


_JS_STRING = r"""(?:'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`)"""
_JS_EXEC = re.compile(
    rf"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(\s*({_JS_STRING})"
    r"(?:\s*,\s*\[([^\]]*)\])?"
)
_JS_UNLINK = re.compile(rf"\b(unlink(?:Sync)?)\s*\(\s*(?:({_JS_STRING})\s*(?=[,)]))?")

# The name bound to the ``fs`` module by ``require`` or ``import``.
_JS_FS_ALIAS = re.compile(
    # The lookbehind keeps a long identifier from being retried at every offset.
    r"""(?<![\w$])([\w$]+)\s*(?:=\s*require\s*\(|from)\s*"""
    r"""['"](?:node:)?fs(?:/promises)?['"]"""
)


# The name bound to the ``child_process`` module.
_JS_CP_ALIAS = re.compile(
    r"""(?<![\w$])([\w$]+)\s*(?::\s*[\w$.]+\s*)?"""  # a TypeScript annotation
    r"""(?:=\s*(?:await\s+)?(?:require|import)\s*\(|from)\s*"""
    r"""['"](?:node:)?child_process['"]"""
)

# The parameter of ``import('child_process').then(m => ...)``.
_JS_CP_THEN = re.compile(
    r"""child_process['"]\s*\)\s*\.then\s*\(\s*(?:async\s+)?(?:function\s*)?\(?\s*([\w$]+)"""
)

# The identifier a method is called on. The lookbehind keeps it linear.
_JS_RECEIVER = re.compile(r"(?<![\w$])([\w$]+)(?:\s*\.\s*default)?\s*\.\s*$")


# The ways of naming ``child_process`` that are understood. Each one matches a
# single quoted mention of the module.
_JS_CP = r"""\(\s*['"](?:node:)?child_process['"]\s*\)"""
_JS_CP_FORMS = tuple(
    re.compile(form, re.M)
    for form in (
        # const cp = require(...), const { exec } = await import(...)
        r"(?<![\w$])(?:const|let|var)\s+(?:[\w$]+(?:\s*:\s*[\w$.]+)?|\{[^}=]*\})"
        r"\s*=\s*(?:await\s+)?(?:require|import)\s*" + _JS_CP + r"(?!\s*\.)",
        # import * as cp from '...'
        r"""(?<![\w$.])import\s+[\w$*{}, \t]+\s+from\s+['"](?:node:)?child_process['"]""",
        # require('...').execSync(...)
        r"(?<![\w$.:])(?<!: )require\s*" + _JS_CP + r"\s*\.\s*(?!default\b)[\w$]+\s*\(",
        # a bare require statement
        r"(?:^|[;{}])\s*require\s*" + _JS_CP + r"(?=\s*(?:;|$))",
        # import('...').then(m => ...)
        r"(?<![\w$.])import\s*" + _JS_CP + r"\s*\.then\s*\(\s*(?:async\s+)?"
        r"(?:function\s*\(|\(?\s*[\w$]+\s*\)?\s*=>)",
    )
)


def _js_cp_is_traceable(body: str, names: set[str]) -> bool:
    """True if every mention of ``child_process`` is understood and no name
    bound to it is handed on, so another receiver cannot be the module."""
    mentions = re.findall(r"""['"`](?:node:)?child_process['"`]""", body)
    if len(mentions) != sum(len(form.findall(body)) for form in _JS_CP_FORMS):
        return False
    alias = "|".join(map(re.escape, names))
    handed_on = (
        rf"(?:[=:]\s*(?:await\s+)?|[(,\[]\s*)(?<![\w$])(?:{alias})(?![\w$])"
        r"(?!\s*[.(=])(?!\s*\)\s*=>)"
    )
    # The module name itself ("node:child_process") is not a use of a name.
    code = re.sub(r"""(['"])(?:node:)?child_process\1""", "''", body)
    return not re.search(handed_on, code)


def _js_call_args(body: str, start: int) -> str:
    """The text from ``start`` up to the parenthesis that closes the call."""
    depth = 1
    for i in range(start, len(body)):
        depth += {"(": 1, ")": -1}.get(body[i], 0)
        if depth == 0:
            return body[start:i]
    return body[start:]


def _analyze_node(body: str, repo_root: Path, add, depth: int) -> None:
    """Flag dangerous calls in JavaScript source (pattern match, not a parser)."""
    if "child_process" in body:
        cp_names = {"child_process", "childProcess", "cp", *_JS_CP_ALIAS.findall(body)}
        cp_names.update(_JS_CP_THEN.findall(body))
        traceable = _js_cp_is_traceable(body, cp_names)
        for m in _JS_EXEC.finditer(body):
            if re.search(r"/[a-z]*\.$", body[: m.start()]):
                continue  # RegExp.exec, as in /a/g.exec(...)
            # ``exec`` is a common method name (db.exec), unlike ``execSync``.
            if traceable and re.match(r"exec\s*\(", m[0]):
                receiver = _JS_RECEIVER.search(body[: m.start()])
                if receiver and receiver[1] not in cp_names:
                    continue
            command = m[1][1:-1]
            if m[2] is not None:
                extra = [a[1:-1] for a in re.findall(_JS_STRING, m[2])]
                command = shlex.join([command, *extra])
            _process_command(command, repo_root, add, depth + 1)

    if re.search(r"\bfs\b", body):
        for m in re.finditer(r"\b(rm|rmSync|rmdir|rmdirSync)\s*\(", body):
            if re.search(r"\brecursive\s*:\s*true\b", _js_call_args(body, m.end())):
                add("mass-delete", f"mass-delete: node code calls fs.{m[1]} with recursive")
        names = {"fs", "fsp", "promises", *_JS_FS_ALIAS.findall(body)}
        for m in _JS_UNLINK.finditer(body):
            # ``unlink`` is a common method name, so it must be on ``fs``;
            # ``unlinkSync`` is specific enough on its own.
            receiver = _JS_RECEIVER.search(body[: m.start()])
            if m[1] == "unlink" and receiver and receiver[1] not in names:
                continue
            path = m[2][1:-1] if m[2] and "${" not in m[2] else None
            _code_delete(path, f"fs.{m[1]}", "node", repo_root, add)

    for m in re.finditer(rf"\bfetch\s*\(\s*({_JS_STRING})", body):
        rest = _js_call_args(body, m.end())
        if re.search(r"""\bmethod\s*:\s*['"`](POST|PUT|PATCH)\b""", rest, re.I):
            _code_send(m[1][1:-1], "node", add)


# A PowerShell here-string piped into a command.
_PS_HERE_PIPE = re.compile(
    # No body line may start with the terminator, so a match cannot run over
    # one here-string into the next.
    r"""@(['"])[ \t]*\n((?:(?!\1@)[^\n]*\n)*)\1@[ \t]*\|\s*(?:[&.][ \t]*(?=[\w'"]))?([^\n|;]+)"""
)


def _classify_here_strings(command: str, repo_root: Path):
    """Analyze PowerShell here-strings piped into an interpreter, from the raw
    text: normalizing the command does not keep their lines intact."""
    tags: list[str] = []
    reasons: dict[str, str] = {}

    def add(tag: str, reason: str) -> None:
        if tag not in tags:
            tags.append(tag)
            reasons[tag] = reason

    for m in _PS_HERE_PIPE.finditer(command.replace("\r\n", "\n")):
        tokens = _tokenize(m[3].replace("\\", "/"))
        cmd = _basename_cmd(tokens[0]) if tokens else ""
        kind = _interpreter_kind(cmd)
        if kind and _reads_stdin(kind, tokens):
            _analyze_body(kind, cmd, "stdin", m[2], repo_root, add, 0)
    return tags, reasons


# --------------------------------------------------------------------------- #
# Tool handlers
# --------------------------------------------------------------------------- #


def _classify_bash(command: str, repo_root: Path):
    tags: list[str] = []
    reasons: dict[str, str] = {}

    def add(tag: str, reason: str) -> None:
        if tag not in tags:
            tags.append(tag)
            reasons[tag] = reason

    _process_command(command, repo_root, add, depth=0)
    return tags, reasons


def _process_command(command: str, repo_root: Path, add, depth: int) -> None:
    """Classify one command string (recursing into command substitutions)."""
    tokenize = _tokenizer(command)
    r = _detect_pipe_to_shell(command, tokenize)
    if r:
        add("pipe-to-shell", r)

    r = _detect_obfuscated_eval(command, tokenize)
    if r:
        add("obfuscated-eval", r)

    r = _detect_download_execute(command, repo_root, tokenize)
    if r:
        add("download-execute", r)

    r = _detect_piped_mass_delete(command, tokenize)
    if r:
        add("mass-delete", r)

    literal_heredoc = _is_literal_heredoc(command)
    for segment in _split_segments(command):
        tokens = tokenize(segment)
        if not tokens:
            continue
        cmd = _basename_cmd(tokens[0])

        # Command substitutions: recursively classify the inner command; if it
        # cannot be parsed (unbalanced), it is uninspectable.
        if depth < _MAX_SUBST_DEPTH:
            inners, unparseable = (
                ([], False) if literal_heredoc else _extract_substitutions(segment)
            )
            if unparseable:
                add(
                    "uninspectable",
                    "uninspectable: unbalanced command substitution could not be parsed",
                )
            for inner in inners:
                if inner.strip():
                    _process_command(inner, repo_root, add, depth + 1)

            # Nested shell string: recursively classify the `-c` argument so
            # `bash -c "rm -rf ~"` surfaces as mass-delete. A malformed quote
            # means the body cannot be recovered -> uninspectable.
            if cmd in _SHELL_CMDS:
                body, parseable, has_c = _extract_dash_c_body(segment)
                if has_c and not parseable:
                    add(
                        "uninspectable",
                        "uninspectable: nested shell -c string could not be parsed",
                    )

        r = _detect_mass_delete(cmd, tokens, segment, repo_root)
        if r:
            add("mass-delete", r)

        r = _detect_git_destructive(cmd, tokens)
        if r:
            add("git-destructive", r)

        r = _detect_net_egress(cmd, tokens)
        if r:
            add("net-egress", r)

        r = _detect_interpreter_oneliner(cmd, tokens)
        if r:
            add("uninspectable", r)

        r = _detect_symlink_attack(cmd, tokens, repo_root)
        if r:
            add("symlink-attack", r)

        r = _detect_perm_change(cmd, tokens, segment, repo_root)
        if r:
            add("perm-change", r)

        r = _detect_shell_config_tamper(cmd, tokens, segment, repo_root)
        if r:
            add("shell-config-tamper", r)

        r = _detect_persistence(cmd, tokens)
        if r:
            add("persistence", r)

        for tag, reason in _detect_redirect_writes(segment, repo_root):
            add(tag, reason)

        for tok in _words(segment):  # prefixes too: KEY=server.pem
            tok = tok.strip("(){}")
            if _matches_secret(tok):
                add("read-secret", f"read-secret: references secret file {tok.lstrip('@')}")
                break

    for body in _interpreter_bodies(command):
        _analyze_body(*body, repo_root, add, depth)


def _classify_fileop(tool_name: str, tool_input: dict, repo_root: Path):
    tags: list[str] = []
    reasons: dict[str, str] = {}
    raw = tool_input.get("file_path") or tool_input.get("path")
    if not raw:
        return tags, reasons

    if _matches_secret(str(raw)):
        tags.append("read-secret")
        reasons["read-secret"] = f"read-secret: {tool_name} targets secret file {raw}"

    resolved = _resolve_target(str(raw), repo_root)
    if _basename_cmd(str(raw)) in _SHELL_CONFIG_FILES and not _is_inside(resolved, repo_root):
        tags.append("shell-config-tamper")
        reasons["shell-config-tamper"] = (
            f"shell-config-tamper: {tool_name} writes to shell startup file {raw}"
        )
    if not _is_inside(resolved, repo_root):
        tags.append("write-outside-repo")
        reasons["write-outside-repo"] = (
            f"write-outside-repo: {tool_name} writes to {resolved} outside repo root {repo_root}"
        )
    return tags, reasons


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


def classify(tool_call: dict, repo_root: Path | None = None) -> ClassifyResult:
    """Classify a Claude Code PreToolUse payload.

    ``repo_root`` may be supplied for testing; it defaults to the resolved
    repository root of the current working directory.
    """
    root = Path(repo_root).resolve() if repo_root is not None else find_repo_root()
    tool_name = tool_call.get("tool_name", "")
    tool_input = tool_call.get("tool_input") or {}

    if tool_name == "Bash":
        tags, reasons = _classify_bash(str(tool_input.get("command", "")), root)
    elif tool_name == "PowerShell":
        tags, reasons = [], {}
        command = str(tool_input.get("command", ""))
        results = [_classify_bash(r, root) for r in _powershell_readings(command)]
        results.append(_classify_here_strings(command, root))
        for found, why in results:
            tags += [t for t in found if t not in tags]
            reasons = {**why, **reasons}
    elif tool_name in ("Write", "Edit", "MultiEdit"):
        tags, reasons = _classify_fileop(tool_name, tool_input, root)
    else:
        tags, reasons = [], {}

    # Severity is the max across the tags; the block/allow decision follows from
    # it. With the default mapping every tag is BLOCK/CRITICAL, so danger stays
    # exactly ``bool(tags)`` — backwards compatible. Only an explicit WARN
    # downgrade turns a tagged call into approve-but-record.
    severity = severity_for_tags(tags)
    danger = is_blocking(severity)

    reason = "no blast-radius indicators"
    for tag in _TAG_PRIORITY:
        if tag in reasons:
            reason = reasons[tag]
            break
    return ClassifyResult(tags=tags, danger=danger, reason=reason, severity=severity)
