# Restory
Local-first safety gate + flight recorder for AI coding agents. Python (Typer CLI, FastAPI) + Next.js UI.

## Commands
- Tests: pytest -q (all must pass before saying "done"; show the output)
- Always run tests as: pytest -q -p no:cacheprovider --basetemp="$env:TEMP\pt-$PID"  ($PID gives a new temp dir per shell; fixed dirs and .pytest_cache hit PermissionError on this machine)
## Rules
- Windows-first: every command and path must work in PowerShell.
- The effect classifier is security-critical: every change needs a test for the bypass it handles (red-green).
- Tests must never touch real user repos or shadow-git data outside a temp dir.
- Never commit, tag, push or publish to PyPI. I do that manually.
