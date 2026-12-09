"""Work out which files and line ranges a Pull Request changed.

The agent reviews only added/changed lines so that it reports on the PR, not on
the whole (deliberately vulnerable) codebase. Changed ranges come from a unified
git diff with zero context.
"""
from __future__ import annotations
import os
import re
import subprocess
from dataclasses import dataclass, field

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


@dataclass
class ChangedFile:
    path: str
    added_lines: set = field(default_factory=set)   # new-file line numbers added/changed

    def covers(self, line_start: int, line_end: int) -> bool:
        return any(line_start <= ln <= line_end for ln in self.added_lines) or \
               any(ln in self.added_lines for ln in range(line_start, line_end + 1))


def _run_git(args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)


def diff_range(base: str, head: str, cwd: str) -> str:
    """Return the diff spec, preferring the merge-base (three-dot) form."""
    r = _run_git(["rev-parse", "--verify", base], cwd)
    if r.returncode != 0:
        # base ref not found locally (shallow clone) — fall back to HEAD~ vs HEAD
        return "HEAD~1...HEAD" if _run_git(["rev-parse", "HEAD~1"], cwd).returncode == 0 else ""
    return f"{base}...{head}"


def changed_files(base: str = "origin/main", head: str = "HEAD", cwd: str = ".",
                  include_ext=(".py",)) -> list[ChangedFile]:
    """Parse `git diff --unified=0` to get changed files and their added lines.

    Returns only files whose extension is in `include_ext` (default: Python).
    Raises no exception on a missing base; falls back gracefully.
    """
    spec = diff_range(base, head, cwd)
    base_args = ["diff", "--unified=0", "--no-color"]
    diff = _run_git(base_args + ([spec] if spec else []), cwd).stdout
    # Fall back to a two-dot diff (e.g. when base is a tree with no merge-base).
    if not diff.strip() and spec and "..." in spec:
        a, b = spec.split("...", 1)
        diff = _run_git(base_args + [a, b], cwd).stdout

    files: dict[str, ChangedFile] = {}
    current: ChangedFile | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            path = line[4:].strip()
            if path.startswith("b/"):
                path = path[2:]
            if path == "/dev/null" or not path.endswith(tuple(include_ext)):
                current = None
                continue
            current = files.setdefault(path, ChangedFile(path=path))
        elif line.startswith("@@") and current is not None:
            m = HUNK.match(line)
            if not m:
                continue
            start = int(m.group(1))
            count = int(m.group(2) or "1")
            for ln in range(start, start + max(count, 1)):
                current.added_lines.add(ln)
    # Drop files that ended up with no added lines (pure deletions).
    return [cf for cf in files.values() if cf.added_lines]


def resolve_scope(args, cwd):
    """Decide the review scope from CLI/CI environment.

    Priority: explicit --base/--head > GitHub Actions PR env > local branch vs main.
    Returns (base, head, list[ChangedFile], scope_description).
    """
    base = args.base
    head = args.head or "HEAD"
    if not base:
        gh_base = os.environ.get("GITHUB_BASE_REF")
        if gh_base:
            base = f"origin/{gh_base}"
        else:
            base = "origin/main"
    cfs = changed_files(base, head, cwd)
    scope = f"{base}...{head} ({len(cfs)} changed Python file(s))"
    return base, head, cfs, scope
