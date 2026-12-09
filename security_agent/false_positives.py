"""Human-approved false-positive store.

A finding can be suppressed in future reviews only if a human has recorded it
here with `approved: true`, a reason, who approved it, and a scope (the file it
applies to). The agent never writes an approval on its own — approvals are added
by a reviewer via `python -m security_agent approve-fp ...`.
"""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone

DEFAULT_STORE = os.path.join("security_agent", "false_positives.json")


def load(store_path: str = DEFAULT_STORE) -> list[dict]:
    if not os.path.isfile(store_path):
        return []
    try:
        with open(store_path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data.get("false_positives", []) if isinstance(data, dict) else data
    except (json.JSONDecodeError, OSError):
        return []


def save(entries: list[dict], store_path: str = DEFAULT_STORE) -> None:
    os.makedirs(os.path.dirname(store_path) or ".", exist_ok=True)
    with open(store_path, "w", encoding="utf-8") as fh:
        json.dump({"false_positives": entries}, fh, indent=2)
        fh.write("\n")


def is_suppressed(finding, entries: list[dict]) -> tuple[bool, str]:
    """Return (suppressed, reason) if an approved FP matches this finding.

    Match is scoped: fingerprint must match AND the file must be the same, so an
    approval does not silently carry over to an unrelated file.
    """
    for e in entries:
        if not e.get("approved"):
            continue
        if e.get("fingerprint") == finding.fingerprint and e.get("file") == finding.file:
            who = e.get("approved_by", "unknown")
            return True, f"approved false positive ({e.get('reason','no reason')}; by {who})"
    return False, ""


def approve(fingerprint: str, file: str, reason: str, approved_by: str,
            store_path: str = DEFAULT_STORE) -> dict:
    """Record a human approval. Called by the CLI, by a person — not the pipeline."""
    entries = load(store_path)
    entry = {
        "fingerprint": fingerprint,
        "file": file,
        "reason": reason,
        "approved": True,
        "approved_by": approved_by,
        "approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "file",
    }
    # Replace any existing entry for the same (fingerprint, file).
    entries = [e for e in entries
               if not (e.get("fingerprint") == fingerprint and e.get("file") == file)]
    entries.append(entry)
    save(entries, store_path)
    return entry
