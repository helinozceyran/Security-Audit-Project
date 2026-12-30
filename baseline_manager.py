from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import PROJECT_DIR

BASELINE_PATH = PROJECT_DIR / "baseline" / "baseline.json"


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def load_baseline(path: Path = BASELINE_PATH) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def create_snapshot(scan_root: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    entries = {}
    for record in records:
        entries[record["path"]] = {
            "path": record["path"],
            "type": record.get("type"),
            "inode": record.get("inode"),
            "uid": record.get("uid"),
            "gid": record.get("gid"),
            "owner": record.get("owner"),
            "group": record.get("group"),
            "mode_octal": record.get("mode_octal"),
            "critical": bool(record.get("critical")),
            "sensitive": bool(record.get("sensitive")),
            "sha256": record.get("sha256"),
            "acl_hash": _acl_hash(record.get("acl", [])),
        }
    return {"created_at": _now(), "scan_root": scan_root, "entries": entries}


def _acl_hash(acl: Any) -> str | None:
    if not acl:
        return None
    import hashlib
    canonical = json.dumps(acl, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def save_baseline(snapshot: dict[str, Any], path: Path = BASELINE_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix="baseline_", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(snapshot, handle, ensure_ascii=False, indent=2)
        os.replace(temporary_name, path)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def compare_baseline(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, Any]]:
    old_entries = old.get("entries", {})
    new_entries = new.get("entries", {})
    changes: list[dict[str, Any]] = []

    for path in sorted(set(old_entries) - set(new_entries)):
        previous = old_entries[path]
        changes.append({"change": "deleted", "path": path, "critical": bool(previous.get("critical")), "old": previous})

    for path in sorted(set(new_entries) - set(old_entries)):
        current = new_entries[path]
        changes.append({"change": "added", "path": path, "critical": bool(current.get("critical")), "new": current})

    fields = ("inode", "mode_octal", "sha256", "acl_hash")
    for path in sorted(set(old_entries) & set(new_entries)):
        previous = old_entries[path]
        current = new_entries[path]
        is_critical = bool(previous.get("critical") or current.get("critical"))

        # Owner and group events include both readable names and numeric IDs (UID/GID).
        if previous.get("owner") != current.get("owner") or previous.get("uid") != current.get("uid"):
            changes.append({
                "change": "owner", "path": path, "critical": is_critical,
                "old_value": {"name": previous.get("owner"), "uid": previous.get("uid")},
                "new_value": {"name": current.get("owner"), "uid": current.get("uid")},
            })
        if previous.get("group") != current.get("group") or previous.get("gid") != current.get("gid"):
            changes.append({
                "change": "group", "path": path, "critical": is_critical,
                "old_value": {"name": previous.get("group"), "gid": previous.get("gid")},
                "new_value": {"name": current.get("group"), "gid": current.get("gid")},
            })

        for field in fields:
            before, after = previous.get(field), current.get(field)
            if before != after:
                if field in {"sha256", "acl_hash"} and (before is None or after is None):
                    continue
                changes.append({
                    "change": field,
                    "path": path,
                    "critical": is_critical,
                    "old_value": before,
                    "new_value": after,
                })
    return changes
