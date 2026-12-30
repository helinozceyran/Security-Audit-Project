from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import PROJECT_DIR

REPORTS_DIR = PROJECT_DIR / "reports"


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def build_report(scan_root: str, users: dict[str, Any], groups: dict[str, Any], scan: dict[str, Any], findings: list[dict[str, Any]], baseline_changes: list[dict[str, Any]], baseline_status: str) -> dict[str, Any]:
    records = scan.get("records", [])
    counts = {"Kritik": 0, "Yüksek": 0, "Orta": 0, "İnceleme": 0, "Düşük": 0}
    for finding in findings:
        counts[finding.get("risk", "Düşük")] = counts.get(finding.get("risk", "Düşük"), 0) + 1
    return {
        "generated_at": _now(),
        "platform": users.get("platform"),
        "scan_root": scan_root,
        "baseline_status": baseline_status,
        "summary": {
            "user_count": len(users.get("items", [])),
            "group_count": len(groups.get("items", [])),
            "object_count": len(records),
            "file_count": sum(1 for r in records if r.get("type") == "file"),
            "directory_count": sum(1 for r in records if r.get("type") == "directory"),
            "symlink_count": sum(1 for r in records if r.get("type") == "symlink"),
            "violation_count": len(findings),
            "risk_counts": counts,
            "scan_error_count": len(scan.get("errors", [])),
        },
        "users": users,
        "groups": groups,
        "inventory": records,
        "baseline_changes": baseline_changes,
        "findings": findings,
        "scan_errors": scan.get("errors", []),
    }


def write_reports(report: dict[str, Any]) -> tuple[Path, Path]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = REPORTS_DIR / "security_report.json"
    csv_path = REPORTS_DIR / "security_report.csv"
    with json_path.open("w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)

    fields = ["id", "title", "risk", "path", "reason", "recommendation", "evidence"]
    with csv_path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for finding in report.get("findings", []):
            row = dict(finding)
            row["evidence"] = json.dumps(row.get("evidence"), ensure_ascii=False)
            writer.writerow(row)
    return json_path, csv_path
