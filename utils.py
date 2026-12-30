from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_DIR = Path(__file__).resolve().parent


def ensure_project_dirs() -> None:
    for name in ("config", "baseline", "logs", "reports"):
        (PROJECT_DIR / name).mkdir(parents=True, exist_ok=True)


def get_logger() -> logging.Logger:
    ensure_project_dirs()
    logger = logging.getLogger("security_audit")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    file_handler = logging.FileHandler(PROJECT_DIR / "logs" / "audit.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


def powershell_executable() -> str | None:
    return shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")


def run_powershell_json(script: str, env: dict[str, str] | None = None, timeout: int = 120) -> Any:
    """Run a read-only PowerShell query and parse its JSON output."""
    executable = powershell_executable()
    if not executable:
        raise RuntimeError("PowerShell bulunamadı. Windows PowerShell veya PowerShell 7 gerekli.")

    encoded = __import__("base64").b64encode(script.encode("utf-16le")).decode("ascii")
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)

    completed = subprocess.run(
        [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=merged_env,
        check=False,
    )
    stdout = completed.stdout.strip()
    if completed.returncode != 0:
        detail = completed.stderr.strip() or stdout or f"PowerShell çıkış kodu: {completed.returncode}"
        raise RuntimeError(detail)
    if not stdout:
        return []
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PowerShell JSON çıktısı çözümlenemedi: {stdout[:500]}") from exc


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]
