from __future__ import annotations

import hashlib
import json
import os
import platform
try:
    import pwd
except ImportError:  # Windows does not provide the pwd module.
    pwd = None  # type: ignore[assignment]
try:
    import grp
except ImportError:  # Windows does not provide the grp module.
    grp = None  # type: ignore[assignment]
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from utils import as_list, run_powershell_json


def _iso_timestamp(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).astimezone().isoformat(timespec="seconds")


def _linux_owner(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        if pwd is None:
            return str(uid)
        return pwd.getpwuid(uid).pw_name
    except (KeyError, ImportError):
        return str(uid)


def _linux_group(gid: int | None) -> str | None:
    if gid is None:
        return None
    try:
        if grp is None:
            return str(gid)
        return grp.getgrgid(gid).gr_name
    except (KeyError, ImportError):
        return str(gid)


def _sha256(path: Path) -> tuple[str | None, str | None]:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest(), None
    except (OSError, PermissionError) as exc:
        return None, str(exc)


def _is_critical_candidate(path: Path) -> tuple[bool, bool]:
    """Return (critical, sensitive) without assuming a file is safe from its name alone."""
    text = os.path.normcase(str(path.resolve(strict=False)))
    name = path.name.lower()
    sensitive = name in {"config.ini", "private.key", "id_rsa", "id_ed25519", "server.key"} or path.suffix.lower() in {".key", ".pem", ".p12", ".pfx"}
    critical = name == "config.ini" or sensitive

    if platform.system() == "Windows":
        roots = []
        windir = os.environ.get("WINDIR", r"C:\Windows")
        roots.extend([
            os.path.join(windir, "System32", "config"),
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramData", r"C:\ProgramData"),
        ])
        for root in roots:
            if root and (text == os.path.normcase(os.path.abspath(root)) or text.startswith(os.path.normcase(os.path.abspath(root)) + os.sep)):
                critical = True
                break
    else:
        protected = {
            "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers",
            "/etc/hosts", "/etc/crontab", "/root", "/tmp",
        }
        normalized = os.path.realpath(str(path))
        if normalized in protected or normalized.startswith("/root/"):
            critical = True
        if str(path).startswith("/home/") and "/.ssh/" in str(path):
            sensitive = sensitive or name.startswith("id_")
    return critical, sensitive


def _collect_windows_acls(paths: list[str]) -> tuple[dict[str, dict[str, Any]], list[dict[str, str]]]:
    if not paths:
        return {}, []

    path_file = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as handle:
            json.dump(paths, handle, ensure_ascii=False)
            path_file = handle.name

        script = r"""
$ErrorActionPreference = 'Stop'
$paths = @(Get-Content -Raw -Encoding UTF8 -LiteralPath $env:SECURITY_AUDIT_PATHS_FILE | ConvertFrom-Json)
$results = @(foreach ($p in $paths) {
    try {
        $acl = Get-Acl -LiteralPath $p -ErrorAction Stop
        $entries = @(foreach ($ace in $acl.Access) {
            $sidValue = $null
            try { $sidValue = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
            [PSCustomObject]@{
                identity = [string]$ace.IdentityReference
                sid = $sidValue
                rights = [string]$ace.FileSystemRights
                access_type = [string]$ace.AccessControlType
                inherited = [bool]$ace.IsInherited
                inheritance_flags = [string]$ace.InheritanceFlags
                propagation_flags = [string]$ace.PropagationFlags
            }
        })
        [PSCustomObject]@{ path = [string]$p; owner = [string]$acl.Owner; access = $entries; error = $null }
    } catch {
        [PSCustomObject]@{ path = [string]$p; owner = $null; access = @(); error = $_.Exception.Message }
    }
})
ConvertTo-Json -InputObject $results -Depth 9 -Compress
"""
        raw = run_powershell_json(script, env={"SECURITY_AUDIT_PATHS_FILE": path_file}, timeout=180)
        mapping: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, str]] = []
        for item in as_list(raw):
            if not isinstance(item, dict):
                continue
            key = os.path.normcase(os.path.abspath(str(item.get("path", ""))))
            item["access"] = as_list(item.get("access"))
            mapping[key] = item
            if item.get("error"):
                errors.append({"path": str(item.get("path", "")), "error": str(item["error"])})
        return mapping, errors
    except Exception as exc:
        return {}, [{"path": "<PowerShell ACL taraması>", "error": str(exc)}]
    finally:
        if path_file:
            try:
                os.unlink(path_file)
            except OSError:
                pass


def scan_directory(root: str | Path, include_acl: bool = True) -> dict[str, Any]:
    """Read-only inventory of files/directories under root."""
    root_path = Path(root).expanduser().resolve(strict=False)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []

    if not root_path.exists():
        return {"root": str(root_path), "records": [], "errors": [{"path": str(root_path), "error": "Tarama yolu bulunamadı."}]}

    def on_walk_error(exc: OSError) -> None:
        errors.append({"path": getattr(exc, "filename", None) or str(root_path), "error": str(exc)})

    # Include the selected root directory itself in the inventory as well.
    try:
        root_info = root_path.lstat()
        root_mode = stat.S_IMODE(root_info.st_mode)
        root_critical, root_sensitive = _is_critical_candidate(root_path)
        root_is_symlink = stat.S_ISLNK(root_info.st_mode)
        records.append({
            "path": str(root_path),
            "relative_path": ".",
            "type": "symlink" if root_is_symlink else ("directory" if stat.S_ISDIR(root_info.st_mode) else "file"),
            "inode": int(root_info.st_ino) if getattr(root_info, "st_ino", None) is not None else None,
            "uid": int(root_info.st_uid) if hasattr(root_info, "st_uid") else None,
            "gid": int(root_info.st_gid) if hasattr(root_info, "st_gid") else None,
            "owner": _linux_owner(int(root_info.st_uid)) if platform.system() != "Windows" and hasattr(root_info, "st_uid") else None,
            "group": _linux_group(int(root_info.st_gid)) if platform.system() != "Windows" and hasattr(root_info, "st_gid") else None,
            "mode_octal": f"{root_mode:04o}" if platform.system() != "Windows" else None,
            "mode_int": int(root_mode) if platform.system() != "Windows" else None,
            "size": int(root_info.st_size),
            "mtime": _iso_timestamp(root_info.st_mtime),
            "ctime": _iso_timestamp(root_info.st_ctime),
            "sha256": None,
            "hash_error": None,
            "critical": root_critical,
            "sensitive": root_sensitive,
            "special_bits": {
                "suid": bool(root_info.st_mode & stat.S_ISUID),
                "sgid": bool(root_info.st_mode & stat.S_ISGID),
                "sticky": bool(root_info.st_mode & stat.S_ISVTX),
            } if platform.system() != "Windows" else None,
            "acl_owner": None,
            "acl": [],
            "acl_error": None,
            "scan_status": "ok",
        })
    except (OSError, PermissionError) as exc:
        errors.append({"path": str(root_path), "error": str(exc)})

    try:
        walker = os.walk(root_path, topdown=True, followlinks=False, onerror=on_walk_error)
        for current, dirnames, filenames in walker:
            # os.walk lists directory symlinks in dirnames; record them but do not traverse them.
            entries = list(dirnames) + list(filenames)
            for name in entries:
                path = Path(current) / name
                try:
                    info = path.lstat()
                    is_symlink = stat.S_ISLNK(info.st_mode)
                    is_directory = stat.S_ISDIR(info.st_mode) and not is_symlink
                    object_type = "symlink" if is_symlink else ("directory" if is_directory else "file")
                    mode_value = stat.S_IMODE(info.st_mode)
                    critical, sensitive = _is_critical_candidate(path)
                    digest = None
                    hash_error = None
                    if object_type == "file":
                        digest, hash_error = _sha256(path)
                    record: dict[str, Any] = {
                        "path": str(path.resolve(strict=False)) if not is_symlink else str(path.absolute()),
                        "relative_path": str(path.relative_to(root_path)),
                        "type": object_type,
                        "inode": int(info.st_ino) if getattr(info, "st_ino", None) is not None else None,
                        "uid": int(info.st_uid) if hasattr(info, "st_uid") else None,
                        "gid": int(info.st_gid) if hasattr(info, "st_gid") else None,
                        "owner": _linux_owner(int(info.st_uid)) if platform.system() != "Windows" and hasattr(info, "st_uid") else None,
                        "group": _linux_group(int(info.st_gid)) if platform.system() != "Windows" and hasattr(info, "st_gid") else None,
                        "mode_octal": f"{mode_value:04o}" if platform.system() != "Windows" else None,
                        "mode_int": int(mode_value) if platform.system() != "Windows" else None,
                        "size": int(info.st_size),
                        "mtime": _iso_timestamp(info.st_mtime),
                        "ctime": _iso_timestamp(info.st_ctime),
                        "sha256": digest,
                        "hash_error": hash_error,
                        "critical": critical,
                        "sensitive": sensitive,
                        "special_bits": {
                            "suid": bool(info.st_mode & stat.S_ISUID),
                            "sgid": bool(info.st_mode & stat.S_ISGID),
                            "sticky": bool(info.st_mode & stat.S_ISVTX),
                        } if platform.system() != "Windows" else None,
                        "acl_owner": None,
                        "acl": [],
                        "acl_error": None,
                        "scan_status": "ok" if not hash_error else "partial",
                    }
                    records.append(record)
                except (OSError, PermissionError) as exc:
                    errors.append({"path": str(path), "error": str(exc)})

    except Exception as exc:
        errors.append({"path": str(root_path), "error": str(exc)})

    if platform.system() == "Windows" and include_acl and records:
        acl_map, acl_errors = _collect_windows_acls([r["path"] for r in records])
        errors.extend(acl_errors)
        for record in records:
            key = os.path.normcase(os.path.abspath(record["path"]))
            acl_data = acl_map.get(key)
            if acl_data:
                record["acl_owner"] = acl_data.get("owner")
                record["owner"] = acl_data.get("owner")
                record["acl"] = as_list(acl_data.get("access"))
                record["acl_error"] = acl_data.get("error")
                if acl_data.get("error"):
                    record["scan_status"] = "partial"
            else:
                record["acl_error"] = "ACL bilgisi alınamadı."
                record["scan_status"] = "partial"

    records.sort(key=lambda item: item["path"].lower())
    return {"root": str(root_path), "records": records, "errors": errors}
