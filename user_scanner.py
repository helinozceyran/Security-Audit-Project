from __future__ import annotations

import platform
try:
    import pwd
except ImportError:  # Windows does not provide the pwd module.
    pwd = None  # type: ignore[assignment]
from typing import Any

from utils import as_list, run_powershell_json


def scan_users() -> dict[str, Any]:
    """List local users. Windows uses read-only LocalAccounts cmdlets."""
    if platform.system() == "Windows":
        script = r"""
$ErrorActionPreference = 'Stop'
$items = @(Get-LocalUser | ForEach-Object {
    [PSCustomObject]@{
        name = [string]$_.Name
        sid = [string]$_.SID
        enabled = [bool]$_.Enabled
        last_logon = if ($_.LastLogon) { $_.LastLogon.ToString('o') } else { $null }
        password_required = [bool]$_.PasswordRequired
    }
})
ConvertTo-Json -InputObject $items -Depth 5 -Compress
"""
        try:
            return {"platform": "Windows", "items": as_list(run_powershell_json(script)), "error": None}
        except Exception as exc:
            return {"platform": "Windows", "items": [], "error": str(exc)}

    items = []
    try:
        if pwd is None:
            raise RuntimeError("Bu platformda pwd modülü bulunmuyor.")
        for entry in pwd.getpwall():
            items.append({
                "name": entry.pw_name,
                "uid": entry.pw_uid,
                "gid": entry.pw_gid,
                "home": entry.pw_dir,
                "shell": entry.pw_shell,
                "is_root": entry.pw_uid == 0,
            })
        return {"platform": platform.system(), "items": items, "error": None}
    except Exception as exc:
        return {"platform": platform.system(), "items": items, "error": str(exc)}
