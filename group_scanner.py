from __future__ import annotations

try:
    import grp
except ImportError:  # Windows does not provide the grp module.
    grp = None  # type: ignore[assignment]
import platform
from typing import Any

from utils import as_list, run_powershell_json


def scan_groups() -> dict[str, Any]:
    """List local groups and their members; membership alone is not an alert."""
    if platform.system() == "Windows":
        script = r"""
$ErrorActionPreference = 'Stop'
$items = @(Get-LocalGroup | ForEach-Object {
    $g = $_
    $members = @()
    $memberError = $null
    try {
        $members = @(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{
                name = [string]$_.Name
                sid = [string]$_.SID
                object_class = [string]$_.ObjectClass
            }
        })
    } catch { $memberError = $_.Exception.Message }
    [PSCustomObject]@{
        name = [string]$g.Name
        sid = [string]$g.SID
        is_privileged = ([string]$g.SID -eq 'S-1-5-32-544')
        members = $members
        member_error = $memberError
    }
})
ConvertTo-Json -InputObject $items -Depth 7 -Compress
"""
        try:
            return {"platform": "Windows", "items": as_list(run_powershell_json(script)), "error": None}
        except Exception as exc:
            return {"platform": "Windows", "items": [], "error": str(exc)}

    items = []
    try:
        if grp is None:
            raise RuntimeError("Bu platformda grp modülü bulunmuyor.")
        for entry in grp.getgrall():
            try:
                group_name = grp.getgrgid(entry.gr_gid).gr_name
            except KeyError:
                group_name = str(entry.gr_gid)
            items.append({
                "name": entry.gr_name,
                "gid": entry.gr_gid,
                "members": list(entry.gr_mem),
                "is_privileged": entry.gr_name in {"sudo", "wheel", "adm", "docker"},
            })
        return {"platform": platform.system(), "items": items, "error": None}
    except Exception as exc:
        return {"platform": platform.system(), "items": items, "error": str(exc)}
