from __future__ import annotations

import json
import os
import platform
import stat
from pathlib import Path
from typing import Any

from utils import PROJECT_DIR

RULES_PATH = PROJECT_DIR / "config" / "security_rules.json"


def load_rules(path: Path = RULES_PATH) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _finding(rule_id: str, title: str, risk: str, path: str, reason: str, recommendation: str, evidence: Any = None) -> dict[str, Any]:
    return {
        "id": rule_id,
        "title": title,
        "risk": risk,
        "path": path,
        "reason": reason,
        "recommendation": recommendation,
        "evidence": evidence,
    }


def _mode(record: dict[str, Any]) -> int | None:
    value = record.get("mode_int")
    if value is not None:
        return int(value)
    text = record.get("mode_octal")
    if text:
        try:
            return int(str(text), 8)
        except ValueError:
            return None
    return None


def _is_broad_principal(ace: dict[str, Any], windows_rules: dict[str, Any]) -> bool:
    sid = (ace.get("sid") or "").upper()
    if sid in {str(x).upper() for x in windows_rules.get("broad_principal_sids", [])}:
        return True
    identity = str(ace.get("identity", "")).strip().lower()
    known = {str(x).strip().lower() for x in windows_rules.get("broad_principal_names", [])}
    if identity in known:
        return True
    return identity.endswith("\\users") or identity in {"everyone", "authenticated users", "nt authority\\authenticated users"}


def _is_windows_write(ace: dict[str, Any]) -> bool:
    if str(ace.get("access_type", "Allow")).lower() != "allow":
        return False
    rights = str(ace.get("rights", "")).lower().replace(" ", "")
    return any(token in rights for token in ("write", "modify", "fullcontrol", "delete", "createfiles", "createdirectories", "changepermissions", "takeownership"))


def _is_windows_read(ace: dict[str, Any]) -> bool:
    if str(ace.get("access_type", "Allow")).lower() != "allow":
        return False
    rights = str(ace.get("rights", "")).lower().replace(" ", "")
    return any(token in rights for token in ("read", "readandexecute", "fullcontrol", "modify", "genericread"))


def _check_windows_record(record: dict[str, Any], rules: dict[str, Any]) -> list[dict[str, Any]]:
    findings = []
    windows_rules = rules.get("windows", {})
    acl = record.get("acl", []) or []
    path = str(record.get("path", ""))
    name = Path(path).name.lower()
    sensitive_extensions = {str(x).lower() for x in windows_rules.get("sensitive_extensions", [])}
    sensitive_names = {str(x).lower() for x in windows_rules.get("sensitive_names", [])}
    sensitive = bool(record.get("sensitive")) or name in sensitive_names or Path(name).suffix in sensitive_extensions
    critical = bool(record.get("critical"))

    for ace in acl:
        if not isinstance(ace, dict) or not _is_broad_principal(ace, windows_rules):
            continue
        principal = ace.get("identity") or ace.get("sid") or "Geniş kapsamlı grup"
        evidence = {
            "principal": principal,
            "rights": ace.get("rights"),
            "inherited": ace.get("inherited"),
            "access_type": ace.get("access_type"),
        }
        if _is_windows_write(ace):
            if critical:
                findings.append(_finding(
                    "R001", "Kritik nesnede geniş yazma yetkisi", "Kritik",
                    path,
                    f"{principal} hesabına yazma/değiştirme yetkisi verilmiş. Miras alınan ACE'ler de denetime dahil edildi.",
                    "İlgili ACL girdisini gözden geçir; yalnızca gerekli kullanıcı ve gruplara yazma yetkisi ver. Sistem dizinlerinde varsayılan Windows izinlerini koru.",
                    evidence,
                ))
            else:
                findings.append(_finding(
                    "R011", "Geniş kapsamlı yazma izni", "Orta",
                    path,
                    f"{principal} hesabına geniş yazma/değiştirme yetkisi verilmiş.",
                    "Paylaşım gerekmiyorsa geniş gruba verilen yazma iznini kaldır; gerekiyorsa en az ayrıcalık ilkesini uygula.",
                    evidence,
                ))
        if sensitive and _is_windows_read(ace):
            findings.append(_finding(
                "R002", "Hassas dosyada geniş okuma yetkisi", "Yüksek",
                path,
                f"{principal} hesabı hassas dosyayı okuyabiliyor. ACL mirası da dikkate alındı.",
                "Özel anahtar ve benzeri dosyalarda okuma iznini yalnızca dosyanın sahibi olan kullanıcıya ve zorunlu sistem hesabına sınırla.",
                evidence,
            ))

    if name == "shared" and record.get("type") == "directory":
        broad_write = [ace for ace in acl if isinstance(ace, dict) and _is_broad_principal(ace, windows_rules) and _is_windows_write(ace)]
        if broad_write:
            findings.append(_finding(
                "R006", "Paylaşılan dizinde geniş yazma yetkisi", "Yüksek",
                path,
                "Windows NTFS, Linux'taki sticky bit mekanizmasını birebir kullanmaz; geniş kullanıcı grubuna yazma izni verilmiş.",
                "Dizini kullanan hesapları sınırla ve dosya silme/oluşturma haklarını ayrı ACL girdileriyle değerlendir.",
                [{"principal": a.get("identity"), "rights": a.get("rights"), "inherited": a.get("inherited")} for a in broad_write],
            ))
    return findings


def evaluate(records: list[dict[str, Any]], baseline_changes: list[dict[str, Any]], rules: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    system = platform.system()

    if system == "Windows":
        for record in records:
            findings.extend(_check_windows_record(record, rules))
    else:
        lab = rules.get("lab_policies", {})
        approved_suid = {os.path.realpath(p) for p in rules.get("approved_suid_paths", [])}
        for record in records:
            path = str(record.get("path", ""))
            name = Path(path).name
            mode = _mode(record)
            if mode is None:
                continue

            policy = lab.get(name)
            if policy and record.get("type") in {"file", "directory"}:
                expected = int(str(policy.get("expected_mode", "0")), 8)
                if name == "config.ini" and (mode & 0o022):
                    findings.append(_finding(
                        "R001", "Kritik dosyaya geniş yazma izni", "Kritik",
                        path,
                        f"config.ini izinleri {mode:04o}; beklenen izin {expected:04o}. Grup veya diğer kullanıcılar yazabiliyor.",
                        f"Yalnızca dosya sahibine erişim ver: chmod {policy.get('expected_mode')} \"{path}\".",
                        {"actual_mode": f"{mode:04o}", "expected_mode": f"{expected:04o}"},
                    ))
                elif name == "config.ini" and (mode & 0o077):
                    findings.append(_finding(
                        "R002", "Kritik yapılandırma dosyasında geniş okuma izni", "Yüksek",
                        path,
                        f"config.ini izinleri {mode:04o}; test politikasında grup ve diğer kullanıcı izinleri kapalı olmalı.",
                        f"Yalnızca dosya sahibine erişim ver: chmod {policy.get('expected_mode')} \"{path}\".",
                        {"actual_mode": f"{mode:04o}", "expected_mode": f"{expected:04o}"},
                    ))
                elif name == "private.key" and (mode & 0o077):
                    findings.append(_finding(
                        "R002", "Hassas dosyada yetkisiz okuma/yazma", "Yüksek",
                        path,
                        f"Özel anahtar izinleri {mode:04o}; grup/diğer kullanıcı izinleri sıfır olmalı.",
                        f"Özel anahtar erişimini sahibine sınırla: chmod {policy.get('expected_mode')} \"{path}\".",
                        {"actual_mode": f"{mode:04o}", "expected_mode": f"{expected:04o}"},
                    ))
                elif name == "backup.txt" and mode != expected:
                    findings.append(_finding(
                        "R011", "Yedek dosyası izin politikası ihlali", "Orta",
                        path,
                        f"backup.txt izinleri {mode:04o}; test politikası {expected:04o} bekliyor.",
                        f"Dosya izinlerini test politikasına döndür: chmod {policy.get('expected_mode')} \"{path}\".",
                        {"actual_mode": f"{mode:04o}", "expected_mode": f"{expected:04o}"},
                    ))

            if record.get("type") == "directory" and (name == "shared" or path == "/tmp") and not (mode & stat.S_ISVTX):
                findings.append(_finding(
                    "R006", "Paylaşılan dizinde sticky bit eksik", "Yüksek",
                    path,
                    f"Dizin izinleri {mode:04o}; paylaşılan dizinde sticky bit bulunmuyor.",
                    f"Paylaşılan dizin için uygun sahiplik ve sticky bit ayarla: chmod 1777 \"{path}\" (yalnızca test dizininde).",
                    {"actual_mode": f"{mode:04o}"},
                ))

            if mode & stat.S_ISUID and os.path.realpath(path) not in approved_suid:
                findings.append(_finding(
                    "R005", "Onaylanmamış SUID biti", "Yüksek",
                    path,
                    "Dosyada SUID biti etkin ve yapılandırılmış onay listesinde bulunmuyor.",
                    "Dosyanın SUID gereksinimini doğrula; gerekmiyorsa yetkili yönetici tarafından kaldırılmasını değerlendir.",
                    {"mode": f"{mode:04o}"},
                ))

            if record.get("type") == "file" and name in {"config.ini", "backup.txt", "private.key"} and (mode & 0o111):
                findings.append(_finding(
                    "R009", "Veri dosyasında beklenmeyen çalıştırma izni", "Düşük",
                    path,
                    f"Dosya izinleri {mode:04o}; yapılandırma/yedek/anahtar dosyasında execute biti etkin.",
                    "Dosya çalıştırılabilir değilse execute bitlerini kaldır; gerekli değilse chmod u-x,g-x,o-x uygula.",
                    {"mode": f"{mode:04o}"},
                ))

            # Linux system-file policies from the assignment handout.
            normalized = os.path.realpath(path)
            sys_policy = rules.get("linux_system_policies", {}).get(normalized)
            if sys_policy:
                max_mode = int(str(sys_policy.get("max_mode", sys_policy.get("expected_mode", "0777"))), 8)
                if mode & ~max_mode:
                    findings.append(_finding(
                        "R001" if sys_policy.get("critical", False) else "R011",
                        "Kritik sistem dosyası izin politikası ihlali",
                        "Kritik" if sys_policy.get("critical", False) else "Yüksek",
                        path,
                        f"Mevcut izin {mode:04o}; politika en fazla {max_mode:04o} izin veriyor.",
                        f"İzinleri politika değerine göre yönetici denetiminde düzelt: chmod {sys_policy.get('expected_mode')} \"{path}\". Bu yazılım otomatik düzeltme yapmaz.",
                        {"actual_mode": f"{mode:04o}", "maximum_mode": f"{max_mode:04o}"},
                    ))

    # Baseline events are policy findings; baseline is never silently overwritten.
    for change in baseline_changes:
        kind = change.get("change")
        path = str(change.get("path", ""))
        critical = bool(change.get("critical"))
        if kind == "deleted" and critical:
            findings.append(_finding(
                "R007", "Kritik dosya silinmiş", "Kritik", path,
                "Baseline kaydında bulunan kritik nesne yeni taramada bulunamadı.",
                "Silinme işlemini doğrula; dosyanın meşru şekilde kaldırılmadığını düşünüyorsan olay müdahalesi başlat.",
                change,
            ))
        elif kind == "inode" and critical:
            findings.append(_finding(
                "R008", "Kritik dosyanın inode/nesne kimliği değişmiş", "İnceleme", path,
                "Kritik nesnenin inode/kimlik değeri baseline kaydından farklı.",
                "Dosyanın yeniden oluşturulup oluşturulmadığını ve değişikliğin onaylı olup olmadığını araştır.",
                change,
            ))
        elif kind == "owner":
            findings.append(_finding(
                "R003", "Dosya sahibi değişmiş", "Yüksek", path,
                f"Sahip bilgisi {change.get('old_value')} değerinden {change.get('new_value')} değerine değişti.",
                "Sahiplik değişikliğini yetkili değişiklik kaydıyla karşılaştır.",
                change,
            ))
        elif kind == "group":
            findings.append(_finding(
                "R004", "Dosya grubu değişmiş", "Orta", path,
                f"Grup bilgisi {change.get('old_value')} değerinden {change.get('new_value')} değerine değişti.",
                "Grup değişikliğinin beklenen yönetim işlemi olup olmadığını doğrula.",
                change,
            ))
        elif kind == "mode_octal":
            findings.append(_finding(
                "R011", "Dosya izinleri baseline değerinden değişmiş", "Orta", path,
                f"İzinler {change.get('old_value')} değerinden {change.get('new_value')} değerine değişti.",
                "İzin değişikliğini onaylı değişiklik kaydıyla karşılaştır; otomatik düzeltme yapılmaz.",
                change,
            ))
        elif kind == "acl_hash":
            findings.append(_finding(
                "R012", "Windows ACL değişikliği", "Yüksek" if critical else "Orta", path,
                "NTFS erişim denetim girdileri baseline kaydından farklı.",
                "ACL değişikliğini Get-Acl/icacls çıktısı ve onaylı değişiklik kaydıyla incele.",
                change,
            ))
        elif kind == "sha256":
            findings.append(_finding(
                "R010", "Dosya içerik hash değeri değişmiş", "Kritik" if critical else "Yüksek", path,
                "SHA-256 özeti baseline değerinden farklı; dosya içeriği değişmiş olabilir.",
                "İçerik değişikliğini doğrula ve bilinen güvenilir kopyayla karşılaştır.",
                change,
            ))
        elif kind == "added":
            findings.append(_finding(
                "R013", "Baseline sonrasında yeni nesne", "Düşük", path,
                "Bu nesne baseline oluşturulduktan sonra tarama alanına eklenmiş.",
                "Yeni nesnenin beklenen bir dosya/dizin olup olmadığını doğrula.",
                change,
            ))

    # De-duplicate identical findings caused by multiple matching ACEs/conditions.
    unique: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in findings:
        unique[(item["id"], item["path"], item["reason"])] = item
    return sorted(unique.values(), key=lambda x: ({"Kritik": 0, "Yüksek": 1, "Orta": 2, "İnceleme": 3, "Düşük": 4}.get(x["risk"], 5), x["path"], x["id"]))
