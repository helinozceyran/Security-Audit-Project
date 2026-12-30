from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from pathlib import Path
from typing import Any

from baseline_manager import BASELINE_PATH, compare_baseline, create_snapshot, load_baseline, save_baseline
from event_monitor import start_watch
from file_scanner import scan_directory
from group_scanner import scan_groups
from report_generator import build_report, write_reports
from security_engine import evaluate, load_rules
from user_scanner import scan_users
from utils import PROJECT_DIR, ensure_project_dirs, get_logger


def create_test_environment() -> Path:
    """Create harmless sample files. On POSIX set the assignment's initial modes."""
    root = PROJECT_DIR / "test_environment"
    shared = root / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    samples = {
        root / "config.ini": "app_mode=demo\nallow_remote=false\n",
        root / "private.key": "THIS_IS_A_DEMO_PLACEHOLDER_NOT_A_REAL_PRIVATE_KEY\n",
        root / "backup.txt": "Örnek yedek dosyası. Gerçek veri içermez.\n",
        shared / "README.txt": "Bu klasör yalnızca güvenlik denemeleri içindir.\n",
    }
    for path, content in samples.items():
        if not path.exists():
            path.write_text(content, encoding="utf-8")

    if os.name != "nt":
        try:
            (root / "config.ini").chmod(0o600)
            (root / "private.key").chmod(0o600)
            (root / "backup.txt").chmod(0o640)
            shared.chmod(0o1777)
        except OSError as exc:
            print(f"Başlangıç izinleri ayarlanamadı: {exc}")
    return root


def _print_scan_result(report: dict[str, Any], json_path: Path, csv_path: Path) -> None:
    summary = report["summary"]
    print("\n========== GÜVENLİK DENETİM RAPORU ==========")
    print(f"İşletim sistemi : {report.get('platform')}")
    print(f"Tarama yolu     : {report.get('scan_root')}")
    print(f"Kullanıcı       : {summary['user_count']}")
    print(f"Grup            : {summary['group_count']}")
    print(f"Dosya           : {summary['file_count']}")
    print(f"Dizin           : {summary['directory_count']}")
    print(f"Sembolik bağ    : {summary['symlink_count']}")
    print(f"İhlal           : {summary['violation_count']}")
    print(f"Tarama hatası   : {summary['scan_error_count']}")
    print(f"Baseline        : {report['baseline_status']}")
    print("\nRisk dağılımı:")
    for risk, count in summary["risk_counts"].items():
        print(f"  {risk:<10} {count}")

    if report["findings"]:
        print("\nBULGULAR:")
        for item in report["findings"]:
            print(f"[{item['risk'].upper()}] {item['id']} - {item['title']}")
            print(f"  Yol      : {item['path']}")
            print(f"  Gerekçe  : {item['reason']}")
            print(f"  Öneri    : {item['recommendation']}")
    else:
        print("\nTanımlı kurallara göre ihlal bulunmadı.")

    if report["scan_errors"]:
        print("\nERİŞİM / TARAMA HATALARI:")
        for error in report["scan_errors"][:20]:
            print(f"  {error.get('path')}: {error.get('error')}")
        if len(report["scan_errors"]) > 20:
            print(f"  ... ve {len(report['scan_errors']) - 20} hata daha. Tam liste JSON raporunda.")

    print("\nRapor dosyaları:")
    print(f"  JSON: {json_path}")
    print(f"  CSV : {csv_path}")
    print("=============================================\n")


def do_scan(args: argparse.Namespace) -> int:
    ensure_project_dirs()
    logger = get_logger()
    scan_root = Path(args.path).expanduser().resolve(strict=False)
    if not scan_root.exists() or not scan_root.is_dir():
        print(f"HATA: Tarama klasörü bulunamadı veya dizin değil: {scan_root}")
        return 2

    logger.info("Tarama başladı | root=%s", scan_root)
    users = scan_users()
    groups = scan_groups()
    scan = scan_directory(scan_root, include_acl=not args.no_acl)

    old_baseline = load_baseline()
    current_snapshot = create_snapshot(str(scan_root), scan["records"])
    baseline_changes: list[dict[str, Any]] = []
    baseline_status = ""

    if scan["errors"] and not scan["records"]:
        baseline_status = "Tarama verisi alınamadı; baseline oluşturulmadı/güncellenmedi"
        logger.warning("Tarama verisi alınamadığı için baseline işlemi atlandı.")
    elif old_baseline is None:
        baseline_status = "İlk baseline oluşturuldu" if not scan["errors"] else "Kısmi tarama; erişilebilen nesneler için ilk baseline oluşturuldu"
        save_baseline(current_snapshot)
        logger.info("İlk baseline oluşturuldu | nesne=%d", len(scan["records"]))
    elif os.path.normcase(str(old_baseline.get("scan_root", ""))) != os.path.normcase(str(scan_root)):
        baseline_status = "Mevcut baseline başka bir tarama yolu için; karşılaştırma yapılmadı"
        logger.warning("Baseline yolu farklı. Mevcut baseline korunuyor.")
        if args.approve_baseline and not scan["errors"]:
            save_baseline(current_snapshot)
            baseline_status = "Yeni tarama yolu için baseline kullanıcı onayıyla oluşturuldu"
            logger.warning("Baseline kullanıcı onayıyla değiştirildi | root=%s", scan_root)
        elif args.approve_baseline:
            baseline_status += "; tarama hataları nedeniyle onay uygulanmadı"
    elif scan["errors"]:
        baseline_status = "Tarama kısmi; yanlış silinme alarmı üretmemek için baseline karşılaştırması atlandı"
        logger.warning("Tarama hataları nedeniyle baseline karşılaştırması atlandı.")
        if args.approve_baseline:
            baseline_status += " ve kullanıcı onayı uygulanmadı"
    else:
        baseline_changes = compare_baseline(old_baseline, current_snapshot)
        baseline_status = f"Karşılaştırıldı ({len(baseline_changes)} değişiklik)"
        if args.approve_baseline:
            save_baseline(current_snapshot)
            baseline_status += " | kullanıcı onayıyla güncellendi"
            logger.warning("Baseline kullanıcı onayıyla güncellendi | root=%s", scan_root)

    rules = load_rules()
    findings = evaluate(scan["records"], baseline_changes, rules)
    report = build_report(str(scan_root), users, groups, scan, findings, baseline_changes, baseline_status)
    json_path, csv_path = write_reports(report)

    for finding in findings:
        logger.warning("BULGU | %s | %s | %s | %s", finding["risk"], finding["id"], finding["path"], finding["reason"])
    for error in scan.get("errors", []):
        logger.warning("TARAMA HATASI | %s | %s", error.get("path"), error.get("error"))
    logger.info("Tarama tamamlandı | nesne=%d | bulgu=%d", len(scan["records"]), len(findings))

    _print_scan_result(report, json_path, csv_path)

    if args.watch:
        try:
            start_watch(scan_root)
        except RuntimeError as exc:
            print(f"Olay izleme başlatılamadı: {exc}")
            return 3
    return 0


def do_init(_: argparse.Namespace) -> int:
    ensure_project_dirs()
    root = create_test_environment()
    print("Test ortamı hazır:", root)
    print("İçinde gerçek parola veya özel anahtar bulunmayan örnek dosyalar oluşturuldu.")
    if os.name == "nt":
        print("Windows'ta chmod yerine NTFS ACL kullanılır. Deneme komutları README.md dosyasındadır.")
    else:
        print("Başlangıç izinleri: config.ini=0600, private.key=0600, backup.txt=0640, shared=1777")
    return 0


def do_users(_: argparse.Namespace) -> int:
    result = scan_users()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not result.get("error") else 1


def do_groups(_: argparse.Namespace) -> int:
    result = scan_groups()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if not result.get("error") else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Salt okunur kullanıcı, grup, dosya ve erişim güvenliği denetimi",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init-test", help="Güvenli örnek test klasörünü oluştur")
    init_parser.set_defaults(func=do_init)

    scan_parser = subparsers.add_parser("scan", help="Belirtilen klasörü denetle ve rapor oluştur")
    scan_parser.add_argument("--path", default=str(PROJECT_DIR / "test_environment"), help="Salt okunur taranacak klasör")
    scan_parser.add_argument("--approve-baseline", action="store_true", help="Mevcut tarama sonucunu baseline olarak onaylayıp kaydet")
    scan_parser.add_argument("--no-acl", action="store_true", help="Windows'ta ACL sorgusunu atla")
    scan_parser.add_argument("--watch", action="store_true", help="Tarama sonrasında watchdog olay izlemesini başlat")
    scan_parser.set_defaults(func=do_scan)

    users_parser = subparsers.add_parser("users", help="Kullanıcı envanterini göster")
    users_parser.set_defaults(func=do_users)

    groups_parser = subparsers.add_parser("groups", help="Grup envanterini göster")
    groups_parser.set_defaults(func=do_groups)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("İşlem kullanıcı tarafından durduruldu.")
        return 130
    except Exception as exc:
        print(f"Beklenmeyen hata: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
