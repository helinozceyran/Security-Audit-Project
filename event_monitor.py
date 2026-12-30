from __future__ import annotations

import logging
import time
from pathlib import Path


def start_watch(root: str | Path) -> None:
    """Optional Proje 2-style file event logger. Requires watchdog."""
    try:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
    except ImportError as exc:
        raise RuntimeError("Olay izleme için watchdog gerekli. Kurulum: python -m pip install watchdog") from exc

    logger = logging.getLogger("security_audit")

    class Handler(FileSystemEventHandler):
        def on_any_event(self, event):  # noqa: N802 - watchdog callback name
            if event.is_directory:
                return
            src = getattr(event, "src_path", "")
            dest = getattr(event, "dest_path", None)
            logger.warning("DOSYA OLAYI | tür=%s | kaynak=%s | hedef=%s", event.event_type, src, dest or "-")

    observer = Observer()
    observer.schedule(Handler(), str(Path(root).resolve()), recursive=True)
    observer.start()
    print(f"\nOlay izleme başladı: {Path(root).resolve()}")
    print("Durdurmak için CTRL+C tuşlarına bas.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nOlay izleme durduruluyor...")
    finally:
        observer.stop()
        observer.join(timeout=5)
