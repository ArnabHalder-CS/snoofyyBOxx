from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

import uvicorn


def _find_free_port(start: int = 8017) -> int:
    for p in range(start, start + 50):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", p))
                return p
        except OSError:
            continue
    return 8017


def _open_app_window(url: str) -> None:
    for exe in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ):
        if Path(exe).is_file():
            subprocess.Popen([exe, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
    webbrowser.open(url)


def _start_tray(base: Path, url: str) -> None:
    try:
        import pystray
        from PIL import Image, ImageDraw

        logo_path = base / "assets" / "snoofyyBOxx-hexwolf.jpg"
        if logo_path.is_file():
            img = Image.open(logo_path).convert("RGBA").resize((64, 64))
        else:
            img = Image.new("RGBA", (64, 64), (4, 6, 8, 255))
            d = ImageDraw.Draw(img)
            d.ellipse((10, 10, 54, 54), outline=(125, 211, 252, 255), width=4)

        menu = pystray.Menu(
            pystray.MenuItem("Open snoofyyBOxx", lambda icon, item: _open_app_window(url), default=True),
            pystray.MenuItem("Quit Guardian", lambda icon, item: (icon.stop(), os._exit(0))),
        )
        tray = pystray.Icon("snoofyyBOxx", img, "snoofyyBOxx Guardian Active", menu)
        tray.run()
    except Exception:
        while True:
            time.sleep(60)


def _ensure_desktop_shortcut(base: Path) -> None:
    if not getattr(sys, "frozen", False):
        return
    try:
        exe_path = Path(sys.executable).resolve()
        desktop_lnk = Path.home() / "Desktop" / "snoofyyBOxx.lnk"
        start_lnk = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "snoofyyBOxx.lnk"
        if desktop_lnk.exists() and start_lnk.exists():
            return
        ps = (
            f"$ws = New-Object -ComObject WScript.Shell; "
            f"foreach ($p in @('{desktop_lnk}', '{start_lnk}')) {{ "
            f"$s = $ws.CreateShortcut($p); $s.TargetPath = '{exe_path}'; "
            f"$s.WorkingDirectory = '{exe_path.parent}'; $s.IconLocation = '{exe_path},0'; "
            f"$s.Description = 'snoofyyBOxx Cyber Workspace'; $s.Save() }}"
        )
        subprocess.run(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps], capture_output=True, timeout=8)
    except Exception:
        pass


def main() -> None:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        base = Path(sys._MEIPASS)
        os.chdir(base)
        sys.path.insert(0, str(base))
    else:
        base = Path(__file__).resolve().parent
        os.chdir(base)
        sys.path.insert(0, str(base))

    _ensure_desktop_shortcut(base)
    from backend.main import app  # noqa: E402

    port = _find_free_port(8017)
    url = f"http://127.0.0.1:{port}/"
    print(f"[snoofyyBOxx] Starting Mission Control on {url}")

    threading.Thread(
        target=lambda: uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning"),
        daemon=True,
    ).start()
    time.sleep(1.2)
    _open_app_window(url)
    _start_tray(base, url)


if __name__ == "__main__":
    main()
