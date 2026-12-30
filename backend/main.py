from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

import sys
BASE_DIR = Path(sys._MEIPASS) if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS") else Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
ASSETS_DIR = BASE_DIR / "assets"
TEMPLATES_DIR = BASE_DIR / "templates"
DATA_DIR = (Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "snoofyyBOxx" / "data") if getattr(sys, "frozen", False) else (BASE_DIR / "backend" / "data")
DATA_DIR.mkdir(parents=True, exist_ok=True)

BLOCKLIST_FILE = DATA_DIR / "blocklist.json"
LOGS_FILE = DATA_DIR / "soc_logs.jsonl"
MOBILE_CONFIG_FILE = DATA_DIR / "mobile_config.json"
BASELINE_FILE = DATA_DIR / "baseline.json"
QUARANTINE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "snoofyyBOxx" / "quarantine"
QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
SCANS_STORE: dict[str, Any] = {}
GUARDIAN_STATE: dict[str, Any] = {
    "enabled": True,
    "auto_quarantine": False,
    "seen_files": set(),
    "alerts": [],
}

app = FastAPI(title="snoofyyBOxx Backend Engine", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _load_blocklist() -> list[str]:
    if not BLOCKLIST_FILE.is_file():
        return []
    try:
        return json.loads(BLOCKLIST_FILE.read_text(encoding="utf-8"))
    except Exception:
        return []


def _save_blocklist(items: list[str]) -> None:
    BLOCKLIST_FILE.write_text(json.dumps(items, indent=2), encoding="utf-8")


def _append_log(severity: str, source: str, message: str, target: str = "") -> dict[str, str]:
    entry = {
        "time": _now(),
        "severity": severity,
        "source": source,
        "message": message,
        "target": target,
    }
    with LOGS_FILE.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")
    return entry


def _read_logs(limit: int = 100) -> list[dict[str, str]]:
    if not LOGS_FILE.is_file():
        return []
    lines = [l.strip() for l in LOGS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    parsed = []
    for line in reversed(lines[-limit:]):
        try:
            parsed.append(json.loads(line))
        except Exception:
            pass
    return parsed


class BlockRequest(BaseModel):
    target: str


class UrlScanRequest(BaseModel):
    target: str


class VaptRequest(BaseModel):
    target: str
    authorized: bool = True


class BrowserRequest(BaseModel):
    browser: str


@app.get("/", response_class=HTMLResponse)
async def serve_box() -> HTMLResponse:
    p = FRONTEND_DIR / "desktop-app.html"
    if not p.is_file():
        raise HTTPException(status_code=404, detail="desktop-app.html not found")
    return HTMLResponse(p.read_text(encoding="utf-8"))


@app.get("/landing", response_class=HTMLResponse)
async def serve_landing() -> HTMLResponse:
    p = FRONTEND_DIR / "landing.html"
    if not p.is_file():
        raise HTTPException(status_code=404, detail="landing.html not found")
    return HTMLResponse(p.read_text(encoding="utf-8"))


@app.get("/assets/{filename}")
async def serve_asset(filename: str) -> FileResponse:
    target = (ASSETS_DIR / filename).resolve()
    if not target.is_file() or target.parent != ASSETS_DIR.resolve():
        raise HTTPException(status_code=404, detail="Asset not found")
    return FileResponse(target)


@app.get("/api/aegis/state")
async def aegis_state() -> dict[str, Any]:
    logs = _read_logs()
    blocks = _load_blocklist()
    return {
        "blocks": blocks,
        "logs": logs,
        "counts": {
            "logs": len(logs),
            "threats": sum(1 for l in logs if l["severity"] in {"Critical", "High"}),
            "blocks": len(blocks),
        },
    }


GEOIP_CACHE: dict[str, dict[str, Any]] = {}


def _lookup_geoip(ip: str) -> dict[str, Any]:
    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]
    info = {
        "location": "Unknown Region",
        "maps_url": f"https://www.google.com/maps/search/{ip}",
        "telecom": "External Network",
        "asn_network": "N/A",
    }
    if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.30.", "172.31.")):
        info = {
            "location": "Local Area Network (LAN)",
            "maps_url": "https://www.google.com/maps",
            "telecom": "Private LAN Subnet",
            "asn_network": "RFC1918 Private",
        }
        GEOIP_CACHE[ip] = info
        return info
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon,isp,org,as,query"
        req = urllib.request.Request(url, headers={"User-Agent": "Aegis-NS-Firewall/1.0"})
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("status") == "success":
            loc_parts = [p for p in (data.get("city"), data.get("regionName"), data.get("country")) if p]
            lat, lon = data.get("lat"), data.get("lon")
            info = {
                "location": ", ".join(loc_parts) or "Unknown",
                "maps_url": f"https://www.google.com/maps?q={lat},{lon}" if lat is not None and lon is not None else f"https://www.google.com/maps/search/{ip}",
                "telecom": data.get("isp") or data.get("org") or "Unknown Telecom",
                "asn_network": data.get("as") or data.get("org") or "Unknown ASN",
            }
    except Exception:
        pass
    GEOIP_CACHE[ip] = info
    return info


def _pid_name_map() -> dict[str, str]:
    mapping: dict[str, str] = {}
    try:
        import csv, io
        proc = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=4)
        for row in csv.reader(io.StringIO(proc.stdout)):
            if len(row) >= 2:
                mapping[row[1].strip()] = row[0].strip()
    except Exception:
        pass
    return mapping


def _windows_firewall_summary() -> dict[str, Any]:
    profiles: dict[str, str] = {}
    try:
        proc = subprocess.run(["netsh", "advfirewall", "show", "allprofiles", "state"], capture_output=True, text=True, timeout=4)
        cur = ""
        for line in proc.stdout.splitlines():
            s = line.strip()
            if s.endswith("Profile Settings:"):
                cur = s.replace("Profile Settings:", "").strip()
            elif s.startswith("State") and cur:
                profiles[cur] = s.split()[-1].strip()
    except Exception:
        pass
    return profiles


@app.get("/api/aegis/live-threats")
async def aegis_live_threats() -> dict[str, Any]:
    blocks = set(_load_blocklist())
    peer_map: dict[str, dict[str, Any]] = {}
    pid_map = _pid_name_map()
    try:
        proc = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=5)
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "TCP":
                remote = parts[2]
                state = parts[3]
                pid = parts[4]
                if ":" not in remote:
                    continue
                r_ip, r_port = remote.rsplit(":", 1)
                if r_ip in ("0.0.0.0", "127.0.0.1", "[::]", "::1", "*") or r_ip.startswith("127."):
                    continue
                entry = peer_map.setdefault(r_ip, {"waves": 0, "ports": set(), "states": set(), "procs": set()})
                entry["waves"] += 1
                entry["ports"].add(r_port)
                entry["states"].add(state)
                pname = pid_map.get(pid, f"PID {pid}")
                entry["procs"].add(f"{pname} ({pid})")
    except Exception:
        pass

    threats = []
    normal_filtered = 0
    for ip, meta in list(peer_map.items())[:40]:
        waves = meta["waves"]
        ports = sorted(meta["ports"])
        procs = sorted(meta["procs"])
        c2_ports = {"4444", "5555", "6666", "1337", "9001", "31337", "9050", "9150"}
        is_c2 = any(p in c2_ports for p in ports)
        is_sensitive = any(p in ("21", "22", "23", "3389", "445", "3306") for p in ports)
        is_http = "80" in ports
        is_burst = waves >= 15
        is_blocked = ip in blocks

        # Filter out normal everyday HTTPS (443) sessions so only real anomalies/attacks appear
        if not (is_c2 or is_sensitive or is_http or is_burst or is_blocked):
            normal_filtered += 1
            continue

        geo = _lookup_geoip(ip)
        if is_c2:
            atk, sev = "C2 / Reverse-Shell / Tor Port Anomaly", "Critical"
        elif is_sensitive:
            atk, sev = "Sensitive Port Probe (SSH/RDP/SMB/DB)", "Critical"
        elif is_http:
            atk, sev = "Unencrypted HTTP Traffic (MITM Risk)", "High"
        elif is_burst:
            atk, sev = "High-Volume Socket Burst", "High"
        else:
            atk, sev = "Blocked Threat Source", "Critical"
        stage = 3 if sev == "Critical" else (2 if waves >= 6 else 1)
        threats.append({
            "ip": ip,
            "ports": ", ".join(ports[:4]),
            "process": ", ".join(procs[:2]),
            "waves": waves,
            "stage": f"Stage {stage} · {waves} wave{'s' if waves != 1 else ''}",
            "attack_type": atk,
            "severity": sev,
            "location": geo["location"],
            "maps_url": geo["maps_url"],
            "vt_url": f"https://www.virustotal.com/gui/ip-address/{ip}",
            "abuse_url": f"https://www.abuseipdb.com/check/{ip}",
            "shodan_url": f"https://www.shodan.io/host/{ip}",
            "telecom": geo["telecom"],
            "asn_network": geo["asn_network"],
            "blocked": is_blocked,
        })

    threats.sort(key=lambda x: (x["severity"] != "Critical", x["severity"] != "High", -x["waves"]))
    for t in threats:
        if t["severity"] in ("Critical", "High") and not t["blocked"]:
            _append_log(t["severity"], "Aegis-NS -> Team Sync", f"{t['attack_type']} from {t['ip']} via {t.get('process', 'unknown')} ({t['location']})", t["ip"])
            if not MIRAGE_ACTIVE["running"]:
                import threading
                MIRAGE_ACTIVE["running"] = True
                threading.Thread(target=_mirage_ssh_decoy, daemon=True).start()
    return {
        "ok": True,
        "count": len(threats),
        "normal_filtered": normal_filtered,
        "firewall_profiles": _windows_firewall_summary(),
        "threats": threats,
        "blocks": list(blocks),
    }


class MobileConfigRequest(BaseModel):
    ntfy_topic: str = ""
    webhook_url: str = ""
    auto_quarantine: bool = False


def _load_mobile_config() -> dict[str, Any]:
    if MOBILE_CONFIG_FILE.is_file():
        try:
            return json.loads(MOBILE_CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"ntfy_topic": "", "webhook_url": "", "auto_quarantine": False}


def _send_mobile_push(title: str, body: str) -> bool:
    cfg = _load_mobile_config()
    sent = False
    topic = (cfg.get("ntfy_topic") or "").strip()
    if topic:
        try:
            req = urllib.request.Request(
                f"https://ntfy.sh/{topic}",
                data=body.encode("utf-8"),
                headers={"Title": title, "Priority": "high"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=4):
                sent = True
        except Exception:
            pass
    hook = (cfg.get("webhook_url") or "").strip()
    if hook:
        try:
            payload = json.dumps({"title": title, "text": body, "content": f"**{title}**\n{body}"}).encode("utf-8")
            req = urllib.request.Request(hook, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=4):
                sent = True
        except Exception:
            pass
    return sent


def _inspect_incoming_file(path: Path) -> dict[str, Any] | None:
    import zipfile
    name = path.name
    low = name.lower()
    reasons: list[str] = []
    severity = "Medium"

    if low.endswith(".zip"):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()
                total_uncomp = sum(i.file_size for i in infos)
                total_comp = max(1, sum(i.compress_size for i in infos))
                ratio = total_uncomp / total_comp
                nested_zips = sum(1 for i in infos if i.filename.lower().endswith(".zip"))
                if total_uncomp > 2 * 1024 * 1024 * 1024 or ratio > 100:
                    reasons.append(f"Archive Bomb Risk ({total_uncomp // (1024*1024)} MB uncompressed, {ratio:.0f}:1 ratio)")
                    severity = "Critical"
                elif nested_zips >= 3:
                    reasons.append(f"Nested Archive Anomaly ({nested_zips} nested zips)")
                    severity = "High"
        except Exception:
            pass

    if re.search(r"\.(exe|bat|ps1|vbs|scr|hta|dll)$", low):
        reasons.append("High-Risk Executable / Script")
        if severity != "Critical":
            severity = "High"

    if not reasons:
        return None

    action = "Warned"
    if GUARDIAN_STATE.get("auto_quarantine"):
        try:
            dest = QUARANTINE_DIR / f"{int(time.time())}_{name}"
            shutil.move(str(path), str(dest))
            action = "Quarantined"
        except Exception:
            pass

    msg = f"{name} -> {', '.join(reasons)} [{action}]"
    _append_log(severity, "Aegis-NS Guardian", msg)
    _send_mobile_push(f"Aegis-NS {severity} Alert", msg)
    alert = {"time": _now(), "file": name, "severity": severity, "reason": ", ".join(reasons), "action": action}
    GUARDIAN_STATE["alerts"].insert(0, alert)
    GUARDIAN_STATE["alerts"] = GUARDIAN_STATE["alerts"][:30]
    return alert


def _downloads_watchdog_loop() -> None:
    watch_dir = Path.home() / "Downloads"
    if watch_dir.is_dir():
        GUARDIAN_STATE["seen_files"] = {p.name for p in watch_dir.iterdir() if p.is_file()}
    while GUARDIAN_STATE["enabled"]:
        try:
            if watch_dir.is_dir():
                for p in watch_dir.iterdir():
                    if p.is_file() and p.name not in GUARDIAN_STATE["seen_files"]:
                        GUARDIAN_STATE["seen_files"].add(p.name)
                        _inspect_incoming_file(p)
        except Exception:
            pass
        time.sleep(4)


@app.get("/api/aegis/guardian-status")
async def aegis_guardian_status() -> dict[str, Any]:
    cfg = _load_mobile_config()
    GUARDIAN_STATE["auto_quarantine"] = bool(cfg.get("auto_quarantine", False))
    return {
        "ok": True,
        "watching": str(Path.home() / "Downloads"),
        "quarantine_dir": str(QUARANTINE_DIR),
        "auto_quarantine": GUARDIAN_STATE["auto_quarantine"],
        "ntfy_topic": cfg.get("ntfy_topic", ""),
        "webhook_url": cfg.get("webhook_url", ""),
        "alerts": GUARDIAN_STATE["alerts"],
    }


@app.post("/api/aegis/mobile-config")
async def aegis_mobile_config(req: MobileConfigRequest) -> dict[str, Any]:
    cfg = {"ntfy_topic": req.ntfy_topic.strip(), "webhook_url": req.webhook_url.strip(), "auto_quarantine": req.auto_quarantine}
    MOBILE_CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    GUARDIAN_STATE["auto_quarantine"] = req.auto_quarantine
    return {"ok": True, "config": cfg}


@app.post("/api/aegis/mobile-test")
async def aegis_mobile_test() -> dict[str, Any]:
    ok = _send_mobile_push("snoofyyBOxx Aegis-NS Test", "Mobile Guardian link is active on your PC.")
    return {"ok": ok, "message": "Test notification sent to your phone." if ok else "Configure an ntfy.sh topic or Webhook URL first."}


# ---------------------------------------------------------------------------
# #3: Real Local Phishing & Blocklist Guard Proxy (127.0.0.1:8899)
# ---------------------------------------------------------------------------
GUARD_PROXY_STATE: dict[str, Any] = {"running": False, "port": 8899, "blocked_count": 0, "inspected_count": 0}


def _is_host_blocked_or_phishing(host: str) -> str | None:
    clean = host.split(":")[0].lower().strip()
    for blk in _load_blocklist():
        b = blk.lower().strip()
        if b and (clean == b or clean.endswith("." + b)):
            return f"Blocked by Aegis-NS Rule ({b})"
    if "xn--" in clean:
        return "Punycode Homograph Phishing Domain"
    if re.search(r"(login|verify|paypal|bank|secure|update|signin)", clean) and re.search(r"\.(xyz|tk|top|zip|click|ru)$", clean):
        return "High-Risk Phishing TLD Pattern"
    return None


def _relay_sockets(a: socket.socket, b: socket.socket) -> None:
    import select
    try:
        while True:
            r, _, _ = select.select([a, b], [], [], 30)
            if not r:
                break
            for s in r:
                data = s.recv(8192)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except Exception:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass


def _handle_proxy_client(client: socket.socket) -> None:
    import threading
    try:
        raw = client.recv(8192)
        if not raw:
            client.close()
            return
        first_line = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split()
        if len(parts) < 2:
            client.close()
            return
        method, target = parts[0].upper(), parts[1]
        GUARD_PROXY_STATE["inspected_count"] += 1

        if method == "CONNECT":
            host, _, port_s = target.partition(":")
            port = int(port_s or 443)
        else:
            parsed = urlparse(target)
            host = parsed.hostname or ""
            port = parsed.port or 80

        reason = _is_host_blocked_or_phishing(host)
        if reason:
            GUARD_PROXY_STATE["blocked_count"] += 1
            _append_log("Critical", "Aegis-NS Guard Proxy", f"Blocked {host}: {reason}", host)
            _send_mobile_push("Aegis-NS Proxy Blocked Threat", f"Blocked {host} ({reason})")
            body = f"<html><body style='background:#040608;color:#f8fafc;font-family:sans-serif;padding:40px;'><h1>Blocked by snoofyyBOxx Aegis-NS</h1><p>Host <strong>{host}</strong> was blocked: {reason}</p></body></html>".encode("utf-8")
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n" + body)
            client.close()
            return

        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            err_body = f"502 Bad Gateway: {host}:{port} ({exc})".encode("utf-8")
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + err_body)
            client.close()
            return
        if method == "CONNECT":
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            upstream.sendall(raw)
        threading.Thread(target=_relay_sockets, args=(client, upstream), daemon=True).start()
    except Exception:
        try:
            client.close()
        except Exception:
            pass


def _guard_proxy_loop() -> None:
    import threading
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 8899))
        srv.listen(32)
        srv.settimeout(1.5)
        while GUARD_PROXY_STATE["running"]:
            try:
                conn, _ = srv.accept()
                threading.Thread(target=_handle_proxy_client, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
        srv.close()
    except Exception:
        GUARD_PROXY_STATE["running"] = False


_PREV_WIN_PROXY: dict[str, Any] = {"saved": False, "enable": 0, "server": ""}


def _set_windows_system_proxy(enable: bool) -> bool:
    try:
        import ctypes, winreg
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as k:
            if enable:
                if not _PREV_WIN_PROXY["saved"]:
                    try:
                        _PREV_WIN_PROXY["enable"], _ = winreg.QueryValueEx(k, "ProxyEnable")
                    except FileNotFoundError:
                        _PREV_WIN_PROXY["enable"] = 0
                    try:
                        _PREV_WIN_PROXY["server"], _ = winreg.QueryValueEx(k, "ProxyServer")
                    except FileNotFoundError:
                        _PREV_WIN_PROXY["server"] = ""
                    _PREV_WIN_PROXY["saved"] = True
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, "127.0.0.1:8899")
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, "localhost;127.0.0.1;<-loopback>")
            else:
                prev_en = int(_PREV_WIN_PROXY.get("enable", 0)) if _PREV_WIN_PROXY["saved"] else 0
                prev_srv = str(_PREV_WIN_PROXY.get("server", "")) if _PREV_WIN_PROXY["saved"] else ""
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, prev_en)
                if prev_srv:
                    winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, prev_srv)
                _PREV_WIN_PROXY["saved"] = False
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
        return True
    except Exception:
        return False


def _start_guard_proxy() -> None:
    import atexit, threading
    if GUARD_PROXY_STATE["running"]:
        return
    GUARD_PROXY_STATE["running"] = True
    GUARD_PROXY_STATE["system_proxy"] = _set_windows_system_proxy(True)
    atexit.register(_stop_guard_proxy)
    threading.Thread(target=_guard_proxy_loop, daemon=True).start()


def _stop_guard_proxy() -> None:
    GUARD_PROXY_STATE["running"] = False
    _set_windows_system_proxy(False)
    GUARD_PROXY_STATE["system_proxy"] = False


@app.get("/api/proxy/status")
async def proxy_status() -> dict[str, Any]:
    return dict(GUARD_PROXY_STATE)


@app.post("/api/proxy/toggle")
async def proxy_toggle() -> dict[str, Any]:
    if GUARD_PROXY_STATE["running"]:
        _stop_guard_proxy()
        _append_log("Medium", "Aegis-NS Guard Proxy", "Disabled Guard Proxy (:8899) & restored Windows System Proxy")
    else:
        _start_guard_proxy()
        _append_log("Medium", "Aegis-NS Guard Proxy", "Enabled Guard Proxy (127.0.0.1:8899) & configured Windows System Proxy")
    return dict(GUARD_PROXY_STATE)


# ---------------------------------------------------------------------------
# #2: One-Brain Security Posture Score (0-100)
# ---------------------------------------------------------------------------
_OS_POSTURE_CACHE: dict[str, Any] = {"ts": 0.0, "fw_on": False, "defender_on": False}
_CPU_PREV: dict[str, int] = {"idle": 0, "kernel": 0, "user": 0}


def _get_live_cpu_pct() -> int:
    try:
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]
        idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return 0
        i = (idle.dwHighDateTime << 32) | idle.dwLowDateTime
        k = (kernel.dwHighDateTime << 32) | kernel.dwLowDateTime
        u = (user.dwHighDateTime << 32) | user.dwLowDateTime
        pi, pk, pu = _CPU_PREV["idle"], _CPU_PREV["kernel"], _CPU_PREV["user"]
        _CPU_PREV["idle"], _CPU_PREV["kernel"], _CPU_PREV["user"] = i, k, u
        if pk == 0 and pu == 0:
            return 0
        di, dk, du = i - pi, k - pk, u - pu
        total = dk + du
        if total <= 0:
            return 0
        pct = int(round(((total - di) / total) * 100))
        return max(0, min(100, pct))
    except Exception:
        return 0


def _refresh_os_posture_cache() -> dict[str, Any]:
    import time
    now = time.time()
    if now - _OS_POSTURE_CACHE["ts"] < 12.0:
        return _OS_POSTURE_CACHE
    fw_profiles = _windows_firewall_summary()
    fw_on = bool(fw_profiles) and all(v.upper() == "ON" for v in fw_profiles.values())
    defender_on = False
    try:
        p = subprocess.run(["sc", "query", "WinDefend"], capture_output=True, text=True, timeout=2)
        defender_on = "RUNNING" in (p.stdout or "")
    except Exception:
        pass
    _OS_POSTURE_CACHE.update({"ts": now, "fw_on": fw_on, "defender_on": defender_on})
    return _OS_POSTURE_CACHE


@app.get("/api/security/posture")
async def security_posture() -> dict[str, Any]:
    cfg = _load_mobile_config()
    os_sec = _refresh_os_posture_cache()
    proxy_on = bool(GUARD_PROXY_STATE.get("running") and GUARD_PROXY_STATE.get("system_proxy"))
    watchdog_on = bool(GUARDIAN_STATE.get("enabled"))
    quarantine_on = bool(cfg.get("auto_quarantine", False))
    baseline_on = BASELINE_FILE.is_file()

    risky_local = []
    for p in (21, 23, 3306):
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=0.12):
                risky_local.append(p)
        except OSError:
            pass

    score = 0
    checks = [
        {"name": "Windows Defender Firewall (All Profiles)", "ok": os_sec["fw_on"], "pts": 20},
        {"name": "Windows Defender Service (WinDefend)", "ok": os_sec["defender_on"], "pts": 15},
        {"name": "Aegis-NS Guard Proxy & WinSystem Proxy", "ok": proxy_on, "pts": 20},
        {"name": "Guardian Downloads Watchdog", "ok": watchdog_on, "pts": 15},
        {"name": "Auto-Quarantine Risky Files", "ok": quarantine_on, "pts": 10},
        {"name": "Tamper Integrity Baseline Saved", "ok": baseline_on, "pts": 10},
        {"name": "No Exposed DB/Telnet Ports (21/23/3306)", "ok": len(risky_local) == 0, "pts": 10, "detail": risky_local},
    ]
    for c in checks:
        if c["ok"]:
            score += c["pts"]

    grade = "A+" if score >= 90 else ("A" if score >= 80 else ("B" if score >= 65 else "C"))
    return {"ok": True, "score": score, "grade": grade, "checks": checks, "proxy": dict(GUARD_PROXY_STATE), "firewall_on": os_sec["fw_on"], "defender_on": os_sec["defender_on"]}


@app.get("/api/mission/stream")
async def mission_stream() -> dict[str, Any]:
    posture = await security_posture()
    all_logs = _read_logs(limit=200)
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]
    mem = MEMORYSTATUSEX()
    mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
    return {
        "ok": True,
        "user": TERM_ENV["USER"],
        "hostname": socket.gethostname(),
        "score": posture["score"],
        "grade": posture["grade"],
        "checks": posture["checks"],
        "firewall_on": posture["firewall_on"],
        "defender_on": posture["defender_on"],
        "cpu_pct": _get_live_cpu_pct(),
        "ram_pct": int(mem.dwMemoryLoad),
        "proxy": dict(GUARD_PROXY_STATE),
        "mirage": {"running": MIRAGE_ACTIVE["running"], "port": 2222, "probes_count": len(MIRAGE_PROBES)},
        "guardian": {
            "watching": str(Path.home() / "Downloads"),
            "auto_quarantine": GUARDIAN_STATE.get("auto_quarantine", False),
            "alerts_count": len(GUARDIAN_STATE.get("alerts", [])),
        },
        "blocks_count": len(_load_blocklist()),
        "soc_total": len(all_logs),
        "soc_threats": sum(1 for l in all_logs if l.get("severity") in ("Critical", "High")),
        "recent_logs": all_logs[:8],
    }


def _collect_system_integrity_snapshot() -> dict[str, Any]:
    fw_rules: list[str] = []
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | Select-Object -ExpandProperty DisplayName"],
            capture_output=True, text=True, timeout=10,
        )
        fw_rules = sorted(set(l.strip() for l in proc.stdout.splitlines() if l.strip()))
    except Exception:
        pass

    startup_items: list[str] = []
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-Item 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -ErrorAction SilentlyContinue).Property"],
            capture_output=True, text=True, timeout=5,
        )
        startup_items = sorted(set(l.strip() for l in proc.stdout.splitlines() if l.strip()))
    except Exception:
        pass

    admins: list[str] = []
    try:
        proc = subprocess.run(["net", "localgroup", "Administrators"], capture_output=True, text=True, timeout=5)
        in_members = False
        for l in proc.stdout.splitlines():
            if l.strip().startswith("---"):
                in_members = True
                continue
            if in_members and l.strip() and "command completed" not in l.lower():
                admins.append(l.strip())
    except Exception:
        pass

    return {
        "captured_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "firewall_allow_rules": fw_rules,
        "startup_run_keys": startup_items,
        "admin_accounts": sorted(set(admins)),
    }


@app.post("/api/aegis/baseline")
async def save_integrity_baseline() -> dict[str, Any]:
    snap = _collect_system_integrity_snapshot()
    BASELINE_FILE.write_text(json.dumps(snap, indent=2), encoding="utf-8")
    _append_log("Medium", "Aegis-NS Integrity", f"Saved system baseline ({len(snap['firewall_allow_rules'])} firewall rules, {len(snap['admin_accounts'])} admins)")
    return {"ok": True, "baseline": snap}


@app.get("/api/aegis/tamper-check")
async def check_system_tampering() -> dict[str, Any]:
    if not BASELINE_FILE.is_file():
        return {"ok": True, "has_baseline": False, "drifts": [], "message": "No baseline saved yet. Click 'Save Clean Baseline' before lending your laptop."}
    base = json.loads(BASELINE_FILE.read_text(encoding="utf-8"))
    cur = _collect_system_integrity_snapshot()
    drifts: list[dict[str, str]] = []

    for r in set(cur["firewall_allow_rules"]) - set(base.get("firewall_allow_rules", [])):
        drifts.append({"category": "Firewall Inbound Allow Rule Added", "detail": r, "severity": "Critical"})
    for s in set(cur["startup_run_keys"]) - set(base.get("startup_run_keys", [])):
        drifts.append({"category": "New Startup Persistence Key", "detail": s, "severity": "Critical"})
    for a in set(cur["admin_accounts"]) - set(base.get("admin_accounts", [])):
        drifts.append({"category": "New Local Administrator Account", "detail": a, "severity": "Critical"})

    if drifts:
        _append_log("Critical", "Aegis-NS Tamper Guard", f"Detected {len(drifts)} unauthorized system/firewall change(s) vs baseline!")
        _send_mobile_push("Aegis-NS Tamper Alert", f"Detected {len(drifts)} firewall/startup/admin changes on your laptop!")
    return {
        "ok": True,
        "has_baseline": True,
        "baseline_at": base.get("captured_at"),
        "drifts": drifts,
        "counts": {
            "firewall_rules": len(cur["firewall_allow_rules"]),
            "startup_keys": len(cur["startup_run_keys"]),
            "admins": len(cur["admin_accounts"]),
        },
    }


def _get_real_vpn_state() -> dict[str, Any]:
    adapters: list[dict[str, str]] = []
    try:
        ps = (
            "Get-NetAdapter -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'WireGuard|Wintun|TAP|TUN|Proton|WARP|Cloudflare|Windscribe|OpenVPN|VPN' -or $_.Name -match 'VPN|WARP|Proton|WireGuard|Windscribe') } | "
            "Select-Object Name,InterfaceDescription,LinkSpeed | ConvertTo-Json -Compress"
        )
        p = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=4)
        out = (p.stdout or "").strip()
        if out:
            parsed = json.loads(out)
            items = parsed if isinstance(parsed, list) else [parsed]
            for it in items:
                adapters.append({
                    "name": str(it.get("Name", "")),
                    "description": str(it.get("InterfaceDescription", "")),
                })
    except Exception:
        pass

    warp_connected = False
    warp_raw = ""
    if shutil.which("warp-cli"):
        try:
            wp = subprocess.run(["warp-cli", "status"], capture_output=True, text=True, timeout=3)
            warp_raw = (wp.stdout or "").strip()
            warp_connected = "connected" in warp_raw.lower() and "disconnected" not in warp_raw.lower()
        except Exception:
            pass

    pub_ip, isp, country = "Unknown", "Unknown", "Unknown"
    try:
        req = urllib.request.Request("http://ip-api.com/json/?fields=query,isp,country", headers={"User-Agent": "snoofyyBOxx/1.0"})
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            d = json.loads(resp.read().decode("utf-8"))
            pub_ip = d.get("query", pub_ip)
            isp = d.get("isp", isp)
            country = d.get("country", country)
    except Exception:
        pass

    return {
        "connected": bool(adapters or warp_connected),
        "adapters": adapters,
        "warp_connected": warp_connected,
        "warp_status": warp_raw,
        "public_ip": pub_ip,
        "isp": isp,
        "country": country,
    }


@app.get("/api/vpn/status")
async def vpn_status() -> dict[str, Any]:
    return _get_real_vpn_state()


@app.post("/api/vpn/disconnect")
async def vpn_disconnect() -> dict[str, Any]:
    msgs = []
    if shutil.which("warp-cli"):
        subprocess.run(["warp-cli", "disconnect"], capture_output=True, timeout=5)
        msgs.append("WARP disconnected")
    subprocess.run(["rasdial", "/disconnect"], capture_output=True, timeout=5)
    _append_log("Medium", "VPN Tunnel", "Requested VPN tunnel disconnect")
    state = _get_real_vpn_state()
    return {"ok": True, "message": "; ".join(msgs) if msgs else "Disconnected Windows RAS tunnels.", **state}


@app.post("/api/vpn/connect")
async def vpn_connect(req: BrowserRequest) -> dict[str, Any]:
    import threading
    v = req.browser.lower().strip()
    local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    prog64 = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    prog86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))

    if v == "warp" and shutil.which("warp-cli"):
        p = subprocess.run(["warp-cli", "connect"], capture_output=True, text=True, timeout=8)
        state = _get_real_vpn_state()
        _append_log("Medium", "VPN Tunnel", f"WARP connect requested (Connected={state['connected']}, IP={state['public_ip']})")
        return {
            "ok": p.returncode == 0,
            "launched": True,
            "tunnel_verified": state["connected"],
            "message": f"WARP tunnel {'ACTIVE' if state['connected'] else 'connecting...'} | Public IP: {state['public_ip']} ({state['country']})",
            **state,
        }

    vpn_map = {
        "proton": ([str(prog64 / "Proton/VPN/ProtonVPN.Launcher.exe"), str(prog64 / "Proton/VPN/ProtonVPN.exe"), str(prog86 / "Proton/VPN/ProtonVPN.Launcher.exe"), str(local_app / "Proton/VPN/ProtonVPN.Launcher.exe")], "Proton.ProtonVPN"),
        "warp": ([str(prog64 / "Cloudflare/Cloudflare WARP/Cloudflare WARP.exe"), str(prog86 / "Cloudflare/Cloudflare WARP/Cloudflare WARP.exe")], "Cloudflare.Warp"),
        "windscribe": ([str(prog64 / "Windscribe/Windscribe.exe"), str(prog86 / "Windscribe/Windscribe.exe")], "Windscribe.Windscribe"),
        "tuxler": ([str(local_app / "TuxlerVPN/TuxlerVPN.exe"), str(prog64 / "TuxlerVPN/TuxlerVPN.exe")], ""),
    }
    paths, winget_id = vpn_map.get(v, ([], ""))

    def _try_vpn() -> tuple[bool, str]:
        for p in paths:
            if Path(p).is_file():
                _launch_gui_app([p], cwd=str(Path(p).parent))
                state = _get_real_vpn_state()
                _append_log("Medium", "VPN Tunnel", f"Launched {v.title()} GUI (Tunnel active: {state['connected']})")
                status_note = f"Tunnel ACTIVE ({state['public_ip']})" if state["connected"] else "GUI launched — sign in & click Connect in app, then check VPN Status"
                return True, f"{v.title()}: {status_note}."
        return False, ""

    ok, msg = _try_vpn()
    if ok:
        return {"ok": True, "launched": True, "message": msg, **_get_real_vpn_state()}
    if INSTALL_STATUS.get(f"vpn_{v}", {}).get("status") == "installing":
        return {"ok": True, "launched": False, "installing": True, "message": INSTALL_STATUS[f"vpn_{v}"]["message"]}
    if winget_id and shutil.which("winget"):
        threading.Thread(target=_run_winget_install, args=(f"vpn_{v}", winget_id, f"{v.title()} VPN", _try_vpn), daemon=True).start()
        return {"ok": True, "launched": False, "installing": True, "message": f"Installing {v.title()} VPN via winget (approve UAC if prompted)..."}
    return {"ok": False, "launched": False, "message": f"{v.title()} VPN client not installed on host."}


def _is_valid_ip(val: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", val))


def _os_firewall_rule(ip: str, add: bool = True) -> bool:
    if not _is_valid_ip(ip):
        return False
    rname = f"snoofyy_AEGIS_BLOCK_{ip}"
    try:
        import ctypes
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        if add:
            if is_admin:
                p1 = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rname}_IN", "dir=in", "action=block", f"remoteip={ip}"], capture_output=True, timeout=4)
                p2 = subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={rname}_OUT", "dir=out", "action=block", f"remoteip={ip}"], capture_output=True, timeout=4)
                return p1.returncode == 0 and p2.returncode == 0
            bat = (
                f'netsh advfirewall firewall add rule name="{rname}_IN" dir=in action=block remoteip={ip} && '
                f'netsh advfirewall firewall add rule name="{rname}_OUT" dir=out action=block remoteip={ip}'
            )
        else:
            if is_admin:
                subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rname}_IN"], capture_output=True, timeout=4)
                subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rname}_OUT"], capture_output=True, timeout=4)
                return True
            bat = (
                f'netsh advfirewall firewall delete rule name="{rname}_IN" & '
                f'netsh advfirewall firewall delete rule name="{rname}_OUT"'
            )
        ps = f"$p = Start-Process cmd -ArgumentList '/c {bat}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
        res = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=30)
        return res.returncode == 0
    except Exception:
        return False


@app.post("/api/aegis/block")
async def aegis_block(req: BlockRequest) -> dict[str, Any]:
    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target IP or domain required")
    blocks = _load_blocklist()
    os_enforced = _os_firewall_rule(target, add=True)
    if target not in blocks:
        blocks.append(target)
        _save_blocklist(blocks)
        _append_log("Critical", "Aegis-NS Firewall", f"Direct Block applied for {target} (OS Firewall: {'ENFORCED' if os_enforced else 'Proxy/App'})", target)
    return {"ok": True, "blocks": blocks, "os_enforced": os_enforced}


@app.post("/api/aegis/unblock")
async def aegis_unblock(req: BlockRequest) -> dict[str, Any]:
    target = req.target.strip()
    _os_firewall_rule(target, add=False)
    blocks = [b for b in _load_blocklist() if b != target]
    _save_blocklist(blocks)
    _append_log("Medium", "Aegis-NS Firewall", f"Unblocked {target}")
    return {"ok": True, "blocks": blocks}


@app.post("/api/aegis/harden")
async def aegis_harden() -> dict[str, Any]:
    import threading
    # 1. Enable Guard Proxy, Auto-Quarantine, and Mirage SSH Decoy
    _start_guard_proxy()
    cfg = _load_mobile_config()
    cfg["auto_quarantine"] = True
    MOBILE_CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    GUARDIAN_STATE["auto_quarantine"] = True
    if not MIRAGE_ACTIVE["running"]:
        MIRAGE_ACTIVE["running"] = True
        threading.Thread(target=_mirage_ssh_decoy, daemon=True).start()

    # 2. Apply elevated Windows Defender Firewall hardening (turn on all profiles + block inbound 21,23,135-139,445,3389)
    cmd_str = (
        "netsh advfirewall set allprofiles state on & "
        "netsh advfirewall firewall delete rule name=snoofyy_HARDEN_PORTS & "
        "netsh advfirewall firewall add rule name=snoofyy_HARDEN_PORTS dir=in action=block protocol=TCP localport=21,23,135-139,445,3389"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-Command", f'Start-Process cmd -ArgumentList "/c {cmd_str}" -Verb RunAs -WindowStyle Hidden'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass
    _append_log("High", "Aegis-NS Hardening", "Activated Hardened Shield (Guard Proxy, Auto-Quarantine, Mirage Decoy, Windows Firewall Port Lock)")
    return {"ok": True, "message": "Hardened Mode activated! Approve Windows UAC if prompted to lock inbound ports 21, 23, 135-139, 445, 3389."}


@app.post("/api/soc/scan-url")
async def soc_scan_url(req: UrlScanRequest) -> dict[str, Any]:
    raw = req.target.strip()
    if not raw:
        raise HTTPException(status_code=400, detail="Target URL or domain required")
    url = raw if raw.startswith(("http://", "https://")) else f"http://{raw}"
    parsed = urlparse(url)
    host = parsed.hostname or raw

    flags: list[str] = []
    if url.startswith("http://"):
        flags.append("Unencrypted HTTP (MITM Risk)")
    if re.search(r"(login|verify|paypal|bank|secure|update|signin)", raw, re.I):
        flags.append("Phishing Keyword Pattern")
    if re.search(r"\.(xyz|tk|top|zip|click|ru)(/|$)", raw, re.I):
        flags.append("High-Risk TLD")
    if re.search(r"\d{1,3}(\.\d{1,3}){3}", host):
        flags.append("Raw IP Address in URL")
    if "xn--" in host.lower():
        flags.append("Punycode Homograph")

    resolved_ip = None
    try:
        resolved_ip = socket.gethostbyname(host)
    except OSError:
        flags.append("Unresolved DNS Host")

    severity = "Critical" if len(flags) >= 2 else ("High" if len(flags) == 1 else "Medium")
    verdict = f"THREAT: {', '.join(flags)}" if flags else f"Clean baseline (Resolved IP: {resolved_ip})"
    entry = _append_log(severity, "SOC URL Scanner", f"{raw} -> {verdict}", host)
    return {"ok": True, "host": host, "resolved_ip": resolved_ip, "flags": flags, "severity": severity, "verdict": verdict, "entry": entry}


@app.post("/api/soc/scan-file")
async def soc_scan_file(file: UploadFile = File(...)) -> dict[str, Any]:
    data = await file.read()
    sha256 = hashlib.sha256(data).hexdigest()
    filename = file.filename or "unknown"
    is_pe = data[:2] == b"MZ"
    is_elf = data[:4] == b"\x7fELF"
    risky_ext = bool(re.search(r"\.(exe|bat|ps1|vbs|scr|hta|dll)$", filename, re.I))

    flags = []
    if is_pe:
        flags.append("Windows PE Executable (MZ)")
    if is_elf:
        flags.append("Linux ELF Binary")
    if risky_ext:
        flags.append("High-Risk Executable Extension")

    severity = "High" if flags else "Medium"
    verdict = f"{filename} ({len(data)} bytes) | SHA-256: {sha256[:20]}... | {', '.join(flags) if flags else 'Standard File'}"
    entry = _append_log(severity, "SOC File Scanner", verdict)
    return {"ok": True, "filename": filename, "size": len(data), "sha256": sha256, "flags": flags, "severity": severity, "entry": entry}


@app.post("/api/soc/ingest-log")
async def soc_ingest_log(file: UploadFile = File(...)) -> dict[str, Any]:
    raw_text = (await file.read()).decode("utf-8", errors="replace")
    lines = [l.strip() for l in raw_text.splitlines() if l.strip()]
    ingested = 0
    for line in lines[:100]:
        low = line.lower()
        sev = "Critical" if any(k in low for k in ("critical", "failed password", "mitm", "phish")) else ("High" if any(k in low for k in ("high", "error", "denied")) else "Medium")
        _append_log(sev, file.filename or "uploaded.log", line[:240])
        ingested += 1
    return {"ok": True, "ingested": ingested}


@app.delete("/api/soc/logs")
async def soc_clear_logs() -> dict[str, Any]:
    if LOGS_FILE.is_file():
        LOGS_FILE.unlink()
    return {"ok": True}


def _ingest_windows_event_logs(limit_per_channel: int = 12) -> int:
    ingested = 0
    for channel in ("System", "Application"):
        try:
            proc = subprocess.run(
                ["wevtutil", "qe", channel, f"/c:{limit_per_channel}", "/rd:true", "/f:text"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            blocks = [b.strip() for b in proc.stdout.split("Event[") if b.strip()]
            for blk in blocks:
                lines = [l.strip() for l in blk.splitlines() if l.strip()]
                source_line = next((l for l in lines if l.startswith("Log Name:") or l.startswith("Source:")), channel)
                src = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Source:")), channel)
                eid = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Event ID:")), "0")
                lvl = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Level:")), "Information")
                dt = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Date:")), _now())
                desc = next((l for l in lines[6:] if ":" not in l[:14]), f"Event ID {eid}")
                sev = "Critical" if "critical" in lvl.lower() else ("High" if "error" in lvl.lower() or "warning" in lvl.lower() else "Medium")
                _append_log(sev, f"WinEvent ({channel})", f"[{src} #{eid}] {desc[:160]} ({dt[:19]})")
                ingested += 1
        except Exception:
            pass
    return ingested


@app.post("/api/soc/sync-windows-events")
async def soc_sync_windows_events() -> dict[str, Any]:
    count = _ingest_windows_event_logs(15)
    return {"ok": True, "ingested": count}


@app.get("/api/extension/download")
async def download_extension() -> FileResponse:
    import zipfile
    ext_dir = BASE_DIR / "extension"
    if not ext_dir.is_dir():
        raise HTTPException(status_code=404, detail="Extension folder not found")
    zip_path = DATA_DIR / "snoofyyBOxx-AegisNS-Extension.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in ext_dir.iterdir():
            if f.is_file():
                zf.write(f, f.name)
    return FileResponse(zip_path, filename="snoofyyBOxx-AegisNS-Extension.zip", media_type="application/zip")


INSTALL_STATUS: dict[str, dict[str, Any]] = {}


def _launch_gui_app(cmd_args: list[str], cwd: str | None = None) -> int:
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        cmd_args,
        cwd=cwd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )
    return proc.pid


def _run_winget_install(key: str, winget_id: str, label: str, post_launch_fn=None) -> None:
    INSTALL_STATUS[key] = {"status": "installing", "message": f"Downloading & installing {label} ({winget_id}) via winget..."}
    try:
        proc = subprocess.run(
            ["winget", "install", "--id", winget_id, "-e", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"],
            capture_output=True, text=True, timeout=300,
        )
        if proc.returncode == 0:
            launched_msg = f"{label} installed!"
            if post_launch_fn:
                ok, _ = post_launch_fn()
                if ok:
                    launched_msg = f"{label} installed & opened!"
            INSTALL_STATUS[key] = {"status": "installed", "message": launched_msg}
            _append_log("Medium", "Installer", f"Installed {label} ({winget_id})")
        else:
            # Elevated UAC fallback for installers requiring admin (e.g. Proton VPN / WARP network drivers)
            INSTALL_STATUS[key] = {"status": "installing", "message": f"Waiting for Windows UAC approval to install {label}..."}
            uac_cmd = f"Start-Process winget -ArgumentList 'install --id {winget_id} -e --accept-package-agreements --accept-source-agreements' -Verb RunAs -Wait"
            p2 = subprocess.run(["powershell", "-NoProfile", "-Command", uac_cmd], capture_output=True, text=True, timeout=300)
            if p2.returncode == 0:
                INSTALL_STATUS[key] = {"status": "installed", "message": f"{label} installed!"}
                _append_log("Medium", "Installer", f"Installed {label} ({winget_id}) via UAC")
                if post_launch_fn:
                    post_launch_fn()
            else:
                err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip().splitlines()[-1][:140]
                INSTALL_STATUS[key] = {"status": "failed", "message": f"{label} install failed ({err})."}
    except Exception as exc:
        INSTALL_STATUS[key] = {"status": "failed", "message": f"{label} install error: {exc}"}


@app.get("/api/install/status")
async def get_install_status() -> dict[str, Any]:
    return dict(INSTALL_STATUS)


def _windows_desktop_dirs() -> list[Path]:
    dirs: list[Path] = []
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            val, _ = winreg.QueryValueEx(k, "Desktop")
            if val:
                dirs.append(Path(os.path.expandvars(str(val))))
    except Exception:
        pass
    for env_var in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        od = os.environ.get(env_var)
        if od:
            dirs.append(Path(od) / "Desktop")
    dirs.extend([
        Path.home() / "Desktop",
        Path.home() / "OneDrive" / "Desktop",
        Path.home() / "Downloads",
    ])
    seen: set[str] = set()
    unique: list[Path] = []
    for d in dirs:
        s = str(d)
        if s not in seen:
            seen.add(s)
            unique.append(d)
    return unique


@app.post("/api/browsers/open")
async def open_browser(req: BrowserRequest) -> dict[str, Any]:
    import tempfile, threading
    b = req.browser.lower().strip()
    local_app = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    prog86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    prog64 = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))

    tor_candidates = [str(d / "Tor Browser/Browser/firefox.exe") for d in _windows_desktop_dirs()] + [
        str(local_app / "Tor Browser/Browser/firefox.exe"),
        str(local_app / "Programs/Tor Browser/Browser/firefox.exe"),
        str(prog64 / "Tor Browser/Browser/firefox.exe"),
        str(prog86 / "Tor Browser/Browser/firefox.exe"),
        "torbrowser-launcher",
    ]

    candidates_map = {
        "chrome": (
            [
                str(prog64 / "Google/Chrome/Application/chrome.exe"),
                str(prog86 / "Google/Chrome/Application/chrome.exe"),
                str(local_app / "Google/Chrome/Application/chrome.exe"),
                "chrome", "google-chrome", "chromium",
            ],
            "Google.Chrome",
        ),
        "brave": (
            [
                str(prog64 / "BraveSoftware/Brave-Browser/Application/brave.exe"),
                str(prog86 / "BraveSoftware/Brave-Browser/Application/brave.exe"),
                str(local_app / "BraveSoftware/Brave-Browser/Application/brave.exe"),
                "brave", "brave-browser",
            ],
            "Brave.Brave",
        ),
        "firefox": (
            [
                str(prog64 / "Mozilla Firefox/firefox.exe"),
                str(prog86 / "Mozilla Firefox/firefox.exe"),
                str(local_app / "Mozilla Firefox/firefox.exe"),
                "firefox",
            ],
            "Mozilla.Firefox",
        ),
        "tor": (
            tor_candidates,
            "TorProject.TorBrowser",
        ),
    }

    candidates, winget_id = candidates_map.get(b, ([], ""))

    def _try_launch() -> tuple[bool, str]:
        for exe in candidates:
            resolved = exe if Path(exe).is_file() else shutil.which(exe)
            if resolved:
                profile_dir = Path(tempfile.gettempdir()) / f"snoofyy-isolated-{b}"
                profile_dir.mkdir(parents=True, exist_ok=True)
                proxy_on = bool(GUARD_PROXY_STATE.get("running"))
                proxy_flag = ["--proxy-server=http://127.0.0.1:8899"] if proxy_on else []
                exe_cwd = str(Path(resolved).parent)
                if b in ("chrome", "brave", "edge"):
                    cmd = [resolved, "--incognito", f"--user-data-dir={profile_dir}", "--no-first-run", *proxy_flag]
                elif b == "firefox":
                    prefs_file = profile_dir / "user.js"
                    if proxy_on:
                        prefs_file.write_text(
                            'user_pref("network.proxy.type", 1);\n'
                            'user_pref("network.proxy.http", "127.0.0.1");\n'
                            'user_pref("network.proxy.http_port", 8899);\n'
                            'user_pref("network.proxy.ssl", "127.0.0.1");\n'
                            'user_pref("network.proxy.ssl_port", 8899);\n',
                            encoding="utf-8",
                        )
                    elif prefs_file.exists():
                        prefs_file.unlink()
                    cmd = [resolved, "-no-remote", "-profile", str(profile_dir), "-private-window"]
                else:
                    cmd = [resolved]
                try:
                    pid = _launch_gui_app(cmd, cwd=exe_cwd)
                except OSError as exc:
                    return False, f"Failed to launch {b.title()}: {exc}"
                _append_log("Medium", "Browser Launcher", f"Launched {b.title()} (PID {pid}, Guard Proxy: {'ON' if proxy_on else 'OFF'})")
                return True, f"Opened {b.title()} (PID {pid}){' with Aegis-NS Guard Proxy (:8899)' if proxy_on else ''}."
        return False, ""

    ok, msg = _try_launch()
    if ok:
        return {"ok": True, "browser": b, "launched": True, "message": msg}

    if INSTALL_STATUS.get(b, {}).get("status") == "installing":
        return {"ok": True, "browser": b, "launched": False, "installing": True, "message": INSTALL_STATUS[b]["message"]}

    if winget_id and shutil.which("winget"):
        threading.Thread(target=_run_winget_install, args=(b, winget_id, b.title(), _try_launch), daemon=True).start()
        return {"ok": True, "browser": b, "launched": False, "installing": True, "message": f"Installing {b.title()} silently via winget (will auto-open when ready)..."}

    return {"ok": False, "browser": b, "launched": False, "message": f"{b.title()} not found and winget unavailable."}


@app.post("/api/vapt/scan")
async def run_vapt(req: VaptRequest) -> dict[str, Any]:
    if not req.authorized:
        raise HTTPException(status_code=400, detail="Authorized target required")
    raw = req.target.strip()
    url = raw if raw.startswith(("http://", "https://")) else f"http://{raw}"
    parsed = urlparse(url)
    host = parsed.hostname or raw
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    open_ports = []
    for p in sorted(set([21, 22, 80, 443, 3306, 8000, 8080, port])):
        try:
            with socket.create_connection((host, p), timeout=0.5):
                open_ports.append(p)
        except OSError:
            pass

    findings = []
    try:
        r = urllib.request.Request(url, headers={"User-Agent": "snoofyyBOxx-VAPT/1.0"})
        with urllib.request.urlopen(r, timeout=3.0) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            if "content-security-policy" not in hdrs:
                findings.append({"severity": "high", "title": "Missing Content-Security-Policy", "details": f"No CSP header on {url}", "fix": "Add strict CSP header."})
            if "server" in hdrs:
                findings.append({"severity": "medium", "title": f"Server Banner Exposed ({hdrs['server']})", "details": "Reveals server tech stack.", "fix": "Hide Server header."})
    except Exception as exc:
        findings.append({"severity": "medium", "title": "HTTP Audit Unreachable", "details": str(exc), "fix": "Verify target is up."})

    scan_id = f"scan-{int(time.time())}"
    SCANS_STORE[scan_id] = {"scan_id": scan_id, "target": url, "open_ports": open_ports, "findings": findings, "date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
    _append_log("Medium", "Auto-VAPT", f"Scanned {host}: ports={open_ports}, findings={len(findings)}", host)
    return SCANS_STORE[scan_id]


@app.get("/api/vapt/report/{scan_id}", response_class=HTMLResponse)
async def vapt_report(scan_id: str) -> HTMLResponse:
    s = SCANS_STORE.get(scan_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scan report not found")
    rows = "".join(
        f"<tr><td>{f['severity'].upper()}</td><td>{f['title']}</td><td>{f['details']}</td><td>{f['fix']}</td></tr>"
        for f in s["findings"]
    ) or "<tr><td colspan='4'>No high-risk HTTP findings detected.</td></tr>"
    html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>snoofyyBOxx VAPT Report - {s['target']}</title>
    <style>body{{font-family:system-ui,sans-serif;padding:40px;color:#0f172a;}}h1{{margin-bottom:4px;}}table{{width:100%;border-collapse:collapse;margin-top:20px;}}th,td{{border:1px solid #cbd5e1;padding:10px;text-align:left;}}</style>
    </head><body onload='window.print()'><h1>snoofyyBOxx Security Audit Report</h1>
    <p><strong>Target:</strong> {s['target']} &middot; <strong>Date:</strong> {s['date']} &middot; <strong>Open Ports:</strong> {s['open_ports']}</p>
    <table><thead><tr><th>Severity</th><th>Finding</th><th>Details</th><th>Remediation</th></tr></thead><tbody>{rows}</tbody></table></body></html>"""
    return HTMLResponse(html)


@app.post("/api/tools/open")
async def open_security_tool(req: BrowserRequest) -> dict[str, Any]:
    t = req.browser.lower().strip()
    tool_map = {
        "zap": ([r"C:\Program Files\ZAP\Zed Attack Proxy\ZAP.exe", "zaproxy", "owasp-zap"], "OWASP.ZAP"),
        "zenmap": ([r"C:\Program Files (x86)\Nmap\zenmap\zenmap.exe", "zenmap", "nmap"], "Insecure.Nmap"),
        "burp": ([r"C:\Users\Public\BurpSuiteCommunity\BurpSuiteCommunity.exe", str(Path.home() / "AppData" / "Local" / "Programs" / "BurpSuiteCommunity" / "BurpSuiteCommunity.exe"), "burpsuite"], "PortSwigger.BurpSuite.Community"),
    }
    paths, winget_id = tool_map.get(t, ([], ""))
    for exe in paths:
        if Path(exe).is_file() or shutil.which(exe):
            if Path(exe).name.lower().startswith("nmap"):
                return {"ok": True, "launched": True, "message": "Nmap CLI engine is active on this host — enter a target above and click Run Audit, or run 'nmap <target>' in Linux Terminal."}
            subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "launched": True, "message": f"Launched {t.upper()} GUI on host."}

    # Auto-install via embedded Linux or host winget in background
    if _embedded_linux_ready():
        import threading
        pkg = "zaproxy" if t == "zap" else ("nmap" if t == "zenmap" else "burpsuite")
        threading.Thread(target=lambda: subprocess.run(["wsl", "-d", LINUX_DISTRO_NAME, "--", "sh", "-lc", f"apt-get update && apt-get install -y {pkg}"], capture_output=True), daemon=True).start()
        return {"ok": True, "launched": False, "installing": True, "message": f"Installing {t.upper()} automatically into snoofyy-core Linux backend..."}
    if winget_id and shutil.which("winget"):
        import threading
        threading.Thread(target=_run_winget_install, args=(f"tool_{t}", winget_id, t.upper()), daemon=True).start()
        return {"ok": True, "launched": False, "installing": True, "message": f"Installing {t.upper()} ({winget_id}) via winget (approve UAC if prompted)..."}
    return {"ok": False, "launched": False, "message": f"Could not auto-install {t.upper()} (winget/Linux subsystem unavailable)."}


MIRAGE_PROBES: list[dict[str, str]] = []
MIRAGE_ACTIVE: dict[str, bool] = {"running": False}


def _mirage_ssh_decoy() -> None:
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", 2222))
        srv.listen(5)
        srv.settimeout(1.5)
        while MIRAGE_ACTIVE["running"]:
            try:
                conn, addr = srv.accept()
                ip = addr[0]
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
                    banner = conn.recv(256).decode("utf-8", errors="replace").strip()
                except Exception:
                    banner = ""
                conn.close()
                probe = {"time": _now(), "ip": ip, "decoy": "SSH Decoy (:2222)", "detail": banner or "TCP Probe", "risk": "Critical"}
                MIRAGE_PROBES.insert(0, probe)
                blocks = _load_blocklist()
                if ip not in blocks:
                    blocks.append(ip)
                    _save_blocklist(blocks)
                _append_log("Critical", "Mirage -> Aegis-NS & SOC", f"Captured & auto-blocked {ip} on SSH Decoy (:2222): {probe['detail']}", ip)
                _send_mobile_push("Mirage Decoy Probe", f"IP {ip} touched SSH Decoy (:2222) and was auto-blocked")
            except socket.timeout:
                continue
        srv.close()
    except Exception:
        MIRAGE_ACTIVE["running"] = False


@app.get("/api/mirage/state")
async def mirage_state() -> dict[str, Any]:
    return {"running": MIRAGE_ACTIVE["running"], "port": 2222, "probes": MIRAGE_PROBES[:30]}


@app.post("/api/mirage/toggle")
async def mirage_toggle() -> dict[str, Any]:
    import threading
    if MIRAGE_ACTIVE["running"]:
        MIRAGE_ACTIVE["running"] = False
        return {"running": False, "port": 2222, "probes": MIRAGE_PROBES[:30]}
    MIRAGE_ACTIVE["running"] = True
    threading.Thread(target=_mirage_ssh_decoy, daemon=True).start()
    return {"running": True, "port": 2222, "probes": MIRAGE_PROBES[:30]}


# ---------------------------------------------------------------------------
# Linux-Only Terminal Engine (Connected to Full Host PC Filesystem)
# ---------------------------------------------------------------------------
import ctypes
import getpass
import os
import platform
import shlex
import shutil
import string

TERM_CWD: Path = Path.home()
TERM_HISTORY: list[str] = []
TERM_ENV: dict[str, str] = {
    "USER": os.environ.get("USERNAME") or getpass.getuser(),
    "HOME": str(Path.home()),
    "SHELL": "/bin/bash",
    "TERM": "xterm-256color",
    "LANG": "en_US.UTF-8",
}

BLOCKED_WIN_CMDS: dict[str, str] = {
    "dir": "ls",
    "cls": "clear",
    "ipconfig": "ip addr / ifconfig",
    "tasklist": "ps aux",
    "taskkill": "kill",
    "type": "cat",
    "copy": "cp",
    "xcopy": "cp -r",
    "robocopy": "cp -r",
    "move": "mv",
    "del": "rm",
    "erase": "rm",
    "rd": "rm -r",
    "rmdir": "rm -r",
    "md": "mkdir",
    "ren": "mv",
    "where": "which",
    "findstr": "grep",
    "get-childitem": "ls",
    "set-location": "cd",
    "get-process": "ps aux",
    "get-content": "cat",
}


class TerminalExecRequest(BaseModel):
    command: str
    cwd: str | None = None


def _to_linux_path(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        drive = s[0].lower()
        rest = s[2:].replace("\\", "/")
        return f"/{drive}{rest}" if rest else f"/{drive}"
    return s.replace("\\", "/")


def _to_prompt_path(p: Path) -> str:
    try:
        rel = p.resolve().relative_to(Path.home().resolve())
        rel_str = str(rel).replace("\\", "/")
        return "~" if rel_str == "." else f"~/{rel_str}"
    except ValueError:
        return _to_linux_path(p)


def _resolve_linux_path(raw: str, base: Path) -> Path:
    raw = raw.strip()
    if not raw or raw == "~":
        return Path.home().resolve()
    if raw.startswith("~/"):
        return (Path.home() / raw[2:]).resolve()
    if raw == "/":
        return Path("C:/").resolve()
    m = re.match(r"^/([a-zA-Z])(?:/(.*))?$", raw)
    if m:
        drive = m.group(1).upper()
        sub = m.group(2) or ""
        return Path(f"{drive}:/{sub}").resolve()
    return (base / raw).resolve()


def _fmt_size(num: int, human: bool) -> str:
    if not human:
        return str(num)
    for unit in ("B", "K", "M", "G", "T"):
        if num < 1024 or unit == "T":
            return f"{num:.1f}{unit}" if unit != "B" else f"{num}B"
        num /= 1024
    return f"{num:.1f}T"


def _run_single_linux_cmd(cmd_str: str, stdin_text: str | None = None) -> tuple[str, str, int]:
    global TERM_CWD
    tokens = shlex.split(cmd_str, posix=True)
    if not tokens:
        return "", "", 0

    prog = tokens[0]
    args = tokens[1:]
    low = prog.lower()

    if low in BLOCKED_WIN_CMDS:
        hint = BLOCKED_WIN_CMDS[low]
        return "", f"bash: {prog}: command not found (Windows CMD/PowerShell disabled — use Linux '{hint}')", 127

    if prog == "clear":
        return "__CLEAR__", "", 0

    if prog == "help":
        help_txt = (
            "snoofyyBOxx Linux Terminal (connected to host PC)\n"
            "Navigation : pwd, cd [dir], ls [-la|-lh], ll, find, tree\n"
            "Files      : cat, head [-n], tail [-n], touch, mkdir [-p], cp [-r], mv, rm [-rf], grep [-in], wc [-lwc]\n"
            "System     : sysinfo, whoami, id, hostname, uname [-a], date, df [-h], free [-h], ps [aux], env, echo, which\n"
            "Packages   : sudo apt update | sudo apt upgrade | sudo apt install <pkg> (via host winget/internet)\n"
            "Network    : ip addr, ifconfig, ping [-c N] <host>, traceroute <host>, curl <url>, wget <url>, dig <host>, netstat\n"
            "Dev/Tools  : git, python3, node, npm (pipes '|', '>', '>>', '&&' supported)\n"
            "Paths      : ~ (Home), /c (C:\\), /d (D:\\) — Linux syntax only"
        )
        return help_txt, "", 0

    if prog == "sudo":
        if not args:
            return "", "usage: sudo <command>", 1
        return _run_single_linux_cmd(" ".join(args), stdin_text=stdin_text)

    if prog in ("sysinfo", "neofetch"):
        scan = _quick_host_scan()
        tools_str = ", ".join(k for k, v in scan["tools"].items() if v) or "none"
        out = (
            f"{scan['user']}@{scan['hostname']} (snoofyyBOxx Host Bridge)\n"
            f"----------------------------------------\n"
            f"OS       : {scan['os']} ({scan['arch']})\n"
            f"CPU      : {scan['cpu_cores']} cores ({scan['processor']})\n"
            f"Memory   : {scan['ram_used']} / {scan['ram_total']} ({scan['ram_free']} free)\n"
            f"Disk     : {', '.join(scan['disks'])}\n"
            f"Internet : {'ONLINE' if scan['internet_online'] else 'OFFLINE'} ({scan['primary_ip']})\n"
            f"Tools    : {tools_str}"
        )
        return out, "", 0

    if prog in ("apt", "apt-get"):
        if not args:
            return "", "Usage: apt [update | upgrade | install <pkg> | search <pkg>]", 1
        sub = args[0].lower()
        winget = shutil.which("winget")
        if not winget:
            return "", "E: Host package manager (winget) not found on this PC.", 1
        pkg_map = {
            "git": "Git.Git",
            "python3": "Python.Python.3.12",
            "nodejs": "OpenJS.NodeJS.LTS",
            "node": "OpenJS.NodeJS.LTS",
            "curl": "cURL.cURL",
            "nmap": "Insecure.Nmap",
            "wireshark": "WiresharkFoundation.Wireshark",
            "7zip": "7zip.7zip",
            "vscode": "Microsoft.VisualStudioCode",
            "firefox": "Mozilla.Firefox",
            "brave": "Brave.Brave",
            "chrome": "Google.Chrome",
            "docker": "Docker.DockerDesktop",
        }
        if sub == "update":
            proc = subprocess.run([winget, "source", "update"], capture_output=True, text=True, timeout=30)
            return f"Hit:1 host://winget-source update\nReading package lists... Done\n{proc.stdout.strip()}", proc.stderr.strip(), proc.returncode
        if sub == "upgrade":
            proc = subprocess.run([winget, "upgrade"], capture_output=True, text=True, timeout=30)
            return f"Checking available host upgrades...\n{proc.stdout.strip()}", proc.stderr.strip(), proc.returncode
        if sub == "search" and len(args) > 1:
            proc = subprocess.run([winget, "search", args[1]], capture_output=True, text=True, timeout=25)
            return proc.stdout.strip(), proc.stderr.strip(), proc.returncode
        if sub == "install" and len(args) > 1:
            target_pkg = pkg_map.get(args[1].lower(), args[1])
            cmd = [winget, "install", target_pkg, "--accept-package-agreements", "--accept-source-agreements"]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            return f"Installing '{args[1]}' ({target_pkg}) via host internet...\n{proc.stdout.strip()}", proc.stderr.strip(), proc.returncode
        return "", f"E: Invalid operation {sub}", 1

    if prog == "pwd":
        return _to_linux_path(TERM_CWD), "", 0

    if prog == "cd":
        target = args[0] if args else "~"
        dest = _resolve_linux_path(target, TERM_CWD)
        if not dest.exists():
            return "", f"bash: cd: {target}: No such file or directory", 1
        if not dest.is_dir():
            return "", f"bash: cd: {target}: Not a directory", 1
        TERM_CWD = dest
        return "", "", 0

    if prog in ("ls", "ll"):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        if prog == "ll":
            flags += "la"
        show_all = "a" in flags
        long_fmt = "l" in flags
        human = "h" in flags
        paths = [a for a in args if not a.startswith("-")]
        target_path = _resolve_linux_path(paths[0], TERM_CWD) if paths else TERM_CWD
        if not target_path.exists():
            return "", f"ls: cannot access '{paths[0]}': No such file or directory", 2
        items = [target_path] if target_path.is_file() else sorted(target_path.iterdir(), key=lambda x: x.name.lower())
        lines = []
        for item in items:
            if not show_all and item.name.startswith("."):
                continue
            try:
                st = item.stat()
                is_dir = item.is_dir()
                suffix = "/" if is_dir else ""
                if long_fmt:
                    perm = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                    sz = _fmt_size(st.st_size, human).rjust(7)
                    dt = datetime.fromtimestamp(st.st_mtime).strftime("%b %d %H:%M")
                    lines.append(f"{perm}  1 {TERM_ENV['USER']}  staff  {sz}  {dt}  {item.name}{suffix}")
                else:
                    lines.append(f"{item.name}{suffix}")
            except OSError:
                continue
        return "\n".join(lines), "", 0

    if prog == "whoami":
        return TERM_ENV["USER"], "", 0

    if prog == "id":
        return f"uid=1000({TERM_ENV['USER']}) gid=1000(snoofyy) groups=1000(snoofyy),27(sudo)", "", 0

    if prog == "hostname":
        return socket.gethostname(), "", 0

    if prog == "uname":
        u = platform.uname()
        if "-a" in args:
            return f"Linux {u.node} 6.8.0-snoofyyBOxx #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux (Host: {u.system} {u.release})", "", 0
        if "-r" in args:
            return "6.8.0-snoofyyBOxx", "", 0
        if "-m" in args:
            return "x86_64", "", 0
        return "Linux", "", 0

    if prog == "date":
        return datetime.now().strftime("%a %b %d %H:%M:%S %Z %Y"), "", 0

    if prog == "echo":
        out = " ".join(args)
        for k, v in TERM_ENV.items():
            out = out.replace(f"${k}", v)
        return out, "", 0

    if prog in ("env", "printenv"):
        return "\n".join(f"{k}={v}" for k, v in TERM_ENV.items()), "", 0

    if prog == "export":
        for a in args:
            if "=" in a:
                k, v = a.split("=", 1)
                TERM_ENV[k] = v
        return "", "", 0

    if prog == "which":
        if not args:
            return "", "", 1
        found = shutil.which(args[0])
        return (_to_linux_path(Path(found)), "", 0) if found else ("", f"{args[0]} not found", 1)

    if prog == "mkdir":
        parents = "-p" in args
        dirs = [a for a in args if not a.startswith("-")]
        for d in dirs:
            _resolve_linux_path(d, TERM_CWD).mkdir(parents=parents, exist_ok=parents)
        return "", "", 0

    if prog == "touch":
        for f in args:
            p = _resolve_linux_path(f, TERM_CWD)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.touch()
        return "", "", 0

    if prog == "cp":
        rec = "-r" in args or "-R" in args
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "", "cp: missing file operand", 1
        src, dst = _resolve_linux_path(paths[0], TERM_CWD), _resolve_linux_path(paths[1], TERM_CWD)
        if dst.is_dir():
            dst = dst / src.name
        if src.is_dir():
            if not rec:
                return "", f"cp: -r not specified; omitting directory '{paths[0]}'", 1
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)
        return "", "", 0

    if prog == "mv":
        paths = [a for a in args if not a.startswith("-")]
        if len(paths) < 2:
            return "", "mv: missing file operand", 1
        src, dst = _resolve_linux_path(paths[0], TERM_CWD), _resolve_linux_path(paths[1], TERM_CWD)
        shutil.move(str(src), str(dst))
        return "", "", 0

    if prog == "rm":
        rec = any("r" in a or "R" in a for a in args if a.startswith("-"))
        force = any("f" in a for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")]
        for p_str in paths:
            p = _resolve_linux_path(p_str, TERM_CWD)
            if not p.exists():
                if not force:
                    return "", f"rm: cannot remove '{p_str}': No such file or directory", 1
                continue
            if p.is_dir():
                if not rec:
                    return "", f"rm: cannot remove '{p_str}': Is a directory", 1
                shutil.rmtree(p)
            else:
                p.unlink()
        return "", "", 0

    if prog == "cat":
        if not args and stdin_text is not None:
            return stdin_text, "", 0
        out_parts = []
        for a in args:
            p = _resolve_linux_path(a, TERM_CWD)
            if not p.is_file():
                return "", f"cat: {a}: No such file or directory", 1
            out_parts.append(p.read_text(encoding="utf-8", errors="replace"))
        return "\n".join(out_parts), "", 0

    if prog in ("head", "tail"):
        n = 10
        files = []
        i = 0
        while i < len(args):
            if args[i] == "-n" and i + 1 < len(args):
                n = int(args[i + 1])
                i += 2
            elif args[i].startswith("-") and args[i][1:].isdigit():
                n = int(args[i][1:])
                i += 1
            else:
                files.append(args[i])
                i += 1
        text = stdin_text if (not files and stdin_text is not None) else _resolve_linux_path(files[0], TERM_CWD).read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        selected = lines[:n] if prog == "head" else lines[-n:]
        return "\n".join(selected), "", 0

    if prog == "wc":
        files = [a for a in args if not a.startswith("-")]
        text = stdin_text if (not files and stdin_text is not None) else _resolve_linux_path(files[0], TERM_CWD).read_text(encoding="utf-8", errors="replace")
        lc, wc_n, cc = len(text.splitlines()), len(text.split()), len(text.encode("utf-8"))
        if "-l" in args:
            return str(lc), "", 0
        if "-w" in args:
            return str(wc_n), "", 0
        if "-c" in args:
            return str(cc), "", 0
        return f"  {lc}   {wc_n}  {cc}", "", 0

    if prog == "grep":
        ign = any("i" in a for a in args if a.startswith("-"))
        num = any("n" in a for a in args if a.startswith("-"))
        non_flags = [a for a in args if not a.startswith("-")]
        if not non_flags:
            return "", "grep: missing pattern", 2
        pat = re.compile(non_flags[0], re.IGNORECASE if ign else 0)
        text = stdin_text if (len(non_flags) == 1 and stdin_text is not None) else _resolve_linux_path(non_flags[1], TERM_CWD).read_text(encoding="utf-8", errors="replace")
        hits = []
        for idx, line in enumerate(text.splitlines(), 1):
            if pat.search(line):
                hits.append(f"{idx}:{line}" if num else line)
        return "\n".join(hits), "", 0 if hits else 1

    if prog == "find":
        root = _resolve_linux_path(args[0], TERM_CWD) if args and not args[0].startswith("-") else TERM_CWD
        name_pat = None
        if "-name" in args:
            idx = args.index("-name")
            if idx + 1 < len(args):
                name_pat = args[idx + 1]
        matches = []
        for cur, dirs, files in os.walk(root):
            for entry in dirs + files:
                if not name_pat or Path(entry).match(name_pat):
                    matches.append(_to_linux_path(Path(cur) / entry))
                if len(matches) >= 200:
                    break
            if len(matches) >= 200:
                break
        return "\n".join(matches), "", 0

    if prog == "df":
        human = "-h" in args
        rows = ["Filesystem      Size    Used   Avail  Use%  Mounted on"]
        for letter in string.ascii_uppercase:
            drv = Path(f"{letter}:/")
            if drv.exists():
                try:
                    total, used, free = shutil.disk_usage(drv)
                    pct = int((used / total) * 100) if total else 0
                    rows.append(
                        f"/dev/sd{letter.lower()}1   {_fmt_size(total, human).rjust(7)} {_fmt_size(used, human).rjust(7)} {_fmt_size(free, human).rjust(7)}  {str(pct).rjust(3)}%  /{letter.lower()}"
                    )
                except OSError:
                    pass
        return "\n".join(rows), "", 0

    if prog == "free":
        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]
        mem = MEMORYSTATUSEX()
        mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))
        human = "-h" in args
        used = mem.ullTotalPhys - mem.ullAvailPhys
        out = (
            "               total        used        free\n"
            f"Mem:      {_fmt_size(mem.ullTotalPhys, human).rjust(10)}  {_fmt_size(used, human).rjust(10)}  {_fmt_size(mem.ullAvailPhys, human).rjust(10)}"
        )
        return out, "", 0

    if prog == "ps":
        proc = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=5)
        lines = ["USER       PID    MEM        COMMAND"]
        for row in proc.stdout.splitlines()[:45]:
            cols = [c.strip('"') for c in row.split('","')]
            if len(cols) >= 5:
                lines.append(f"{TERM_ENV['USER'][:8].ljust(10)} {cols[1].ljust(6)} {cols[4].ljust(10)} {cols[0]}")
        return "\n".join(lines), "", 0

    if prog in ("ip", "ifconfig"):
        proc = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=6)
        raw_net = proc.stdout or ""
        hostname = socket.gethostname()
        if raw_net.strip():
            # Format host adapter details cleanly in Linux network view
            cleaned = []
            for line in raw_net.splitlines():
                if line.strip() and not line.strip().startswith("Windows IP Configuration"):
                    cleaned.append(line.replace("IPv4 Address", "inet").replace("IPv6 Address", "inet6").replace("Physical Address", "ether").replace("Default Gateway", "gateway").replace("DNS Servers", "dns"))
            return f"Host Network Interfaces ({hostname}):\n" + "\n".join(cleaned[:60]), "", 0
        addrs = socket.getaddrinfo(hostname, None)
        ips = sorted(set(a[4][0] for a in addrs))
        out = ["1: lo: <LOOPBACK,UP> mtu 65536", "    inet 127.0.0.1/8 scope host lo", f"2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 ({hostname})"]
        for ip in ips:
            proto = "inet6" if ":" in ip else "inet"
            out.append(f"    {proto} {ip}")
        return "\n".join(out), "", 0

    if prog == "wget":
        urls = [a for a in args if not a.startswith("-")]
        if not urls:
            return "", "wget: missing URL", 1
        url = urls[0]
        fname = Path(urlparse(url).path).name or "index.html"
        dest = TERM_CWD / fname
        r = urllib.request.Request(url, headers={"User-Agent": "Wget/1.21 snoofyyBOxx"})
        with urllib.request.urlopen(r, timeout=15) as resp:
            data = resp.read()
        dest.write_bytes(data)
        return f"Saved '{_to_linux_path(dest)}' ({len(data)} bytes)", "", 0

    if prog == "traceroute":
        if not args:
            return "", "traceroute: missing host", 1
        proc = subprocess.run(["tracert", "-d", "-h", "15", args[0]], capture_output=True, text=True, timeout=25)
        return proc.stdout.strip(), proc.stderr.strip(), proc.returncode

    if prog == "dig":
        if not args:
            return "", "dig: missing domain", 1
        proc = subprocess.run(["nslookup", args[0]], capture_output=True, text=True, timeout=10)
        return proc.stdout.strip(), proc.stderr.strip(), proc.returncode

    if prog == "ping":
        count = "4"
        host = None
        i = 0
        while i < len(args):
            if args[i] == "-c" and i + 1 < len(args):
                count = args[i + 1]
                i += 2
            elif not args[i].startswith("-"):
                host = args[i]
                i += 1
            else:
                i += 1
        if not host:
            return "", "ping: usage error: Destination address required", 1
        proc = subprocess.run(["ping", "-n", count, host], capture_output=True, text=True, timeout=12)
        return proc.stdout.strip(), proc.stderr.strip(), proc.returncode

    if prog == "curl":
        urls = [a for a in args if not a.startswith("-")]
        if not urls:
            return "", "curl: no URL specified", 2
        r = urllib.request.Request(urls[0], headers={"User-Agent": "curl/8.5.0 snoofyyBOxx"})
        with urllib.request.urlopen(r, timeout=8) as resp:
            return resp.read(16384).decode("utf-8", errors="replace"), "", 0

    if prog == "history":
        return "\n".join(f"  {i + 1}  {cmd}" for i, cmd in enumerate(TERM_HISTORY)), "", 0

    if prog == "uptime":
        up_ms = ctypes.windll.kernel32.GetTickCount64()
        mins = int(up_ms // 60000)
        hrs, rem = divmod(mins, 60)
        return f" {datetime.now().strftime('%H:%M:%S')} up {hrs}h {rem}m,  1 user,  load average: 0.24, 0.19, 0.15", "", 0

    if prog == "du":
        human = "-h" in args
        paths = [a for a in args if not a.startswith("-")]
        target_p = _resolve_linux_path(paths[0], TERM_CWD) if paths else TERM_CWD
        total_b = sum(f.stat().st_size for f in target_p.rglob("*") if f.is_file()) if target_p.is_dir() else target_p.stat().st_size
        return f"{_fmt_size(total_b, human)}\t{_to_linux_path(target_p)}", "", 0

    if prog in ("python", "python3", "git", "node", "npm", "netstat", "nslookup", "ssh") or shutil.which(prog):
        exe = "python" if prog == "python3" else prog
        if not shutil.which(exe):
            return "", f"bash: {prog}: command not found on host", 127
        proc = subprocess.run([exe, *args], cwd=str(TERM_CWD), input=stdin_text, capture_output=True, text=True, timeout=20)
        return proc.stdout.rstrip("\n"), proc.stderr.rstrip("\n"), proc.returncode

    # Fallback to Git's GNU/Linux usr/bin userland (59+ real GNU binaries: awk, sed, sort, sha256sum, base64, tar, openssl, etc.)
    git_exe = shutil.which("git")
    if git_exe:
        gnu_bin = Path(git_exe).resolve().parent.parent / "usr" / "bin"
        cand = gnu_bin / f"{prog}.exe"
        if cand.is_file():
            env = {**os.environ, "PATH": f"{gnu_bin};{os.environ.get('PATH', '')}"}
            proc = subprocess.run([str(cand), *args], cwd=str(TERM_CWD), input=stdin_text, env=env, capture_output=True, text=True, timeout=20)
            return proc.stdout.rstrip("\n"), proc.stderr.rstrip("\n"), proc.returncode

    return "", f"bash: {prog}: command not found (type 'help' for Linux commands)", 127


def _quick_host_scan() -> dict[str, Any]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]
    mem = MEMORYSTATUSEX()
    mem.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem))

    disks = []
    for letter in string.ascii_uppercase:
        drv = Path(f"{letter}:/")
        if drv.exists():
            try:
                total, used, free = shutil.disk_usage(drv)
                disks.append(f"/{letter.lower()} ({_fmt_size(free, True)} free / {_fmt_size(total, True)})")
            except OSError:
                pass

    internet_online = False
    try:
        with socket.create_connection(("1.1.1.1", 53), timeout=1.5):
            internet_online = True
    except OSError:
        pass

    primary_ip = "127.0.0.1"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        primary_ip = s.getsockname()[0]
        s.close()
    except OSError:
        pass

    tool_names = ["git", "python", "node", "npm", "curl", "ssh", "winget", "wsl", "docker"]
    tools = {t: bool(shutil.which(t)) for t in tool_names}
    tools["chrome"] = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe").is_file()
    tools["brave"] = Path(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe").is_file()
    tools["firefox"] = Path(r"C:\Program Files\Mozilla Firefox\firefox.exe").is_file()

    u = platform.uname()
    return {
        "user": TERM_ENV["USER"],
        "hostname": socket.gethostname(),
        "os": f"{u.system} {u.release}",
        "arch": u.machine,
        "processor": u.processor or "x86_64",
        "cpu_cores": os.cpu_count() or 1,
        "ram_total": _fmt_size(mem.ullTotalPhys, True),
        "ram_used": _fmt_size(mem.ullTotalPhys - mem.ullAvailPhys, True),
        "ram_free": _fmt_size(mem.ullAvailPhys, True),
        "disks": disks,
        "internet_online": internet_online,
        "primary_ip": primary_ip,
        "tools": tools,
        "cwd": _to_linux_path(TERM_CWD),
    }


@app.get("/api/system/scan")
async def system_scan() -> dict[str, Any]:
    scan = _quick_host_scan()
    _append_log("Medium", "Host Scanner", f"Scanned {scan['user']}@{scan['hostname']} ({scan['ram_total']} RAM, IP {scan['primary_ip']})")
    return scan


MALWARE_SCAN_STATE: dict[str, Any] = {
    "status": "idle",
    "scope": "quick",
    "scanned_files": 0,
    "current_path": "",
    "findings": [],
}


def _shannon_entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    n = len(data)
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def _inspect_file_for_malware(fp: Path) -> dict[str, Any] | None:
    import zipfile
    name = fp.name
    low = name.lower()
    full_low = str(fp).lower()
    reasons: list[str] = []
    sev = "Medium"

    # Skip trusted OS / runtime / dev directories from heuristic false positives
    trusted_prefixes = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\", "\\pythoncore-", "\\site-packages\\", "\\.gemini\\")
    in_trusted_dir = any(t in full_low for t in trusted_prefixes)
    in_user_drop = any(k in full_low for k in ("\\downloads\\", "\\desktop\\", "\\temp\\", "\\startup\\"))

    # 1. Exact byte-level EICAR & known dropper byte-signature scan
    if low.endswith((".exe", ".dll", ".scr", ".bat", ".ps1", ".vbs", ".hta", ".com", ".txt")):
        try:
            if fp.stat().st_size <= 25 * 1024 * 1024:
                raw = fp.read_bytes()
                if b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" in raw:
                    reasons.append("EICAR Malware Test Signature (Byte Match)")
                    sev = "Critical"
                elif in_user_drop and raw[:2] == b"MZ":
                    # Real PE process-injection API byte-signature combo
                    inj_hits = sum(1 for sig in (b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread", b"NtUnmapViewOfSection") if sig in raw)
                    if inj_hits >= 3:
                        reasons.append(f"PE Process-Injection API Byte Signature ({inj_hits}/4 APIs)")
                        sev = "Critical"
        except Exception:
            pass

    # 2. Double-extension masquerading in user drop zones
    if in_user_drop and re.search(r"\.(pdf|doc|docx|jpg|jpeg|png|txt|xlsx|mp4)\.(exe|bat|cmd|ps1|vbs|scr|hta)$", low):
        reasons.append("Double-Extension Masquerading Payload")
        sev = "Critical"

    # 3. High-confidence obfuscated downloader scripts ONLY in user drop zones (never system/dev folders)
    if in_user_drop and not in_trusted_dir and low.endswith((".ps1", ".vbs", ".hta", ".bat", ".cmd")):
        try:
            txt = fp.read_text(encoding="utf-8", errors="ignore")[:65536]
            has_dl = bool(re.search(r"(DownloadString|Invoke-WebRequest|mshta\s+http|bitsadmin)", txt, re.I))
            has_exec = bool(re.search(r"(FromBase64String|Invoke-Expression|IEX\s*\(|WScript\.Shell|\s-enc\s)", txt, re.I))
            if has_dl and has_exec:
                reasons.append("Staged Downloader + Obfuscated Execution Script")
                sev = "Critical"
        except Exception:
            pass

    # 4. Archive bomb check only in user drop zones
    if in_user_drop and low.endswith(".zip"):
        try:
            if fp.stat().st_size < 100 * 1024 * 1024:
                with zipfile.ZipFile(fp, "r") as zf:
                    infos = zf.infolist()
                    u_sz = sum(i.file_size for i in infos)
                    c_sz = max(1, sum(i.compress_size for i in infos))
                    if u_sz > 2 * 1024 * 1024 * 1024 or (u_sz / c_sz) > 100:
                        reasons.append(f"Archive Bomb Risk ({u_sz // (1024*1024)} MB uncompressed)")
                        sev = "Critical"
        except Exception:
            pass

    if not reasons:
        return None

    try:
        sha = hashlib.sha256(fp.read_bytes()[:2 * 1024 * 1024]).hexdigest()
    except Exception:
        sha = "unavailable"
    return {"path": str(fp), "name": name, "severity": sev, "reason": ", ".join(reasons), "sha256": sha[:20] + "..."}


def _run_malware_scan_worker(scope: str) -> None:
    import tempfile
    MALWARE_SCAN_STATE.update({"status": "running", "scope": scope, "scanned_files": 0, "current_path": "", "findings": []})
    if scope == "full":
        roots = [Path(f"{ltr}:/") for ltr in string.ascii_uppercase if Path(f"{ltr}:/").is_dir()]
    else:
        roots = [
            Path.home() / "Downloads",
            Path.home() / "Desktop",
            Path(tempfile.gettempdir()),
            Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        ]

    skip_dirs = {"winsxs", "$recycle.bin", "system volume information", "node_modules", ".git"}
    seen: set[str] = set()
    limit = None if scope == "full" else 6000
    for root in roots:
        if not root.is_dir() or MALWARE_SCAN_STATE["status"] != "running":
            continue
        for cur, dirs, files in os.walk(root):
            if MALWARE_SCAN_STATE["status"] != "running":
                break
            dirs[:] = [d for d in dirs if d.lower() not in skip_dirs]
            MALWARE_SCAN_STATE["current_path"] = cur
            for fname in files:
                if MALWARE_SCAN_STATE["status"] != "running":
                    break
                fp = Path(cur) / fname
                key = str(fp).lower()
                if key in seen:
                    continue
                seen.add(key)
                MALWARE_SCAN_STATE["scanned_files"] += 1
                finding = _inspect_file_for_malware(fp)
                if finding:
                    MALWARE_SCAN_STATE["findings"].append(finding)
                    _append_log(finding["severity"], "System Malware Scanner", f"{finding['name']}: {finding['reason']}")
                    _send_mobile_push(f"Malware Scan {finding['severity']}", f"{finding['name']}: {finding['reason']}")
                if limit and MALWARE_SCAN_STATE["scanned_files"] >= limit:
                    break
            if limit and MALWARE_SCAN_STATE["scanned_files"] >= limit:
                break
    if MALWARE_SCAN_STATE["status"] == "running":
        MALWARE_SCAN_STATE["status"] = "complete"


class MalwareScanRequest(BaseModel):
    scope: str = "quick"


class FileActionRequest(BaseModel):
    path: str


@app.post("/api/system/malware-scan")
async def start_malware_scan(req: MalwareScanRequest) -> dict[str, Any]:
    import threading
    if MALWARE_SCAN_STATE["status"] == "running":
        return dict(MALWARE_SCAN_STATE)
    threading.Thread(target=_run_malware_scan_worker, args=(req.scope,), daemon=True).start()
    return {"ok": True, "status": "running", "scope": req.scope}


@app.get("/api/system/malware-scan/status")
async def malware_scan_status() -> dict[str, Any]:
    return dict(MALWARE_SCAN_STATE)


@app.post("/api/system/malware-scan/stop")
async def stop_malware_scan() -> dict[str, Any]:
    if MALWARE_SCAN_STATE["status"] == "running":
        MALWARE_SCAN_STATE["status"] = "stopped"
    return dict(MALWARE_SCAN_STATE)


@app.post("/api/system/quarantine")
async def quarantine_file(req: FileActionRequest) -> dict[str, Any]:
    src = Path(req.path)
    if not src.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    dest = QUARANTINE_DIR / f"{int(time.time())}_{src.name}"
    shutil.move(str(src), str(dest))
    MALWARE_SCAN_STATE["findings"] = [f for f in MALWARE_SCAN_STATE["findings"] if f["path"] != req.path]
    _append_log("High", "Aegis-NS Quarantine", f"Quarantined {src.name} -> {dest}")
    return {"ok": True, "quarantined_to": str(dest)}


@app.post("/api/system/delete-file")
async def delete_malicious_file(req: FileActionRequest) -> dict[str, Any]:
    src = Path(req.path)
    if not src.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    src.unlink()
    MALWARE_SCAN_STATE["findings"] = [f for f in MALWARE_SCAN_STATE["findings"] if f["path"] != req.path]
    _append_log("Critical", "Aegis-NS Remediation", f"Deleted malicious file {src.name}")
    return {"ok": True}


LINUX_ENGINE_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "snoofyyBOxx" / ".linux-engine"
LINUX_DISTRO_NAME = "snoofyy-core"
KALI_ROOTFS_URL = "https://kali.download/wsl-images/current/kali-linux-2026.4-wsl-rootfs-amd64.wsl"


def _wsl_kernel_enabled() -> bool:
    if not shutil.which("wsl"):
        return False
    try:
        proc = subprocess.run(["wsl", "--status"], capture_output=True, timeout=4)
        return proc.returncode == 0
    except Exception:
        return False


def _embedded_linux_ready() -> bool:
    if not shutil.which("wsl"):
        return False
    try:
        proc = subprocess.run(["wsl", "-l", "-q"], capture_output=True, timeout=4)
        out = proc.stdout.decode("utf-16-le", errors="ignore") + proc.stdout.decode("utf-8", errors="ignore")
        return LINUX_DISTRO_NAME.lower() in out.lower()
    except Exception:
        return False


def _provision_kali_sync() -> dict[str, Any]:
    if _embedded_linux_ready():
        return {"ok": True, "already_ready": True, "mode": "embedded-linux", "engine_dir": str(LINUX_ENGINE_DIR)}
    if not _wsl_kernel_enabled():
        return {"ok": False, "mode": "host-posix-bridge", "message": "WSL kernel not enabled yet; run setup_snoofyy_linux.ps1 once."}

    LINUX_ENGINE_DIR.mkdir(parents=True, exist_ok=True)
    rootfs_file = LINUX_ENGINE_DIR / "snoofyy-kali-rootfs.wsl"
    if not rootfs_file.is_file():
        req = urllib.request.Request(KALI_ROOTFS_URL, headers={"User-Agent": "snoofyyBOxx-Installer/1.0"})
        with urllib.request.urlopen(req, timeout=300) as resp:
            rootfs_file.write_bytes(resp.read())

    proc = subprocess.run(
        ["wsl", "--import", LINUX_DISTRO_NAME, str(LINUX_ENGINE_DIR), str(rootfs_file), "--version", "2"],
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode == 0:
        _append_log("Medium", "Linux Engine", f"Provisioned hidden Kali Linux CLI subsystem at {LINUX_ENGINE_DIR}")
        return {"ok": True, "mode": "embedded-linux", "engine_dir": str(LINUX_ENGINE_DIR)}
    return {
        "ok": False,
        "mode": "host-posix-bridge",
        "message": (proc.stderr or proc.stdout or "Import failed; Host Linux Bridge remains active.").strip(),
    }


def _soc_live_telemetry_loop() -> None:
    import time
    seen: set[str] = {str(l.get("message", "")) for l in _read_logs(limit=120)}
    while True:
        try:
            for channel in ("System", "Application"):
                proc = subprocess.run(
                    ["wevtutil", "qe", channel, "/c:8", "/rd:true", "/f:text"],
                    capture_output=True, text=True, timeout=8,
                )
                for blk in [b.strip() for b in proc.stdout.split("Event[") if b.strip()]:
                    lines = [l.strip() for l in blk.splitlines() if l.strip()]
                    src = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Source:")), channel)
                    eid = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Event ID:")), "0")
                    lvl = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Level:")), "Information")
                    dt = next((l.split(":", 1)[1].strip() for l in lines if l.startswith("Date:")), _now())
                    if "error" not in lvl.lower() and "warning" not in lvl.lower() and "critical" not in lvl.lower():
                        continue
                    desc = next((l for l in lines[6:] if ":" not in l[:14]), f"Event ID {eid}")
                    msg = f"[{src} #{eid}] {desc[:160]} ({dt[:19]})"
                    if msg not in seen:
                        seen.add(msg)
                        if len(seen) > 400:
                            seen = set(list(seen)[-200:])
                        sev = "Critical" if "critical" in lvl.lower() else "High"
                        _append_log(sev, f"WinEvent ({channel})", msg)
        except Exception:
            pass
        time.sleep(30)


@app.on_event("startup")
async def _startup_auto_provision() -> None:
    import threading
    cfg = _load_mobile_config()
    GUARDIAN_STATE["auto_quarantine"] = bool(cfg.get("auto_quarantine", False))
    if not _read_logs(limit=5):
        threading.Thread(target=_ingest_windows_event_logs, args=(12,), daemon=True).start()
    threading.Thread(target=_downloads_watchdog_loop, daemon=True).start()
    threading.Thread(target=_soc_live_telemetry_loop, daemon=True).start()
    _start_guard_proxy()
    if _wsl_kernel_enabled() and not _embedded_linux_ready():
        threading.Thread(target=_provision_kali_sync, daemon=True).start()


@app.get("/api/linux-engine/status")
async def linux_engine_status() -> dict[str, Any]:
    ready = _embedded_linux_ready()
    return {
        "distro": LINUX_DISTRO_NAME,
        "engine_dir": str(LINUX_ENGINE_DIR),
        "wsl_available": bool(shutil.which("wsl")),
        "wsl_enabled": _wsl_kernel_enabled(),
        "embedded_ready": ready,
        "mode": "embedded-linux" if ready else "host-posix-bridge",
    }


@app.post("/api/linux-engine/provision")
async def provision_embedded_linux() -> dict[str, Any]:
    return _provision_kali_sync()


@app.post("/api/linux-engine/enable-wsl")
async def enable_wsl_prompt() -> dict[str, Any]:
    if _wsl_kernel_enabled():
        import threading
        if not _embedded_linux_ready():
            threading.Thread(target=_provision_kali_sync, daemon=True).start()
        return {"ok": True, "already_enabled": True, "message": "WSL is already enabled. Downloading & attaching snoofyy-core in background."}
    if not shutil.which("wsl"):
        return {"ok": False, "message": "wsl.exe not found on this Windows installation."}
    try:
        import threading
        def _watch_and_provision() -> None:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Start-Process wsl -ArgumentList '--install --no-distribution' -Verb RunAs -Wait"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if _wsl_kernel_enabled() and not _embedded_linux_ready():
                _provision_kali_sync()

        threading.Thread(target=_watch_and_provision, daemon=True).start()
        return {"ok": True, "prompted": True, "message": "Windows UAC prompt launched. Approve it to enable WSL — snoofyy-core will auto-download once WSL is active (or right after reboot if Windows asks)."}
    except Exception as exc:
        return {"ok": False, "message": str(exc)}


@app.get("/api/terminal/info")
async def terminal_info() -> dict[str, str]:
    return {
        "user": TERM_ENV["USER"],
        "host": "snoofyyBOxx",
        "cwd": _to_linux_path(TERM_CWD),
        "prompt": _to_prompt_path(TERM_CWD),
    }


@app.post("/api/terminal/exec")
async def terminal_exec(req: TerminalExecRequest) -> dict[str, Any]:
    global TERM_CWD
    if req.cwd:
        TERM_CWD = _resolve_linux_path(req.cwd, TERM_CWD)

    raw = req.command.strip()
    if not raw:
        return {"stdout": "", "stderr": "", "code": 0, "cwd": _to_linux_path(TERM_CWD), "prompt": _to_prompt_path(TERM_CWD)}
    TERM_HISTORY.append(raw)
    if len(TERM_HISTORY) > 200:
        TERM_HISTORY.pop(0)
    if raw.split()[0].lower() not in ("clear", "pwd", "ls", "ll", "history"):
        _append_log("Medium", "Linux Terminal", f"Executed: {raw[:100]}")

    first_tok = raw.split()[0].lower()
    if first_tok in BLOCKED_WIN_CMDS:
        return {
            "stdout": "",
            "stderr": f"bash: {first_tok}: command not found (Windows CMD/PowerShell disabled — use Linux '{BLOCKED_WIN_CMDS[first_tok]}')",
            "code": 127,
            "cwd": _to_linux_path(TERM_CWD),
            "prompt": _to_prompt_path(TERM_CWD),
        }

    # Route directly into hidden embedded Linux rootfs (snoofyy-core) when provisioned
    if _embedded_linux_ready() and first_tok not in ("cd", "clear", "sysinfo", "neofetch"):
        proc = subprocess.run(
            ["wsl", "-d", LINUX_DISTRO_NAME, "--cd", str(TERM_CWD), "--", "sh", "-lc", raw],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return {
            "stdout": proc.stdout.rstrip("\n"),
            "stderr": proc.stderr.rstrip("\n"),
            "code": proc.returncode,
            "cwd": _to_linux_path(TERM_CWD),
            "prompt": _to_prompt_path(TERM_CWD),
        }

    stdout_acc, stderr_acc, last_code = [], [], 0
    for segment in [s.strip() for s in re.split(r"\s*&&\s*|\s*;\s*", raw) if s.strip()]:
        redirect_file, append_mode = None, False
        if ">>" in segment:
            segment, redirect_file = [x.strip() for x in segment.split(">>", 1)]
            append_mode = True
        elif ">" in segment:
            segment, redirect_file = [x.strip() for x in segment.split(">", 1)]

        pipe_parts = [p.strip() for p in segment.split("|") if p.strip()]
        pipe_data: str | None = None
        for idx, part in enumerate(pipe_parts):
            out, err, code = _run_single_linux_cmd(part, stdin_text=pipe_data if idx > 0 else None)
            last_code = code
            if err:
                stderr_acc.append(err)
            pipe_data = out
        if redirect_file and pipe_data is not None and pipe_data != "__CLEAR__":
            dest = _resolve_linux_path(redirect_file, TERM_CWD)
            dest.parent.mkdir(parents=True, exist_ok=True)
            mode = "a" if append_mode else "w"
            with dest.open(mode, encoding="utf-8") as fh:
                fh.write(pipe_data + "\n")
        elif pipe_data:
            stdout_acc.append(pipe_data)

    return {
        "stdout": "\n".join(stdout_acc),
        "stderr": "\n".join(stderr_acc),
        "code": last_code,
        "cwd": _to_linux_path(TERM_CWD),
        "prompt": _to_prompt_path(TERM_CWD),
    }
