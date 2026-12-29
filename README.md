<p align="center">
  <img src="./assets/snoofyyBOxx-hexwolf.jpg" alt="snoofyyBOxx Hex-Eye Wolf Logo" width="160" />
</p>

<h1 align="center">snoofyyBOxx</h1>

<p align="center">
  <strong>Zero-VirtualBox Kali Linux CLI · OS-Enforced Aegis-NS Firewall · Sentinel X SIEM · Isolated Browsers — in one local-first workspace.</strong>
</p>

<p align="center">
  <a href="https://snoofyyboxx.onrender.com/"><img src="https://img.shields.io/badge/Website-snoofyyboxx.onrender.com-7dd3fc?style=for-the-badge" alt="Website" /></a>
  <a href="https://github.com/ArnabHalder-CS/snoofyyBOxx/releases/tag/v1.2.0"><img src="https://img.shields.io/badge/Release-v1.2.0-d4ff00?style=for-the-badge" alt="Release" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-10b981?style=for-the-badge" alt="License" /></a>
</p>

> **Why snoofyyBOxx?** Instead of installing a 10 GB VirtualBox VM, a 6 GB SIEM stack, and separate privacy tools, `snoofyyBOxx` gives you a hidden WSL2 Kali Rolling CLI (sharing normal host storage), an OS-enforced firewall with GeoIP/Google Maps threat tracking, a `< 50 MB` SIEM + malware scanner, and isolated browsers in one ~42 MB app.

---

## Live Workspace Preview

### 1. Mission Control (2.5s Live Telemetry & Posture Score)
![snoofyyBOxx Mission Control](./public/assets/mission-control.png)

### 2. Aegis-NS Firewall (GeoIP, Google Maps, OSINT, Tamper Guard & Mobile Push)
![snoofyyBOxx Aegis-NS Firewall](./public/assets/aegis-ns.png)

### 3. Embedded Kali Linux CLI (`snoofyy-core` with Live Syntax Highlighting)
![snoofyyBOxx Kali Linux Terminal](./public/assets/kali-terminal.png)

---

## Core Modules

1. **Mission Control (Live Telemetry):**
   - 2.5-second auto-streaming command center with a live **System Security Posture Score (`0–100`)**, RAM sparkline, and **One-Brain Team Sync** feed.
2. **Aegis-NS Intelligent Firewall:**
   - Real-time host socket inspection with GeoIP location, **Google Maps**, **VirusTotal**, **AbuseIPDB**, and **Shodan** links.
   - OS-level **Windows Defender Firewall** IP blocking (`netsh advfirewall`) + one-click **Hardened Mode** (`21, 23, 135-139, 445, 3389` inbound lock).
   - **Laptop Tamper & Integrity Guard:** Baseline & drift detection for Windows Firewall Allow Rules, Startup `Run` keys, and Local Administrator accounts.
   - **Guardian Watchdog & Mobile Push:** Monitors `~/Downloads` for archive bombs and risky executables with instant `ntfy.sh` / webhook mobile alerts.
3. **Aegis-NS Guard Proxy (`127.0.0.1:8899`) & Browser Extension:**
   - Manifest V3 extension + Developer Console (`F12`) panel for Chrome, Brave, and Edge, auto-loaded in isolated browser sessions (`Tor`, `Brave`, `Firefox`, `Chrome`).
4. **Sentinel X SOC & Malware Scanner:**
   - Lightweight (`< 50 MB`) SIEM automatically ingesting Windows `System` & `Application` Event Logs (`wevtutil`) alongside byte-level Malware/EICAR/PE injection scanning and Quarantine/Delete remediation.
5. **Hidden Kali Linux CLI (`snoofyy-core`) & Mirage SSH Decoy (`:2222`):**
   - Dynamic sparse WSL2 Kali Rolling CLI using normal host storage (zero VirtualBox) plus a real TCP SSH honeypot synced to Aegis-NS and Sentinel X SOC.

---

## Downloads (`v1.2.0`)

- **Windows (`.exe` + System Tray + Desktop Shortcut):** [Download snoofyyBOxx.exe](https://github.com/ArnabHalder-CS/snoofyyBOxx/releases/download/v1.2.0/snoofyyBOxx.exe)
- **Linux / macOS Portable Bundle:** [Download snoofyyBOxx-Linux-macOS-v1.2.0.zip](https://github.com/ArnabHalder-CS/snoofyyBOxx/releases/download/v1.2.0/snoofyyBOxx-Linux-macOS-v1.2.0.zip)
- **Browser Extension (`.zip`):** [Download snoofyyBOxx-AegisNS-Extension-v1.2.0.zip](https://github.com/ArnabHalder-CS/snoofyyBOxx/releases/download/v1.2.0/snoofyyBOxx-AegisNS-Extension-v1.2.0.zip)

---

## Connected Security Ecosystem

- **Be a Mastermind (62+ Multi-Range Cyber Labs):** https://be-a-mastermind.onrender.com/
- **ROCK Bank Academy:** https://rockbank-academy.onrender.com/
- **NightHunter Defensive Suite:** https://night-hunter-0br7.onrender.com/
- **Arnab Halder Portfolio:** https://arnabhalder-cs.github.io/

---

## Legal, Safety & License

- **License:** [GNU General Public License v3.0 (GPL-3.0)](./LICENSE) &middot; Copyright &copy; 2026 Arnab Halder
- **Authorized Use Only:** Built strictly for privacy isolation, defensive monitoring, and authorized security auditing. See [Privacy Policy](https://snoofyyboxx.onrender.com/legal/privacy.html), [Terms](https://snoofyyboxx.onrender.com/legal/terms.html), [Trademarks](https://snoofyyboxx.onrender.com/legal/trademarks.html), and [Disclaimer](https://snoofyyboxx.onrender.com/legal/disclaimer.html).
