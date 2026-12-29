# snoofyyBOxx — Product Master Plan & Architecture Blueprint

**Tagline:** *Zero-Trace Cyber Cafe • Autonomous VAPT • AI Mirage Trap*  
**Target Package Size:** ~2.5 GB Core Container + Modular Packs  
**Cost Model:** 100% Free & Open-Source (Local Execution, Zero Cloud Risk)  
**Target Release:** January 20–24

---

## 1. Executive Summary
**snoofyyBOxx** is a portable, zero-trace cybersecurity workspace and autonomous security lab packaged as a single downloadable platform. Instead of installing dozens of conflicting tools or risking a primary OS, users launch isolated "booths" directly in their browser—combining private multi-browser sandboxing, automated VAPT reporting, live network X-Ray monitoring, and an AI-powered deception trap.

---

## 2. Core Product Pillars

| Module | What It Does | Key Technologies |
| :--- | :--- | :--- |
| **1. Zero-Trace Cyber Cafe** | Isolated Linux desktop streamed in-browser with Tor, Brave, Firefox, and Chromium + VPN/Proxy routing and **1-Second Panic Nuke**. | Docker, Debian Slim, XFCE, noVNC, `tmpfs` (RAM-only) |
| **2. Auto-VAPT & Report Engine** | Accepts an authorized URL/IP, runs smart staged recon & template scans, correlates findings with AI, and exports a branded PDF report. | Python (FastAPI), Nmap, WhatWeb, Nuclei, WeasyPrint/ReportLab |
| **3. AI Mirage Deception Grid** | Silently routes suspicious probes into a fake AI-generated OS/HTTP honeypot that invents realistic responses while profiling the attacker. | Cowrie / Custom FastAPI Decoy + Free AI API / Ollama |
| **4. Live X-Ray & SOC/DFIR** | Real-time DNS/connection HUD, packet inspection (`tshark`), YARA scanning, and plain-English AI incident summaries. | TShark, YARA, WebSockets, Next.js/React HUD |

---

## 3. Product Directory Structure

```text
snoofyyBOxx/
├── docker-compose.yml              # One-command product launch
├── docs/
│   ├── PRODUCT_MASTER_PLAN.md      # Architecture & roadmap
│   └── PITCH_ONE_PAGER.md          # Professor / Examiner pitch sheet
├── templates/
│   └── vapt-report-template.html   # Branded executive PDF/HTML report template
├── assets/                         # Product posters, logos, screenshots
├── backend/                        # FastAPI + Docker SDK + VAPT + Mirage AI
├── frontend/                       # Command Center UI (Next.js / Tailwind)
└── images/
    ├── cafe-os/                    # <2.5 GB Slim Linux + Browsers + noVNC
    └── mirage-trap/                # Isolated AI Deception Honeypot
```

---

## 4. Execution Roadmap (Fast-Track)

- **Phase 1 — Core Cyber Cafe (~2.5 GB):** Slim `Dockerfile` (XFCE + noVNC + Tor/Brave/Firefox/Chromium) + Launcher API with Start, Timer, and 1-Click Panic Nuke.
- **Phase 2 — Auto-VAPT Engine:** Smart Recon (`nmap` + `whatweb`) -> Targeted `nuclei` templates -> AI correlation -> Branded PDF export.
- **Phase 3 — Mirage AI Trap + Live X-Ray:** Decoy honeypot + WebSocket DNS/packet HUD + AI Triage Dossier.
- **Phase 4 — Packaging & Launch:** Image size optimization (<2.5 GB), clean install test, demo video, and final presentation.
