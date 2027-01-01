<div align="center">

# HTML Audit Panel

**Strictly read-only, zero-dependency local security posture audit dashboard for Linux & Windows.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9?style=for-the-badge&logo=githubpages&logoColor=white)](https://danielalvalf.github.io/html-audit-panel/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](#quick-start-linux)
[![Platform](https://img.shields.io/badge/Platform-Linux_%7C_Windows-22c55e?style=for-the-badge)](#key-features)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-10b981?style=for-the-badge)](#key-features)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](LICENSE)

**English** · [Español](README.es.md)

[Try the Interactive Demo](https://danielalvalf.github.io/html-audit-panel/) · [Security Model](#security-model) · [Linux Quick Start](#quick-start-linux) · [Windows Quick Start](#quick-start-windows)

</div>

---

## Preview

Explore sanitized Linux and Windows snapshots directly in your browser — no installation required — via **[GitHub Pages](https://danielalvalf.github.io/html-audit-panel/)**.

| Linux Mode (`Ubuntu 24.04` demo) | Windows Mode (`Windows 11` demo) |
| :---: | :---: |
| ![HTML Audit Panel Linux view](docs/screenshots/demo-linux.png) | ![HTML Audit Panel Windows view](docs/screenshots/demo-windows.png) |

---

## Why HTML Audit Panel?

Most host-auditing tools either require heavyweight agents, third-party packages, root/admin execution, or send telemetry to an external backend. **HTML Audit Panel** runs locally using only the **Python 3.10+ standard library** and built-in OS tools, never modifies system state, and renders a clean, didactic SOC-style HTML dashboard in your browser.

### Key Features

- **Real Cross-Platform Architecture (Linux + Windows):** Dedicated native collectors (`src/collectors/linux.py` and `src/collectors/windows.py`) with zero cross-OS module coupling.
- **Zero External Dependencies:** Pure Python 3.10+ standard library plus native OS utilities (`ss`, `ps`, `systemctl`, `crontab`, `apt`, `ufw`, `fail2ban-client`, `journalctl` on Linux; `netstat`, `tasklist`, `netsh`, `schtasks`, `winreg`, optional PowerShell and `winget` on Windows). No `pip install`, no `node_modules`, no external CDNs.
- **Strictly Read-Only:** Never edits configurations, Registry keys, services, or firewall rules. Stores private JSON snapshots with a `0–100` posture score.
- **Customizable Local Baseline & Drift Detection:**
  - Linux: `~/.config/linux-audit-panel/baseline.json` (`0600` permissions)
  - Windows: `%LOCALAPPDATA%\linux-audit-panel\baseline.json`
  - Includes `--init-baseline` to generate a clean baseline tailored to your machine and highlight new exposed ports, unusual outbound IPs, persistence entries, or pending updates across runs.
- **Didactic Findings:** Every finding (`Alta`, `Media`, `Baja`, `Info`) explains *what it means*, *what read-only check to run next*, and the exact technical evidence (UI currently in Spanish).
- **Adaptive SOC Dashboard:**
  - Dark & Light theme switcher persisted in `localStorage`.
  - Posture score SVG ring (`0–100`), executive summary, severity/area filters, snapshot history diffs, and one-click **JSON** / **Markdown** export.
  - 6 OS-adaptive tabs:
    - **Linux:** SSH (port 22), UFW Firewall, Fail2Ban, systemd / launchers / Cron, APT packages, and read-only `sudoers` guidance.
    - **Windows:** RDP / SSH (`3389`/`22`) & SMB (`445`), Windows Defender Firewall (EN/ES output), Windows Defender status, Registry `Run`/Startup/Scheduled Tasks, `winget` updates, and Administrator privilege guidance.
  - **Built-in Demo Mode:** Ships with 6 sanitized Linux snapshots and 6 sanitized Windows snapshots in `web/demo-data.json` for offline `--demo` or GitHub Pages previewing.

---

## Security Model

| Control | Implementation |
| --- | --- |
| **Read-only by design** | No command or Registry lookup (`winreg.KEY_READ`) alters system configuration. |
| **No privilege auto-elevation** | Uses non-interactive `sudo -n` on Linux and never triggers UAC on Windows. Restricted checks are transparently reported as **skipped**. |
| **Private local storage** | `0700` directories and atomic `0600` files on Linux; user-scoped `%LOCALAPPDATA%\linux-audit-panel\` on Windows. |
| **Loopback-only server** | `src/panel.py` binds exclusively to `127.0.0.1` (never exposed to the LAN). |
| **Refuses elevated UI server** | `src/panel.py` refuses to start if executed as `root` (Linux) or `Administrator` (Windows). |
| **Anti-DNS rebinding & CSRF** | Strictly validates `Host` (`127.0.0.1:<port>` / `localhost:<port>`) and `Origin` headers. |
| **Per-session authentication** | All `/api/*` endpoints require a random per-launch `X-Token` verified with `secrets.compare_digest`. |
| **Strict HTTP headers** | `Content-Security-Policy` without `unsafe-inline` (`default-src 'none'; script-src 'self'; style-src 'self'; ...`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. |
| **Path-traversal protection** | Explicit static asset allowlist and strict report ID validation on `/api/report`. |

See [SECURITY.md](SECURITY.md) for vulnerability reporting and hardening details.

---

## Quick Start (Linux)

Requirements: **Python 3.10+**.

```bash
git clone https://github.com/DanielAlvAlf/html-audit-panel.git
cd html-audit-panel
```

### 1. Try Demo Mode (no host inspection)

```bash
python3 src/panel.py --demo
```

### 2. Audit Your Machine

```bash
# Generate a private baseline at ~/.config/linux-audit-panel/baseline.json (0600)
python3 src/collector.py --init-baseline

# Run your first read-only audit (saved to ~/.local/share/linux-audit-panel/)
python3 src/collector.py

# Launch the local dashboard (127.0.0.1 only, standard user without sudo)
python3 src/panel.py
```

### 3. Optional Read-Only `sudoers` Rules

To read `ufw`, `fail2ban-client`, `journalctl -u ssh`, and `root`-owned process names in `ss` without a password prompt, add minimal read-only rules (verify binary paths first with `which ss ufw fail2ban-client journalctl`):

```bash
sudo visudo -f /etc/sudoers.d/linux-audit-panel
```

```sudoers
# Replace <your_user> with your local username
<your_user> ALL=(root) NOPASSWD: /usr/bin/ss -tlnpH
<your_user> ALL=(root) NOPASSWD: /usr/bin/ss -ulnpH
<your_user> ALL=(root) NOPASSWD: /usr/bin/ss -tupnH state established
<your_user> ALL=(root) NOPASSWD: /usr/sbin/ufw status verbose
<your_user> ALL=(root) NOPASSWD: /usr/bin/fail2ban-client status sshd
<your_user> ALL=(root) NOPASSWD: /usr/bin/journalctl -u ssh -S -7d --no-pager
```

Always validate syntax with `sudo visudo -c`.

---

## Quick Start (Windows)

Requirements: **Python 3.10+** in `PATH` (`python` or `py`). Run in PowerShell or CMD as a **standard user**:

```powershell
git clone https://github.com/DanielAlvAlf/html-audit-panel.git
cd html-audit-panel

# 1. Try Demo Mode (Linux & Windows switcher)
python src\panel.py --demo

# 2. Generate your baseline in %LOCALAPPDATA%\linux-audit-panel\baseline.json
python src\collector.py --init-baseline

# 3. Run your first audit (saved to %LOCALAPPDATA%\linux-audit-panel\reports\)
python src\collector.py

# 4. Launch the local dashboard on 127.0.0.1 (standard user, never Administrator)
python src\panel.py
```

> **Note:** `src/panel.py` intentionally refuses to run as Administrator. If you want a one-off elevated snapshot for restricted Windows checks, run only `python src\collector.py` in an elevated terminal and then open `python src\panel.py` as your standard user.

### What Is Checked on Windows
- **Ports & connections (`netstat -ano` + `tasklist /FO CSV /NH`):** PID-to-process mapping, exposed remote-access ports (`3389` RDP, `22` OpenSSH, `445` SMB), and unusual outbound IPs.
- **Windows Defender Firewall (`netsh advfirewall`):** Parses both **English and Spanish** Windows output (`State`/`Estado`, `ON`/`ACTIVADO`, `OFF`/`DESACTIVADO`) across Domain, Private, and Public profiles.
- **Windows Defender:** Read-only PowerShell status check (`Get-MpComputerStatus`) with graceful fallback when restricted.
- **Processes & services:** Top CPU/memory processes and active service counts.
- **Persistence:** `HKCU`/`HKLM` `Run` & `RunOnce` Registry keys via `winreg.KEY_READ` (flagging suspicious patterns like `powershell -enc`, `mshta`, `certutil`, `%TEMP%`), Startup folder, and non-Microsoft scheduled tasks (`schtasks`).
- **Updates (`winget upgrade`):** Runs only when `winget` is available in `PATH`.

---

## Common CLI Options

```bash
# Overwrite an existing baseline
python3 src/collector.py --init-baseline --force

# Use custom paths
python3 src/collector.py --baseline /path/to/baseline.json --output-dir /path/to/reports

# Change the local port without opening a browser automatically
python3 src/panel.py --port 8899 --no-browser
```

---

## Project Structure

```text
html-audit-panel/
├── .github/workflows/
│   └── pages.yml                     # Automatic GitHub Pages deployment for web/
├── docs/screenshots/
│   ├── demo-linux.png                # Linux dashboard preview
│   └── demo-windows.png              # Windows dashboard preview
├── src/
│   ├── collector.py                  # Cross-platform CLI (--init-baseline, --baseline, --output-dir)
│   ├── panel.py                      # Hardened local HTTP server (127.0.0.1) & --demo mode
│   └── collectors/
│       ├── __init__.py               # OS dispatcher
│       ├── common.py                 # Native paths, 0-100 posture score, private JSON I/O
│       ├── linux.py                  # Read-only Linux collector
│       └── windows.py                # Read-only Windows collector
├── tests/
│   └── test_collectors_and_panel.py  # Unit tests (Linux/Windows EN & ES parsing + panel security)
├── web/
│   ├── index.html                    # Decoupled UI (no inline scripts or styles)
│   ├── styles.css                    # Dark/Light SOC theme, zero CDN
│   ├── app.js                        # Adaptive Linux/Windows views, diffs, export & demo mode
│   ├── demo-data.json                # Sanitized Linux & Windows demo snapshots
│   └── favicon.svg                   # Local icon
├── baseline.example.json             # Cross-platform baseline template
├── README.md                         # English documentation
├── README.es.md                      # Spanish documentation
├── SECURITY.md                       # Security policy & vulnerability reporting
└── LICENSE                           # MIT License
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

To preview the static GitHub Pages bundle locally:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

---

## Privacy & License

- **Never commit** your personal `baseline.json` or real audit snapshots to a public repository (`.gitignore` excludes `baseline.json` and `*.local.json`).
- Distributed under the **MIT License**. See [LICENSE](LICENSE).
