<div align="center">

# HTML Audit Panel

**Strictly read-only, zero-dependency local security posture audit dashboard for Linux & Windows.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0ea5e9?style=for-the-badge&logo=githubpages&logoColor=white)](https://danielalvalf.github.io/html-audit-panel/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](#quick-start-3-steps)
[![Platform](https://img.shields.io/badge/Platform-Linux_%7C_Windows-22c55e?style=for-the-badge)](#quick-start-3-steps)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-10b981?style=for-the-badge)](#security-model)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](LICENSE)

[![Tests](https://github.com/DanielAlvAlf/html-audit-panel/actions/workflows/tests.yml/badge.svg)](https://github.com/DanielAlvAlf/html-audit-panel/actions/workflows/tests.yml)

**English** · [Español](README.es.md)

[Try the Live Demo](https://danielalvalf.github.io/html-audit-panel/) · [Quick Start](#quick-start-3-steps) · [Security Model](#security-model) · [Advanced Docs](#advanced-guides--reference)

</div>

---

## Live Preview

Try sanitized Linux and Windows snapshots right in your browser — nothing to install — on **[GitHub Pages](https://danielalvalf.github.io/html-audit-panel/)**.

![HTML Audit Panel demo: running an audit, opening a finding and switching to Windows](docs/screenshots/demo.gif)

| Linux Mode (`Ubuntu 24.04` demo) | Windows Mode (`Windows 11` demo) |
| :---: | :---: |
| ![HTML Audit Panel Linux view](docs/screenshots/demo-linux.png) | ![HTML Audit Panel Windows view](docs/screenshots/demo-windows.png) |

---

## Quick Start (3 Steps)

No `pip install`, no `node_modules`, no root/Administrator privileges required — just **Python 3.10+**.

1. **Download:** Click **Code → Download ZIP** and extract it (or run `git clone https://github.com/DanielAlvAlf/html-audit-panel.git`).
2. **Launch:**
   - **Windows:** Double-click `start-windows.bat` *(or run `python src\panel.py` in PowerShell/CMD as a standard user)*.
   - **Linux:** Run `./start-linux.sh` *(or `python3 src/panel.py` in a terminal without `sudo`)*.
   - *Want to test without reading your machine?* Add `--demo` (`./start-linux.sh --demo` or `python src\panel.py --demo`).
3. **Audit:** Your browser opens automatically at `http://127.0.0.1:8765/`. Click **«Ejecutar auditoría»** to scan your system and view didactic findings, posture score (`0–100`), and JSON/Markdown exports.

<details>
<summary><strong>Need to install Python 3.10+? (Quick 1-minute guide)</strong></summary>

Check if you already have Python 3.10+ by running `python --version` (Windows) or `python3 --version` (Linux).

- **Windows:**
  - **Fastest (PowerShell / CMD):**
    ```powershell
    winget install Python.Python.3.12
    ```
  - **Graphical installer:** Download from [python.org/downloads](https://www.python.org/downloads/) and check **"Add python.exe to PATH"** during setup.
- **Linux:** Most distros include Python 3 by default. If missing:
  - Ubuntu / Debian: `sudo apt update && sudo apt install -y python3`
  - Fedora: `sudo dnf install -y python3`
  - Arch: `sudo pacman -S python`

</details>

---

## Security Model

| Control | Implementation |
| --- | --- |
| **Strictly read-only** | Never modifies files, firewall rules, services, scheduled tasks, or Registry keys (`winreg.KEY_READ`). |
| **Zero external dependencies** | Pure Python 3.10+ standard library + built-in OS tools. Zero CDN requests. |
| **No privilege auto-elevation** | Uses non-interactive `sudo -n` on Linux and never triggers UAC on Windows; restricted checks are reported as **skipped**. |
| **Loopback-only & unprivileged UI** | `src/panel.py` listens only on `127.0.0.1` and refuses to run as `root` (Linux) or `Administrator` (Windows). |
| **Hardened HTTP layer** | Validates `Host` & `Origin` (anti-DNS rebinding & CSRF), requires a per-session random `X-Token`, strict CSP without `unsafe-inline`, `X-Frame-Options: DENY`, and static file allowlisting. |
| **Private local storage** | `0700` folders / atomic `0600` files on Linux; user-scoped `%LOCALAPPDATA%\linux-audit-panel\` on Windows. |

See [SECURITY.md](SECURITY.md) for vulnerability reporting and security guarantees.

---

## Advanced Guides & Reference

<details>
<summary><strong>What does HTML Audit Panel inspect? (Linux & Windows)</strong></summary>

- **Linux (`src/collectors/linux.py`):** Listening TCP/UDP ports & outbound connections (`ss`), SSH port 22 & auth logs (`journalctl`), UFW firewall status, Fail2Ban (`sshd`), systemd services / launchers / Cron persistence, top processes (`ps`), and pending APT package updates.
- **Windows (`src/collectors/windows.py`):** Ports & PID-to-process mapping (`netstat -ano` + `tasklist`), exposed remote-access ports (`3389` RDP, `22` OpenSSH, `445` SMB), Windows Defender Firewall (`Get-NetFirewallProfile`, falling back to `netsh advfirewall` in English & Spanish), Windows Defender status (`Get-MpComputerStatus`), Registry `Run`/`RunOnce` (`winreg.KEY_READ`) with suspicious command detection (`powershell -enc`, `mshta`, `certutil`, `%TEMP%`), Startup folder, non-Microsoft scheduled tasks (`schtasks`), and optionally `winget` updates (`--check-updates`).
- **Adaptive SOC UI:** Dark/Light theme, 6 OS-adaptive tabs, snapshot history diffs, didactic Spanish findings explaining *what it means* and *what read-only check to run*, and one-click JSON/Markdown export.

</details>

<details>
<summary><strong>Custom baseline & drift detection (<code>--init-baseline</code>)</strong></summary>

Create a private baseline of your known-good ports, connections, and persistence items so future audits highlight only new changes:

```bash
# Linux (saved to ~/.config/linux-audit-panel/baseline.json with 0600 permissions)
python3 src/collector.py --init-baseline
python3 src/collector.py

# Windows (saved to %LOCALAPPDATA%\linux-audit-panel\baseline.json)
python src\collector.py --init-baseline
python src\collector.py
```

Add `--force` to overwrite an existing baseline.

**On Windows, even without a baseline:**

- Without a baseline the panel cannot tell what is new, so startup programs, scheduled tasks, Startup folder files and connections that are not suspicious are grouped into **one low-severity finding per type** ("14 startup programs not reviewed"). Suspicious items (encoded PowerShell, `mshta`, `%TEMP%`…) are still high severity.
- The `winget` update check is **optional** (`--check-updates`, in `src\collector.py` or `src\panel.py`): it connects to the Internet and accepts winget's source agreements, so it does not run by default.

- Ports that Windows opens by default (RPC `135`, NetBIOS `137-139`, dynamic RPC `49664+`, LLMNR `5355`, SSDP `1900`, NTP `123`, mDNS `5353`…) are recognized as **native** when served by their usual process (`svchost.exe`, `System`, `lsass.exe`…). They do not lower the score and are grouped into a single informational finding.
- If a **reserved** Windows port (`135`, `137-139`, `2869`, `5357`) is served by **another process**, it is flagged as high severity (possible impersonation), even if the baseline allows the port. Ports that Windows shares with regular apps (multicast such as `1900`/`5353`, the dynamic range `49664+`) are treated like any other port when another app opens them, and can be allowed in the baseline. With no identifiable process, it is low severity.
- Apps listening on dynamic ports (`49152-65535`, which change on reboot) are allowed by process name through `expected_public_tcp_processes`, which `--init-baseline` fills in and prints for you to review.
- SMB (`445`) is enabled by default: it is reported as **low** when the firewall blocks inbound traffic and **medium** otherwise. It is only high if your baseline explicitly sets `"expect_smb_disabled": true`.
- `--init-baseline` **never silently accepts** Remote Desktop (RDP), OpenSSH or SMB: it prints a warning and lets you decide by editing the file. It also skips dynamic-range ports (they change on reboot) and never trusts generic process names such as `svchost.exe`.
- Outbound connections to unusual IPs are grouped **per program** and can be allowed with `expected_outbound_processes` (`--init-baseline` fills it in, leaving out generic processes such as `svchost.exe`). High UDP ports opened by apps (Chrome, NVIDIA…) are grouped as low severity and can be allowed with `expected_public_udp_processes`. Note that this applies to any unknown program on those ports; if you do not recognize the name, look into it.
- Firewall state is read with `Get-NetFirewallProfile` (language-independent), falling back to `netsh` (English & Spanish). If the state cannot be parsed, the panel shows it as "No reconocido" (not recognized) with the raw value.

**Posture score:** each finding subtracts by severity (high 28, medium 10, low 3). High findings always count in full; **medium and low findings of the same category subtract at most 30 points**, so many findings of the same kind cannot sink the score on their own. Skipped checks subtract 6 and cap the score at 88.

</details>

<details>
<summary><strong>Optional read-only <code>sudoers</code> rules (Linux) & elevated collector note (Windows)</strong></summary>

**Linux:** To read `ufw`, `fail2ban-client`, `journalctl -u ssh`, and `root`-owned process names in `ss` without a password prompt, add minimal read-only rules (verify paths with `which ss ufw fail2ban-client journalctl`):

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

Validate syntax with `sudo visudo -c`.

**Windows:** `src/panel.py` refuses to run as Administrator by design. For a one-off elevated snapshot of restricted Windows checks, run only `python src\collector.py` in an elevated terminal, then open `start-windows.bat` as a standard user.

</details>

<details>
<summary><strong>CLI options, project structure & unit tests</strong></summary>

### Common CLI Options
```bash
python3 src/collector.py --baseline /path/to/baseline.json --output-dir /path/to/reports
python3 src/panel.py --port 8899 --no-browser
python3 -m http.server 8080 --bind 127.0.0.1 --directory web   # Static GitHub Pages preview
```

### Run Automated Tests
```bash
python3 -m unittest discover -s tests -v
```

### Project Structure
```text
html-audit-panel/
├── start-linux.sh / start-windows.bat  # One-step launchers (Python 3.10+ check)
├── src/
│   ├── collector.py                    # Cross-platform read-only CLI collector
│   ├── panel.py                        # Hardened local HTTP server (127.0.0.1) & --demo
│   └── collectors/                     # Native Linux & Windows collectors + common scoring
├── web/                                # Decoupled HTML/CSS/JS dashboard + demo-data.json
├── tests/                              # Unit tests (EN/ES OS parsing & panel hardening)
├── docs/screenshots/                   # Dashboard screenshots
├── .github/workflows/pages.yml         # Automatic GitHub Pages deployment
├── SECURITY.md / README.es.md / LICENSE
```

</details>

---

## About this project

- Built by Daniel Álvarez Alfonso with [Claude Code](https://claude.com/claude-code).
- It helps you learn and review the basics. It does not replace a professional security audit, and a high score does not mean a system is secure.
- The interface is in Spanish for now.
- Found a bug or a false positive? [Open an issue](https://github.com/DanielAlvAlf/html-audit-panel/issues) without including real data from your machine.

---

## Privacy & License

- **Never commit** your personal `baseline.json` or real audit snapshots to a public repository (`.gitignore` excludes `baseline.json` and `*.local.json`).
- Distributed under the **MIT License** ([LICENSE](LICENSE)).
