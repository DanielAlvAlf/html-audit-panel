# Security Policy

## Design Principles

**HTML Audit Panel** is built around strict local-first, read-only security guarantees:

- **Read-only collection:** Collectors never modify system files, firewall rules, services, scheduled tasks, or Windows Registry keys (`winreg.KEY_READ`).
- **No privilege auto-elevation:** Linux checks use non-interactive `sudo -n` and Windows checks never invoke UAC. Unavailable checks are reported honestly as skipped.
- **Loopback-only local UI:** `src/panel.py` binds exclusively to `127.0.0.1` and refuses to run as `root` (Linux) or `Administrator` (Windows).
- **Hardened HTTP layer:** Strict `Host`/`Origin` validation (anti-DNS rebinding & CSRF), per-session random `X-Token` authentication, strict CSP without `unsafe-inline`, `X-Frame-Options: DENY`, and explicit static asset allowlisting.
- **Zero external dependencies:** Uses only the Python 3.10+ standard library and built-in OS tools, with zero CDN requests.

## Supported Versions

Security fixes are applied to the latest commit on the `main` branch and the most recent tagged release.

| Version | Supported |
| --- | --- |
| `main` / latest release | Yes |
| Older snapshots | No |

## Reporting a Vulnerability

If you discover a security issue (for example, a command injection risk, path traversal, CSP bypass, CSRF/DNS-rebinding flaw, or unintended file exposure):

1. **Do not open a public issue** with exploit details.
2. Report it privately using **[GitHub Security Advisories](https://github.com/DanielAlvAlf/html-audit-panel/security/advisories/new)** on this repository.
3. Include a clear description, reproduction steps, affected OS/Python version, and any suggested mitigation.

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.

## Known Limitations

- **Native Windows ports are recognized by process name.** A port from the built-in Windows services list (for example `135` or `49664+`) is considered native when the listening process is named as expected (`svchost.exe`, `System`, `lsass.exe`…). Running without elevation, the panel cannot read executable paths, so malware that names itself `svchost.exe` and listens on a native port would not be flagged. A *reserved* port (`135`, `137-139`, `2869`, `5357`) served by a differently named process is always reported as high severity.
- **Dynamic-port exemptions are by process name too** (`expected_public_tcp_processes`), so a renamed binary could inherit them. Review that list after `--init-baseline`.
- **UDP ephemeral ports (`49152-65535`) opened by `svchost.exe`** are treated as native (DNS client and similar services), for the same reason.

## Operational Privacy Reminder

Never commit or share your personal `baseline.json` or real host audit snapshots publicly—they contain local hostnames, usernames, listening services, and network metadata.
