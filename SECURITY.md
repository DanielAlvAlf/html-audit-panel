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

## Operational Privacy Reminder

Never commit or share your personal `baseline.json` or real host audit snapshots publicly—they contain local hostnames, usernames, listening services, and network metadata.
