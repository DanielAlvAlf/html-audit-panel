<div align="center">

# HTML Audit Panel

**Panel local de auditoría de seguridad multiplataforma (Linux y Windows): estrictamente de solo lectura y con cero dependencias externas.**

[![Demo en vivo](https://img.shields.io/badge/Demo_en_vivo-GitHub_Pages-0ea5e9?style=for-the-badge&logo=githubpages&logoColor=white)](https://danielalvalf.github.io/html-audit-panel/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](#inicio-rápido-en-linux)
[![Plataformas](https://img.shields.io/badge/Plataformas-Linux_%7C_Windows-22c55e?style=for-the-badge)](#características-principales)
[![Cero dependencias](https://img.shields.io/badge/Dependencias-Cero-10b981?style=for-the-badge)](#características-principales)
[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-f59e0b?style=for-the-badge)](LICENSE)

[English](README.md) · **Español**

[Probar Demo Interactiva](https://danielalvalf.github.io/html-audit-panel/) · [Modelo de seguridad](#modelo-de-seguridad) · [Inicio rápido Linux](#inicio-rápido-en-linux) · [Inicio rápido Windows](#inicio-rápido-en-windows)

</div>

---

## Vista previa

Explora instantáneas sanitizadas de Linux y Windows directamente en tu navegador —sin instalar nada— en **[GitHub Pages](https://danielalvalf.github.io/html-audit-panel/)**.

| Modo Linux (demo `Ubuntu 24.04`) | Modo Windows (demo `Windows 11`) |
| :---: | :---: |
| ![Vista Linux de HTML Audit Panel](docs/screenshots/demo-linux.png) | ![Vista Windows de HTML Audit Panel](docs/screenshots/demo-windows.png) |

---

## Características principales

- **Multiplataforma real (Linux + Windows):** arquitectura modular (`src/collectors/linux.py` y `src/collectors/windows.py`) con rutas nativas por plataforma y cero llamadas a módulos exclusivos del otro sistema operativo.
- **Cero dependencias externas:** funciona únicamente con Python 3.10+ estándar y herramientas ya integradas en Linux (`ss`, `ps`, `systemctl`, `crontab`, `apt`, `ufw`, `fail2ban-client`, `journalctl`) o Windows (`netstat`, `tasklist`, `netsh`, `schtasks`, `winreg`, PowerShell opcional y `winget` opcional). Sin `pip install`, sin `node_modules` y sin peticiones a CDN externos.
- **Estrictamente de solo lectura:** el colector jamás modifica configuraciones, claves del Registro, servicios ni reglas del cortafuegos. Solo inspecciona y guarda instantáneas privadas en JSON con su índice de postura (`0–100`).
- **Línea base externa y personalizable:**
  - Linux: `~/.config/linux-audit-panel/baseline.json` (permisos `0600`).
  - Windows: `%LOCALAPPDATA%\linux-audit-panel\baseline.json`.
  - Incluye `--init-baseline` para generar una línea base limpia adaptada a tu equipo actual.
- **Hallazgos didácticos:** cada hallazgo clasificado por severidad (`Alta`, `Media`, `Baja`, `Info`) muestra explicación en español claro (*qué significa*), comprobación sugerida de solo lectura (*qué revisar*) y el detalle técnico exacto.
- **Panel SOC + Sentinel Didáctico adaptativo:**
  - Tema oscuro por defecto con selector manual Oscuro/Claro en `localStorage`.
  - Cabecera de postura con anillo SVG de índice (`0–100`), frase resumen, filtros rápidos por severidad, ejecución con barra de progreso y exportación a **JSON** y **Markdown** en español.
  - 6 pestañas dinámicas adaptadas al SO:
    - **Linux:** `SSH (puerto 22)`, `Cortafuegos (UFW)`, `Fail2Ban`, `Lanzadores / systemd / Cron`, `Paquetes APT`, bloque desplegable `sudoers`.
    - **Windows:** `RDP / SSH (3389 / 22)` (+ SMB 445), `Windows Defender Firewall`, `Windows Defender`, `Registro Run / Inicio / Tareas`, `Actualizaciones (winget)`, orientación de `Permisos de Administrador`.
  - **Modo Demo interactivo con selector Linux / Windows:** incluye 6 instantáneas sanitizadas de Linux y 6 de Windows en `web/demo-data.json` para explorar ambos sistemas desde `--demo` o GitHub Pages.

---

## Modelo de seguridad

| Control | Implementación |
| --- | --- |
| **Solo lectura** | Ningún comando ni consulta del Registro (`winreg.KEY_READ`) altera el sistema. |
| **Sin autoelevación** | En Linux usa `sudo -n` (no interactivo); en Windows nunca lanza UAC. Cualquier comprobación restringida se informa honestamente como **omitida**. |
| **Almacenamiento privado** | En Linux, carpetas `0700` y archivos `0600` atómicos. En Windows, almacenamiento bajo `%LOCALAPPDATA%\linux-audit-panel\`. |
| **Solo loopback** | `src/panel.py` escucha exclusivamente en `127.0.0.1` (nunca accesible desde la red). |
| **Rechazo de privilegios elevados** | `src/panel.py` se niega a arrancar si corre como `root` (Linux) o como `Administrador` (Windows). |
| **Anti-DNS rebinding y CSRF** | Valida estrictamente la cabecera `Host` (`127.0.0.1:<puerto>` / `localhost:<puerto>`) y `Origin`. |
| **Autenticación por sesión** | Todos los endpoints `/api/*` exigen un token aleatorio por ejecución (`X-Token`) validado con `secrets.compare_digest`. |
| **Cabeceras HTTP estrictas** | `Content-Security-Policy` sin `unsafe-inline` (`default-src 'none'; script-src 'self'; style-src 'self'; ...`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. |
| **Anti path-traversal** | Lista blanca explícita de recursos estáticos y validación de `/api/report` con `urllib.parse.parse_qs` frente a la lista de informes permitidos. |

Consulta [SECURITY.md](SECURITY.md) para detalles de política de seguridad y reporte responsable de vulnerabilidades.

---

## Estructura del proyecto

```text
html-audit-panel/
├── .github/workflows/
│   └── pages.yml                     # Despliegue automático de web/ en GitHub Pages
├── docs/screenshots/
│   ├── demo-linux.png                # Captura del panel en modo Linux
│   └── demo-windows.png              # Captura del panel en modo Windows
├── src/
│   ├── collector.py                  # CLI multiplataforma (--init-baseline, --baseline, --output-dir)
│   ├── panel.py                      # Servidor HTTP local endurecido (127.0.0.1) y modo --demo
│   └── collectors/
│       ├── __init__.py               # Despacho de plataforma
│       ├── common.py                 # Rutas nativas, índice 0-100, JSON privado, helpers
│       ├── linux.py                  # Colector de solo lectura para Linux
│       └── windows.py                # Colector de solo lectura para Windows
├── tests/
│   └── test_collectors_and_panel.py  # Pruebas unitarias (Windows EN/ES, Linux EN/ES y panel)
├── web/
│   ├── index.html                    # Interfaz desacoplada (sin scripts ni estilos inline)
│   ├── styles.css                    # Tema SOC Oscuro/Claro sin CDN
│   ├── app.js                        # Lógica adaptativa Linux/Windows, diffs, export y demo
│   ├── demo-data.json                # Instantáneas sanitizadas de Linux y Windows
│   └── favicon.svg                   # Icono local
├── baseline.example.json             # Plantilla genérica multiplataforma
├── README.md                         # Documentación en inglés
├── README.es.md                      # Documentación en español
├── SECURITY.md                       # Política de seguridad
└── LICENSE                           # Licencia MIT
```

---

## Inicio rápido en Linux

```bash
git clone https://github.com/DanielAlvAlf/html-audit-panel.git
cd html-audit-panel
```

### 1. Probar en Modo Demo (Linux + Windows sin leer tu equipo)

```bash
python3 src/panel.py --demo
```

### 2. Generar línea base y auditar tu equipo

```bash
# Crear línea base privada en ~/.config/linux-audit-panel/baseline.json (0600)
python3 src/collector.py --init-baseline

# Ejecutar primera auditoría (guarda en ~/.local/share/linux-audit-panel/)
python3 src/collector.py

# Abrir el panel gráfico local (solo 127.0.0.1, usuario normal sin sudo)
python3 src/panel.py
```

### 3. Comprobaciones completas con `sudoers` de solo lectura (opcional)

Si quieres leer `ufw`, `fail2ban-client`, `journalctl -u ssh` y nombres de proceso de `root` en `ss` sin introducir contraseña, configura reglas mínimas de solo lectura (comprueba antes tus rutas con `which ss ufw fail2ban-client journalctl`):

```bash
sudo visudo -f /etc/sudoers.d/linux-audit-panel
```

```sudoers
# Sustituye <tu_usuario> por tu usuario local
<tu_usuario> ALL=(root) NOPASSWD: /usr/bin/ss -tlnpH
<tu_usuario> ALL=(root) NOPASSWD: /usr/bin/ss -ulnpH
<tu_usuario> ALL=(root) NOPASSWD: /usr/bin/ss -tupnH state established
<tu_usuario> ALL=(root) NOPASSWD: /usr/sbin/ufw status verbose
<tu_usuario> ALL=(root) NOPASSWD: /usr/bin/fail2ban-client status sshd
<tu_usuario> ALL=(root) NOPASSWD: /usr/bin/journalctl -u ssh -S -7d --no-pager
```

Valida siempre la sintaxis con `sudo visudo -c`.

---

## Inicio rápido en Windows

Requisitos: **Python 3.10+** instalado y disponible en `PATH` (`python` o `py`).

### PowerShell (usuario estándar)

```powershell
git clone https://github.com/DanielAlvAlf/html-audit-panel.git
cd html-audit-panel

# 1. Probar en Modo Demo (con selector Linux / Windows)
python src\panel.py --demo

# 2. Crear tu línea base en %LOCALAPPDATA%\linux-audit-panel\baseline.json
python src\collector.py --init-baseline

# 3. Ejecutar tu primera auditoría (guarda en %LOCALAPPDATA%\linux-audit-panel\reports\)
python src\collector.py

# 4. Abrir el panel local en 127.0.0.1 (siempre como usuario estándar, nunca Administrador)
python src\panel.py
```

### Símbolo del sistema (CMD)

```cmd
python src\collector.py --init-baseline
python src\collector.py
python src\panel.py
```

### Comprobaciones que realiza en Windows

- **Puertos y conexiones (`netstat -ano` + `tasklist /FO CSV /NH`):** mapeo PID → proceso y detección de puertos de acceso remoto expuestos a red (`3389` RDP, `22` OpenSSH, `445` SMB) o IPs salientes no habituales.
- **Windows Defender Firewall (`netsh advfirewall`):** soporta Windows en **español e inglés** (`Estado`/`State`, `ACTIVADO`/`ON`, `DESACTIVADO`/`OFF`), perfiles Dominio/Privado/Público y resumen de reglas entrantes activas.
- **Windows Defender:** consulta en solo lectura mediante PowerShell (`Get-MpComputerStatus`) con degradación controlada si está restringido o no disponible.
- **Procesos y servicios:** top procesos por CPU/memoria (`Get-Process` con respaldo en `tasklist`) y recuento de servicios activos (`sc query`).
- **Persistencia:**
  - Claves del Registro leídas con `winreg` (`KEY_READ` en `HKCU` y `HKLM` `Run` / `RunOnce`), detectando comandos sospechosos (`powershell -enc`, `cmd /c`, `mshta`, `wscript`, `%TEMP%`, `curl`, `certutil`).
  - Carpeta Inicio del usuario (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`).
  - Tareas programadas activas fuera de `\Microsoft\` (`schtasks /Query /FO CSV /V`).
- **Actualizaciones (`winget upgrade`):** ejecutado solo si `winget` existe en `PATH` (si no está instalado, se marca limpiamente como omitido).
- **Permisos:** detecta privilegios mediante `IsUserAnAdmin()`. `src/panel.py` rechaza ejecutarse como Administrador por seguridad; si deseas una instantánea puntual con privilegios elevados para consultas restringidas, ejecuta únicamente `python src\collector.py` en una terminal elevada y abre el panel después con tu usuario estándar.

---

## Opciones CLI comunes (Linux y Windows)

```bash
# Regenerar línea base sobrescribiendo la existente
python3 src/collector.py --init-baseline --force

# Usar rutas personalizadas
python3 src/collector.py --baseline /ruta/mi-baseline.json --output-dir /ruta/informes

# Cambiar puerto del panel sin abrir navegador automáticamente
python3 src/panel.py --port 8899 --no-browser
```

---

## Demostración interactiva en GitHub Pages

**Demo en vivo:** [https://danielalvalf.github.io/html-audit-panel/](https://danielalvalf.github.io/html-audit-panel/)

La web carga automáticamente `demo-data.json` en **Modo Demo** (datos de ejemplo sanitizados, sin información real de ningún equipo) con el selector interactivo **Linux / Windows**.

Para previsualizar el modo estático en local:

```bash
python3 -m http.server 8080 --bind 127.0.0.1 --directory web
```

---

## Pruebas automatizadas

```bash
python3 -m unittest discover -s tests -v
```

---

## Privacidad y licencia

- Nunca subas tu `baseline.json` personal ni tus informes reales a un repositorio público (`.gitignore` excluye `baseline.json` y `*.local.json`).
- Distribuido bajo licencia **MIT**. Consulta [LICENSE](LICENSE).
