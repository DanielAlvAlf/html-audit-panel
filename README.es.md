<div align="center">

# HTML Audit Panel

**Panel local de auditoría de seguridad para Linux y Windows: estrictamente de solo lectura y con cero dependencias externas.**

[![Demo en vivo](https://img.shields.io/badge/Demo_en_vivo-GitHub_Pages-0ea5e9?style=for-the-badge&logo=githubpages&logoColor=white)](https://danielalvalf.github.io/html-audit-panel/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](#inicio-rápido-en-3-pasos)
[![Plataformas](https://img.shields.io/badge/Plataformas-Linux_%7C_Windows-22c55e?style=for-the-badge)](#inicio-rápido-en-3-pasos)
[![Cero dependencias](https://img.shields.io/badge/Dependencias-Cero-10b981?style=for-the-badge)](#modelo-de-seguridad)
[![Licencia: MIT](https://img.shields.io/badge/Licencia-MIT-f59e0b?style=for-the-badge)](LICENSE)

[![Pruebas](https://github.com/DanielAlvAlf/html-audit-panel/actions/workflows/tests.yml/badge.svg)](https://github.com/DanielAlvAlf/html-audit-panel/actions/workflows/tests.yml)

[English](README.md) · **Español**

[Probar Demo en vivo](https://danielalvalf.github.io/html-audit-panel/) · [Inicio rápido](#inicio-rápido-en-3-pasos) · [Modelo de seguridad](#modelo-de-seguridad) · [Guías avanzadas](#guías-avanzadas-y-referencia)

</div>

---

## Vista previa

Prueba instantáneas sanitizadas de Linux y Windows directamente en tu navegador —sin instalar nada— en **[GitHub Pages](https://danielalvalf.github.io/html-audit-panel/)**.

![Demo de HTML Audit Panel: se ejecuta una auditoría, se abre un hallazgo y se cambia a Windows](docs/screenshots/demo.gif)

| Modo Linux (demo `Ubuntu 24.04`) | Modo Windows (demo `Windows 11`) |
| :---: | :---: |
| ![Vista Linux de HTML Audit Panel](docs/screenshots/demo-linux.png) | ![Vista Windows de HTML Audit Panel](docs/screenshots/demo-windows.png) |

---

## Inicio rápido en 3 pasos

Sin `pip install`, sin `node_modules` y sin permisos de administrador — solo necesitas **Python 3.10+**.

1. **Descarga el proyecto:** pulsa **Code → Download ZIP** y descomprime la carpeta (o ejecuta `git clone https://github.com/DanielAlvAlf/html-audit-panel.git`).
2. **Arranca el panel:**
   - **Windows:** haz doble clic en `start-windows.bat` *(o ejecuta `python src\panel.py` en PowerShell/CMD como usuario normal)*.
   - **Linux:** ejecuta `./start-linux.sh` *(o `python3 src/panel.py` en una terminal sin `sudo`)*.
   - *¿Quieres probarlo primero sin leer tu equipo?* Añade `--demo` (`./start-linux.sh --demo` o `python src\panel.py --demo`).
3. **Audita con un clic:** tu navegador se abrirá automáticamente en `http://127.0.0.1:8765/`. Pulsa **«Ejecutar auditoría»** para ver tu índice de postura (`0–100`), hallazgos explicados en español y exportación a JSON o Markdown.

<details>
<summary><strong>¿No tienes Python 3.10+ instalado? (Guía rápida de 1 minuto)</strong></summary>

Puedes comprobarlo ejecutando `python --version` (Windows) o `python3 --version` (Linux).

- **Windows:**
  - **Opción rápida (PowerShell o CMD):**
    ```powershell
    winget install Python.Python.3.12
    ```
  - **Instalador gráfico:** descárgalo desde [python.org/downloads](https://www.python.org/downloads/) y marca la casilla **"Add python.exe to PATH"** durante la instalación.
- **Linux:** casi todas las distribuciones ya traen Python 3. Si faltara:
  - Ubuntu / Debian: `sudo apt update && sudo apt install -y python3`
  - Fedora: `sudo dnf install -y python3`
  - Arch Linux: `sudo pacman -S python`

</details>

---

## Modelo de seguridad

| Control | Implementación |
| --- | --- |
| **Estrictamente de solo lectura** | Jamás modifica archivos, reglas de cortafuegos, servicios, tareas ni claves del Registro (`winreg.KEY_READ`). |
| **Cero dependencias externas** | Solo biblioteca estándar de Python 3.10+ y herramientas nativas del sistema. Cero peticiones a CDN. |
| **Sin autoelevación** | En Linux usa `sudo -n` (no interactivo) y en Windows nunca lanza UAC; cualquier comprobación restringida se muestra como **omitida**. |
| **Solo local y sin privilegios** | `src/panel.py` escucha únicamente en `127.0.0.1` y rechaza arrancar como `root` (Linux) o `Administrador` (Windows). |
| **Capa HTTP endurecida** | Valida `Host` y `Origin` (anti-DNS rebinding y CSRF), exige token aleatorio por sesión (`X-Token`), CSP estricta sin `unsafe-inline`, `X-Frame-Options: DENY` y lista blanca de recursos. |
| **Almacenamiento privado** | Carpetas `0700` y archivos `0600` atómicos en Linux; `%LOCALAPPDATA%\linux-audit-panel\` en Windows. |

Consulta [SECURITY.md](SECURITY.md) para detalles de seguridad y reporte responsable de vulnerabilidades.

---

## Guías avanzadas y referencia

<details>
<summary><strong>¿Qué comprueba HTML Audit Panel? (Linux y Windows)</strong></summary>

- **Linux (`src/collectors/linux.py`):** puertos TCP/UDP en escucha y conexiones salientes (`ss`), SSH (puerto 22) y registros (`journalctl`), cortafuegos UFW, Fail2Ban (`sshd`), servicios `systemd` / lanzadores / Cron, procesos principales (`ps`) y actualizaciones pendientes de APT.
- **Windows (`src/collectors/windows.py`):** puertos y mapeo PID → proceso (`netstat -ano` + `tasklist`), exposición de acceso remoto (`3389` RDP, `22` OpenSSH, `445` SMB), Windows Defender Firewall (`Get-NetFirewallProfile`, con `netsh advfirewall` en español e inglés como respaldo), Windows Defender (`Get-MpComputerStatus`), claves de persistencia `Run`/`RunOnce` (`winreg.KEY_READ`) con detección de comandos sospechosos (`powershell -enc`, `mshta`, `certutil`, `%TEMP%`), carpeta Inicio, tareas programadas fuera de `\Microsoft\` (`schtasks`) y, de forma opcional, actualizaciones con `winget` (`--check-updates`).
- **Interfaz SOC didáctica:** tema Oscuro/Claro, 6 pestañas adaptadas al SO, comparativa histórica entre instantáneas, explicación clara de cada hallazgo (*qué significa* y *qué revisar sin modificar el sistema*) y exportación a JSON y Markdown.

</details>

<details>
<summary><strong>Línea base personalizada y detección de cambios (<code>--init-baseline</code>)</strong></summary>

Genera una línea base privada de tus puertos y procesos habituales para que las auditorías posteriores destaquen únicamente novedades o desviaciones:

```bash
# Linux (se guarda en ~/.config/linux-audit-panel/baseline.json con permisos 0600)
python3 src/collector.py --init-baseline
python3 src/collector.py

# Windows (se guarda en %LOCALAPPDATA%\linux-audit-panel\baseline.json)
python src\collector.py --init-baseline
python src\collector.py
```

Añade `--force` si deseas sobrescribir una línea base existente.

**En Windows, incluso sin línea base:**

- Sin línea base el panel no puede saber qué es nuevo, así que los programas de inicio, tareas programadas, archivos de la carpeta Inicio y conexiones que no son sospechosos se agrupan en **un aviso de gravedad baja por tipo** («14 programas de inicio sin revisar»). Lo sospechoso (PowerShell codificado, `mshta`, `%TEMP%`…) sigue siendo alerta alta.
- La consulta de actualizaciones con `winget` es **opcional** (`--check-updates`, en `src\collector.py` o `src\panel.py`): se conecta a Internet y acepta los términos de los orígenes de winget, así que por defecto no se ejecuta.

- Los puertos que Windows abre de serie (RPC `135`, NetBIOS `137-139`, RPC dinámico `49664+`, LLMNR `5355`, SSDP `1900`, NTP `123`, mDNS `5353`…) se reconocen como **nativos** si los sirve su proceso habitual (`svchost.exe`, `System`, `lsass.exe`…). No restan puntos y aparecen agrupados en un solo aviso informativo.
- Si un puerto **reservado** de Windows (`135`, `137-139`, `2869`, `5357`) lo sirve **otro proceso**, se marca como alerta alta (posible suplantación), aunque la línea base lo acepte. Los puertos que Windows comparte con programas normales (multidifusión como `1900`/`5353`, rango dinámico `49664+`) se tratan como cualquier otro puerto cuando los abre otro programa, y se pueden aceptar en la línea base. Sin proceso identificable, la alerta es baja.
- Los programas que escuchan en puertos dinámicos (`49152-65535`, cambian al reiniciar) se aceptan por nombre de proceso con `expected_public_tcp_processes`, que `--init-baseline` rellena y te muestra para que lo revises.
- SMB (`445`) viene activo de serie: sale con gravedad **baja** si el cortafuegos bloquea la entrada y **media** si no. Solo es alta si tu línea base pide expresamente `"expect_smb_disabled": true`.
- `--init-baseline` **nunca acepta en silencio** el Escritorio remoto (RDP), OpenSSH ni SMB: avisa por consola y te deja decidirlo editando el archivo. Tampoco guarda los puertos del rango dinámico (cambian al reiniciar) ni exime procesos por nombres genéricos como `svchost.exe`.
- Las conexiones salientes a IP no habituales se agrupan **por programa** y se aceptan con `expected_outbound_processes` (`--init-baseline` lo rellena sin incluir procesos genéricos como `svchost.exe`). Los puertos UDP altos que abren los programas (Chrome, NVIDIA…) salen agrupados con gravedad baja y se aceptan con `expected_public_udp_processes`. Ojo: eso incluye cualquier programa desconocido en esos puertos; si no reconoces el nombre, investígalo.
- El estado del cortafuegos se lee con `Get-NetFirewallProfile` (independiente del idioma) y, si no está disponible, con `netsh` (español e inglés). Si no se puede interpretar, el panel lo indica como «No reconocido» con el valor leído.

**Índice de postura:** cada hallazgo resta según su gravedad (alta 28, media 10, baja 3). Las altas restan siempre; **las medias y bajas de una misma categoría restan como máximo 30 puntos**, para que muchos avisos del mismo tipo no lo hundan por sí solos. Las comprobaciones omitidas restan 6 y limitan el índice a 88.

</details>

<details>
<summary><strong>Reglas opcionales <code>sudoers</code> de solo lectura (Linux) y nota de Administrador (Windows)</strong></summary>

**Linux:** para leer `ufw`, `fail2ban-client`, `journalctl -u ssh` y nombres de procesos de `root` en `ss` sin introducir contraseña, configura reglas mínimas de solo lectura (verifica tus rutas con `which ss ufw fail2ban-client journalctl`):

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

**Windows:** `src/panel.py` rechaza ejecutarse como Administrador por seguridad. Si deseas una instantánea puntual con permisos elevados para comprobaciones restringidas, ejecuta únicamente `python src\collector.py` en una consola elevada y abre después `start-windows.bat` con tu usuario estándar.

</details>

<details>
<summary><strong>Opciones CLI, estructura del proyecto y pruebas automatizadas</strong></summary>

### Opciones CLI comunes
```bash
python3 src/collector.py --baseline /ruta/mi-baseline.json --output-dir /ruta/informes
python3 src/panel.py --port 8899 --no-browser
python3 -m http.server 8080 --bind 127.0.0.1 --directory web   # Previsualizar modo estático
```

### Ejecutar pruebas automatizadas
```bash
python3 -m unittest discover -s tests -v
```

### Estructura del proyecto
```text
html-audit-panel/
├── start-linux.sh / start-windows.bat  # Lanzadores en 1 paso (comprobación de Python 3.10+)
├── src/
│   ├── collector.py                    # Colector CLI multiplataforma de solo lectura
│   ├── panel.py                        # Servidor HTTP local endurecido (127.0.0.1) y --demo
│   └── collectors/                     # Colectores nativos Linux/Windows e índice 0-100
├── web/                                # Interfaz HTML/CSS/JS desacoplada + demo-data.json
├── tests/                              # Pruebas unitarias (Linux/Windows EN/ES y panel)
├── docs/screenshots/                   # Capturas de la demo
├── .github/workflows/pages.yml         # Despliegue automático en GitHub Pages
├── SECURITY.md / README.md / LICENSE
```

</details>

---

## Sobre el proyecto

- Creado por Daniel Álvarez Alfonso con [Claude Code](https://claude.com/claude-code).
- Sirve para aprender y revisar lo básico. No sustituye a una auditoría de seguridad profesional, y una puntuación alta no significa que el equipo sea seguro.
- ¿Has visto un fallo o un falso positivo? [Abre una incidencia](https://github.com/DanielAlvAlf/html-audit-panel/issues) sin incluir datos reales de tu equipo.

---

## Privacidad y licencia

- Nunca subas tu `baseline.json` personal ni tus informes reales a un repositorio público (`.gitignore` excluye `baseline.json` y `*.local.json`).
- Distribuido bajo licencia **MIT** ([LICENSE](LICENSE)).
