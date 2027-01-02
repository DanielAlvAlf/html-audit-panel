(() => {
  "use strict";

  const THEME_KEY = "linux-audit-panel-theme";
  const RING_CIRCUMFERENCE = 2 * Math.PI * 50; // r = 50 -> 314.159

  const state = {
    mode: "static", // "live" | "demo" | "static"
    demoOs: "linux", // "linux" | "windows" (when in demo / static mode)
    token: "",
    history: [], // [{ file, os, ts, status, score, findings, counts, host, net_ok }]
    staticByOs: { linux: [], windows: [] },
    staticReports: new Map(), // filename -> report data
    reportCache: new Map(), // filename -> report data
    currentFile: "",
    currentReport: null,
    prevReport: null,
    activeTab: "resumen",
    sevFilter: "all",
    findingSearch: "",
    findingCat: "all",
    listenSearch: "",
    listenFilter: "all", // all | red | unexpected | tcp | udp
    estSearch: "",
    estFilter: "all", // all | unusual | known
    procSearch: "",
    procSort: "cpu", // cpu | mem | pid
    launcherSearch: "",
    launcherFilter: "all", // all | suspicious | new | recent
    runSearch: "",
    runFilter: "all", // all | suspicious | new
    taskSearch: "",
    aptSearch: "",
    running: false,
    runTimer: null,
    runStartedMs: 0,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const esc = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));

  const formatInlineCode = (text) =>
    esc(text).replace(/`([^`]+)`/g, "<code>$1</code>");

  const fmtTs = (ts) => (ts ? String(ts).replace("T", " ") : "—");
  const fmtShortDate = (ts) => {
    if (!ts) return "—";
    const [d, t] = String(ts).split("T");
    const parts = (d || "").split("-");
    const day = parts.length === 3 ? `${parts[2]}/${parts[1]}` : d;
    const hm = (t || "").slice(0, 5);
    return hm ? `${day} ${hm}` : day;
  };

  const statusTone = (status) => {
    if (status === "URGENTE") return "bad";
    if (status === "REVISAR") return "warn";
    if (status === "PARCIAL") return "cyan";
    return "ok";
  };

  const sevPillClass = (sev) => {
    if (sev === "alta") return "pill-bad";
    if (sev === "media") return "pill-warn";
    if (sev === "baja") return "pill-blue";
    return "pill-cyan";
  };

  const isWinReport = (d) => (d?.os || "linux") === "windows";

  const categoryLabel = (cat, os = "linux") => {
    if (os === "windows") {
      return (
        {
          ssh: "Acceso remoto",
          red: "Red",
          firewall: "Firewall / Defender",
          servicios: "Servicios",
          persistencia: "Persistencia",
          paquetes: "Actualizaciones",
          sistema: "Sistema",
        }[cat] || "General"
      );
    }
    return (
      {
        ssh: "SSH",
        red: "Red",
        firewall: "Firewall",
        servicios: "Servicios",
        persistencia: "Persistencia",
        paquetes: "Paquetes",
        sistema: "Sistema",
      }[cat] || "General"
    );
  };

  function firewallStatusSpanish(fw, os = "linux") {
    if (!fw || !fw.checked) {
      return os === "windows" ? "Sin comprobar" : "Sin comprobar (sudo)";
    }
    if (fw.status === "active") return "Activo";
    if (fw.status === "partial") return "Parcial (perfil desactivado)";
    if (fw.status === "inactive") return "Inactivo";
    return os === "windows" ? "No reconocido" : "Desconocido";
  }

  const SEVERITY_WEIGHTS = { alta: 28, media: 10, baja: 3 };
  const CATEGORY_CAP = 30;

  function computeHealthScore(d) {
    if (typeof d?.score === "number" && Number.isFinite(d.score)) {
      return Math.max(0, Math.min(100, Math.round(d.score)));
    }
    // Misma fórmula que compute_health_score (src/collectors/common.py): las altas
    // restan siempre; medias y bajas, como mucho CATEGORY_CAP puntos por categoría.
    let altas = 0;
    const perCategory = {};
    for (const f of d?.findings || []) {
      if (f.sev === "alta") {
        altas++;
        continue;
      }
      const weight = Object.prototype.hasOwnProperty.call(SEVERITY_WEIGHTS, f.sev) ? SEVERITY_WEIGHTS[f.sev] : 0;
      if (!weight) continue;
      const cat = f.category || "general";
      perCategory[cat] = (perCategory[cat] || 0) + weight;
    }
    let score =
      100 -
      altas * SEVERITY_WEIGHTS.alta -
      Object.values(perCategory).reduce((acc, total) => acc + Math.min(total, CATEGORY_CAP), 0);
    if ((d?.skipped || []).length > 0 || (d?.errors || []).length > 0) {
      score = Math.min(score - 6, 88);
    }
    return Math.max(0, Math.min(100, Math.round(score)));
  }

  function normalizeReport(raw) {
    const d = raw || {};
    const os = d.os === "windows" ? "windows" : "linux";

    const fwRaw = d.firewall || d.ufw;
    const firewall =
      typeof fwRaw === "string"
        ? {
            engine: os === "windows" ? "windows_defender_firewall" : "ufw",
            checked: Boolean(fwRaw.trim()),
            status: /inactiv[eo]/i.test(fwRaw)
              ? "inactive"
              : /activ[eo]/i.test(fwRaw)
              ? "active"
              : "unknown",
            logging: null,
            profiles: [],
            defaults: { incoming: null, outgoing: null, routed: null, raw: "" },
            rules: [],
            rules_total: 0,
            raw: fwRaw,
          }
        : {
            engine:
              fwRaw?.engine ||
              (os === "windows" ? "windows_defender_firewall" : "ufw"),
            source: fwRaw?.source || (os === "windows" ? "netsh" : "ufw"),
            checked: Boolean(fwRaw?.checked),
            status: fwRaw?.status || "unknown",
            logging: fwRaw?.logging ?? null,
            profiles: fwRaw?.profiles || [],
            defaults: fwRaw?.defaults || {
              incoming: null,
              outgoing: null,
              routed: null,
              raw: "",
            },
            rules: fwRaw?.rules || [],
            rules_total: fwRaw?.rules_total ?? (fwRaw?.rules || []).length,
            raw: fwRaw?.raw || "",
          };

    const fail2ban =
      typeof d.fail2ban === "string"
        ? {
            checked: Boolean(d.fail2ban.trim()),
            jail: "sshd",
            active: Boolean(d.fail2ban.trim()),
            currently_failed: null,
            total_failed: null,
            currently_banned: null,
            total_banned: null,
            banned_ips: [],
            raw: d.fail2ban,
          }
        : d.fail2ban || {
            checked: false,
            jail: "sshd",
            active: null,
            currently_failed: null,
            total_failed: null,
            currently_banned: null,
            total_banned: null,
            banned_ips: [],
            raw: "",
          };

    const defender = d.defender || {
      checked: false,
      available: false,
      antivirus_enabled: null,
      realtime_enabled: null,
      service_enabled: null,
      antispyware_enabled: null,
      signature_age_days: null,
      quick_scan_age_days: null,
      raw: "",
    };

    const files = d.files || {};
    const localBin = (files.local_bin || []).map((item) =>
      Array.isArray(item)
        ? { name: item[0], kind: item[1] || "archivo", known: true }
        : item
    );

    const updRaw = d.updates || d.apt || {};
    const updList = (updRaw.list || []).map((item) =>
      typeof item === "string"
        ? {
            name: item.split("/")[0],
            repo: "",
            id: "",
            new_version: "",
            arch: "",
            current_version: "",
            raw: item,
          }
        : item
    );

    const findings = (d.findings || []).map((f) => ({
      sev: f.sev || "info",
      category: f.category || "sistema",
      title: f.title || f.msg || "Hallazgo",
      msg: f.msg || "",
      explain:
        f.explain ||
        "Elemento fuera de la línea base configurada. Verifica si corresponde a un cambio intencionado.",
      action:
        f.action ||
        "Revisa el detalle técnico y actualiza tu línea base si es esperado.",
    }));

    const skipped = d.skipped || [];
    const errors = d.errors || [];
    const score =
      typeof d.score === "number" && Number.isFinite(d.score)
        ? Math.max(0, Math.min(100, Math.round(d.score)))
        : computeHealthScore({ findings, skipped, errors });

    return {
      schema_version: d.schema_version || 1,
      os,
      os_detail: d.os_detail || (os === "windows" ? "Windows" : "Linux"),
      ts: d.ts || "",
      host: d.host || "equipo-local",
      user: d.user || "usuario",
      is_root: Boolean(d.is_root || d.is_admin),
      is_admin: Boolean(d.is_admin || d.is_root),
      status: d.status || "SIN NOVEDADES",
      score,
      baseline: d.baseline || {
        path:
          os === "windows"
            ? "%LOCALAPPDATA%\\linux-audit-panel\\baseline.json"
            : "~/.config/linux-audit-panel/baseline.json",
        loaded: true,
        source: "file",
      },
      findings,
      listening: d.listening || [],
      established: d.established || [],
      net_ok: d.net_ok !== false,
      procs: d.procs || [],
      failed: d.failed ?? null,
      running_count: d.running_count ?? null,
      cron: {
        crontab: d.cron?.crontab || [],
        cron_d: d.cron?.cron_d || [],
        cron_d_extra: d.cron?.cron_d_extra || [],
        crontab_extra: d.cron?.crontab_extra || [],
      },
      remote_access: d.remote_access || {
        rdp_listening: d.ssh?.rdp_listening3389 ?? null,
        ssh_listening: d.ssh?.listening22 ?? null,
        smb_exposed: d.ssh?.smb_exposed445 ?? null,
        ports: [],
      },
      fail2ban,
      defender,
      ssh: {
        listening22: d.ssh?.listening22 ?? null,
        rdp_listening3389: d.ssh?.rdp_listening3389 ?? null,
        smb_exposed445: d.ssh?.smb_exposed445 ?? null,
        accepted: d.ssh?.accepted ?? null,
        failed: d.ssh?.failed ?? null,
        authorized_keys_bytes: d.ssh?.authorized_keys_bytes ?? null,
        authorized_keys_count: d.ssh?.authorized_keys_count ?? 0,
        window_days: d.ssh?.window_days ?? 7,
      },
      updates: {
        manager: updRaw.manager || (os === "windows" ? "winget" : "apt"),
        checked: updRaw.checked ?? updRaw.upgradable != null,
        optional: Boolean(updRaw.optional),
        upgradable: updRaw.upgradable ?? null,
        list: updList,
        total_truncated: Boolean(updRaw.total_truncated),
      },
      apt: {
        upgradable: updRaw.upgradable ?? null,
        list: updList,
        total_truncated: Boolean(updRaw.total_truncated),
      },
      firewall,
      ufw: firewall,
      files: {
        autostart: files.autostart || [],
        autostart_extra: files.autostart_extra || files.autostart || [],
        systemd_user: files.systemd_user || [],
        systemd_user_extra: files.systemd_user_extra || [],
        systemd_user_missing: files.systemd_user_missing || [],
        launchers: files.launchers || [],
        local_bin: localBin,
        run_entries: files.run_entries || [],
        scheduled_tasks: files.scheduled_tasks || [],
        scheduled_tasks_total:
          files.scheduled_tasks_total ?? (files.scheduled_tasks || []).length,
      },
      skipped,
      errors,
    };
  }

  // SMB activo de serie en Windows: el colector lo gradúa (baja/media) en vez de alta.
  const smbDefaultFinding = (d) =>
    (d.findings || []).find((f) => /^Compartir archivos \(SMB/.test(f.title || "")) || null;
  const isSmbDefaultRow = (d, r) =>
    Boolean(smbDefaultFinding(d)) && r.proto === "tcp" && r.port === 445;

  function summarizeReport(file, data) {
    const counts = { alta: 0, media: 0, baja: 0, info: 0 };
    for (const f of data.findings || []) {
      if (counts[f.sev] !== undefined) counts[f.sev]++;
    }
    return {
      file,
      os: data.os || "linux",
      ts: data.ts || "",
      status: data.status || "SIN NOVEDADES",
      score: computeHealthScore(data),
      findings: counts.alta + counts.media + counts.baja,
      total_findings: (data.findings || []).length,
      counts,
      host: data.host || "",
      net_ok: data.net_ok !== false,
    };
  }

  function postureSentence(d, counts) {
    if (counts.alta > 0) {
      return `Requiere atención inmediata: se ${counts.alta === 1 ? "detectó 1 hallazgo" : `detectaron ${counts.alta} hallazgos`} de severidad alta que conviene revisar hoy.`;
    }
    const hasBase = Boolean(d.baseline?.loaded);
    const refText = hasBase ? "tu línea base" : "lo esperado (sin línea base propia)";
    if (counts.media > 0) {
      return `Conviene revisar: no hay alertas críticas, pero existen ${counts.media} cambio${counts.media === 1 ? "" : "s"} de severidad media respecto a ${refText}.`;
    }
    if (d.skipped.length > 0 || d.errors.length > 0) {
      return `Auditoría parcial: no se observaron alertas graves, aunque ${d.skipped.length + d.errors.length} comprobación${d.skipped.length + d.errors.length === 1 ? "" : "es"} quedaron incompletas.`;
    }
    if (counts.baja > 0) {
      return `Postura saludable: todo coincide con ${refText}, con ${counts.baja} aviso${counts.baja === 1 ? "" : "s"} menor${counts.baja === 1 ? "" : "es"} de mantenimiento.`;
    }
    return `Sin novedades: todos los controles coinciden con ${refText} y se completaron sin omisiones.`;
  }

  function findingKey(f) {
    return `${f.sev}|${f.category}|${f.title}|${f.msg}`;
  }

  function computeDiff(curr, prev) {
    if (!curr || !prev) return null;
    const currMap = new Map(curr.findings.map((f) => [findingKey(f), f]));
    const prevMap = new Map(prev.findings.map((f) => [findingKey(f), f]));
    const added = [];
    const resolved = [];
    for (const [k, f] of currMap) {
      if (!prevMap.has(k) && f.sev !== "info") added.push(f);
    }
    for (const [k, f] of prevMap) {
      if (!currMap.has(k) && f.sev !== "info") resolved.push(f);
    }
    const currRed = curr.listening.filter((x) => x.scope === "red").length;
    const prevRed = prev.listening.filter((x) => x.scope === "red").length;
    const currUnusual = curr.established.filter((x) => !x.known).length;
    const prevUnusual = prev.established.filter((x) => !x.known).length;
    const updDelta =
      curr.updates.upgradable != null && prev.updates.upgradable != null
        ? curr.updates.upgradable - prev.updates.upgradable
        : null;
    return {
      prevTs: prev.ts,
      prevStatus: prev.status,
      added,
      addedKeys: new Set(added.map(findingKey)),
      resolved,
      redDelta: currRed - prevRed,
      unusualDelta: currUnusual - prevUnusual,
      updDelta,
    };
  }

  function applyTheme(theme) {
    const next = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch (_e) {
      // Ignore storage restrictions
    }
    const label = $("#theme-label");
    const icon = $("#theme-icon");
    if (label) label.textContent = next === "dark" ? "Claro" : "Oscuro";
    if (icon) {
      icon.innerHTML =
        next === "dark"
          ? `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="10" cy="10" r="4"/><path d="M10 2v2M10 16v2M2 10h2M16 10h2M4.3 4.3l1.4 1.4M14.3 14.3l1.4 1.4M15.7 4.3l-1.4 1.4M5.7 14.3l-1.4 1.4" stroke-linecap="round"/></svg>`
          : `<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M16.4 12.2A6.8 6.8 0 017.8 3.6a7 7 0 108.6 8.6z" stroke-linejoin="round"/></svg>`;
    }
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem(THEME_KEY) || "dark";
    } catch (_e) {
      saved = "dark";
    }
    applyTheme(saved);
  }

  function setBanner(html, tone = "info") {
    const area = $("#banner-area");
    if (!area) return;
    if (!html) {
      area.innerHTML = "";
      return;
    }
    area.innerHTML = `<div class="banner banner-${tone}"><span>${html}</span></div>`;
  }

  async function apiFetch(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (state.token) headers["X-Token"] = state.token;
    const res = await fetch(path, { ...options, headers });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  }

  async function loadStaticDemoData() {
    const res = await fetch("./demo-data.json", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const payload = await res.json();
    state.staticReports.clear();
    state.staticByOs = { linux: [], windows: [] };

    const ingest = (osKey, snaps) => {
      const list = [];
      for (let i = 0; i < (snaps || []).length; i++) {
        const snap = snaps[i];
        const fname =
          snap.file || `audit-${osKey}-demo-${String(i + 1).padStart(2, "0")}.json`;
        const norm = normalizeReport({ os: osKey, ...(snap.data || snap) });
        state.staticReports.set(fname, norm);
        state.reportCache.set(fname, norm);
        list.push(summarizeReport(fname, norm));
      }
      list.sort((a, b) => b.ts.localeCompare(a.ts));
      state.staticByOs[osKey] = list;
    };

    if (payload.platforms && typeof payload.platforms === "object") {
      ingest("linux", payload.platforms.linux || []);
      ingest("windows", payload.platforms.windows || []);
    } else {
      ingest("linux", payload.snapshots || []);
    }

    state.mode = "static";
    state.history = state.staticByOs[state.demoOs] || state.staticByOs.linux;
    updateModeUI();
  }

  function updateModeUI() {
    const badge = $("#mode-badge");
    const switcher = $("#demo-os-switcher");
    const runLabel = $("#run-btn-label");
    const footerStatus = $("#footer-status");
    const isDemo = state.mode === "demo" || state.mode === "static";
    if (badge) {
      badge.classList.toggle("hidden", !isDemo);
      badge.textContent = "Modo Demo";
    }
    if (switcher) {
      switcher.classList.toggle("hidden", !isDemo);
      $$(".os-switch-btn").forEach((btn) => {
        const active = btn.dataset.demoOs === state.demoOs;
        btn.classList.toggle("is-active", active);
        btn.setAttribute("aria-pressed", active ? "true" : "false");
      });
    }
    if (runLabel && !state.running) {
      runLabel.textContent = isDemo ? "Simular auditoría" : "Ejecutar auditoría";
    }
    if (footerStatus) {
      footerStatus.textContent =
        state.mode === "live"
          ? "Conectado a 127.0.0.1 (sesión autenticada)"
          : state.mode === "demo"
          ? `Servidor local · Modo Demo (${state.demoOs === "windows" ? "Windows" : "Linux"})`
          : `Demostración estática · ${state.demoOs === "windows" ? "Windows" : "Linux"}`;
    }
  }

  async function fetchReport(file) {
    if (!file) return null;
    if (state.mode === "static") {
      return state.staticReports.get(file) || null;
    }
    if (state.reportCache.has(file)) {
      return state.reportCache.get(file);
    }
    const raw = await apiFetch("/api/report?f=" + encodeURIComponent(file));
    const norm = normalizeReport(raw);
    state.reportCache.set(file, norm);
    return norm;
  }

  async function loadHistoryAndReport(selectedFile = "") {
    try {
      if (state.mode === "live") {
        state.history = await apiFetch("/api/history");
      } else if (state.mode === "demo") {
        state.history = await apiFetch(
          "/api/history?os=" + encodeURIComponent(state.demoOs)
        );
      } else {
        if (!state.staticByOs.linux.length && !state.staticByOs.windows.length) {
          await loadStaticDemoData();
        }
        state.history = state.staticByOs[state.demoOs] || state.staticByOs.linux;
      }
    } catch (_err) {
      try {
        await loadStaticDemoData();
      } catch (_demoErr) {
        setBanner(
          "No se pudo conectar con la API local ni cargar <code>demo-data.json</code>. Inicia el panel con <code>python3 src/panel.py --demo</code> o sirve la carpeta <code>web/</code> por HTTP.",
          "warn"
        );
        return;
      }
    }

    renderReportSelect();
    if (!state.history.length) {
      renderEmptyNoReports();
      return;
    }

    const target =
      selectedFile && state.history.some((h) => h.file === selectedFile)
        ? selectedFile
        : state.history[0].file;

    await selectReport(target);
  }

  async function switchDemoOs(nextOs) {
    if (nextOs !== "linux" && nextOs !== "windows") return;
    if (state.demoOs === nextOs) return;
    state.demoOs = nextOs;
    state.sevFilter = "all";
    state.findingCat = "all";
    state.findingSearch = "";
    state.currentFile = "";
    updateModeUI();
    setBanner("", "info");
    await loadHistoryAndReport();
  }

  function renderReportSelect() {
    const sel = $("#report-select");
    if (!sel) return;
    if (!state.history.length) {
      sel.innerHTML = `<option value="">Sin informes todavía</option>`;
      return;
    }
    sel.innerHTML = state.history
      .map(
        (h) =>
          `<option value="${esc(h.file)}">${esc(fmtTs(h.ts))} · ${esc(h.status)} (${h.findings})</option>`
      )
      .join("");
    if (state.currentFile) sel.value = state.currentFile;
  }

  function renderEmptyNoReports() {
    $("#ring-score").textContent = "—";
    $("#status-pill").textContent = "Sin datos";
    $("#status-pill").className = "status-pill tone-cyan";
    $("#hero-sentence").textContent =
      "Todavía no hay informes guardados en este equipo. Pulsa «Ejecutar auditoría» para crear tu primera instantánea de solo lectura.";
    $("#hero-meta").textContent = "";
    $("#hero-diff-strip").innerHTML = "";
    $("#panel-resumen").innerHTML = `<div class="empty-state">No hay informes para mostrar. Ejecuta tu primera auditoría o genera una línea base con <code>python3 src/collector.py --init-baseline</code>.</div>`;
  }

  async function selectReport(file) {
    const idx = state.history.findIndex((h) => h.file === file);
    if (idx === -1) return;
    state.currentFile = file;
    const sel = $("#report-select");
    if (sel) sel.value = file;

    const curr = await fetchReport(file);
    const prevFile = state.history[idx + 1]?.file || "";
    const prev = prevFile ? await fetchReport(prevFile) : null;

    state.currentReport = curr;
    state.prevReport = prev;
    renderAll();
  }

  function buildSudoersSnippet(user) {
    const safeUser = /^[a-z_][a-z0-9_-]*[$]?$/i.test(user || "") ? user : "tu_usuario";
    return [
      "# /etc/sudoers.d/linux-audit-panel  (validar siempre con: sudo visudo -c)",
      "# Permisos mínimos de SOLO LECTURA para auditorías completas sin contraseña.",
      "# Verifica las rutas reales en tu distribución con: which ss ufw fail2ban-client journalctl",
      `${safeUser} ALL=(root) NOPASSWD: /usr/bin/ss -tlnpH`,
      `${safeUser} ALL=(root) NOPASSWD: /usr/bin/ss -ulnpH`,
      `${safeUser} ALL=(root) NOPASSWD: /usr/bin/ss -tupnH state established`,
      `${safeUser} ALL=(root) NOPASSWD: /usr/sbin/ufw status verbose`,
      `${safeUser} ALL=(root) NOPASSWD: /usr/bin/fail2ban-client status sshd`,
      `${safeUser} ALL=(root) NOPASSWD: /usr/bin/journalctl -u ssh -S -7d --no-pager`,
    ].join("\n");
  }

  function renderPrivilegeHelper(d, openByDefault = false) {
    if (isWinReport(d)) {
      const cmd = "python src\\collector.py";
      return `
        <details class="details-box"${openByDefault ? " open" : ""}>
          <summary>
            <span>Permisos de Administrador (solo lectura · orientación)</span>
            <span class="pill pill-cyan">Desplegar</span>
          </summary>
          <div class="details-inner">
            <p class="finding-block-text">Por seguridad, <code>panel.py</code> nunca se ejecuta como Administrador ni solicita elevación UAC automática. Si alguna comprobación (como Windows Defender o tareas protegidas) apareció omitida, puedes ejecutar puntualmente el colector de solo lectura desde PowerShell como Administrador y después visualizar el resultado desde el panel con tu usuario normal:</p>
            <pre class="mt-sm">${esc(cmd)}</pre>
            <p class="didactic-note">Si <code>winget</code> aparece omitido, instala o actualiza el Instalador de aplicaciones desde Microsoft Store o ignora la comprobación si no usas winget.</p>
          </div>
        </details>`;
    }
    const snippet = buildSudoersSnippet(d.user);
    return `
      <details class="details-box"${openByDefault ? " open" : ""}>
        <summary>
          <span>Bloque sudoers de solo lectura (sin contraseña)</span>
          <span class="pill pill-cyan">Desplegar</span>
        </summary>
        <div class="details-inner">
          <div class="sudoers-head">
            <span class="txt-muted">Añade estas reglas con <code>sudo visudo -f /etc/sudoers.d/linux-audit-panel</code> para que <code>sudo -n</code> lea UFW, fail2ban, journalctl y procesos de root.</span>
            <button type="button" class="btn btn-secondary btn-sm copy-sudoers-btn">Copiar regla</button>
          </div>
          <pre class="sudoers-code">${esc(snippet)}</pre>
        </div>
      </details>`;
  }

  function renderMeterSvg(pct, isMem = false) {
    const clamped = Math.max(0, Math.min(100, Number(pct) || 0));
    const width = Math.max(clamped > 0 ? 3 : 0, Math.round(clamped));
    return `<svg class="meter-svg" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
      <rect x="0" y="0" width="100" height="8" rx="4" class="meter-track"/>
      <rect x="0" y="0" width="${width}" height="8" rx="4" class="meter-fill${isMem ? " meter-fill-mem" : ""}"/>
    </svg>`;
  }

  function renderHero(d, diff) {
    const win = isWinReport(d);
    const counts = { alta: 0, media: 0, baja: 0, info: 0 };
    for (const f of d.findings) {
      if (counts[f.sev] !== undefined) counts[f.sev]++;
    }
    const score = computeHealthScore(d);
    const tone = statusTone(d.status);

    const ring = $("#ring-progress");
    const offset = RING_CIRCUMFERENCE * (1 - score / 100);
    ring.setAttribute("stroke-dasharray", RING_CIRCUMFERENCE.toFixed(2));
    ring.setAttribute("stroke-dashoffset", offset.toFixed(2));
    ring.setAttribute("class", `ring-progress tone-${tone}`);

    $("#ring-score").textContent = String(score);
    const pill = $("#status-pill");
    pill.textContent = d.status;
    pill.className = `status-pill tone-${tone}`;

    $("#hero-sentence").textContent = postureSentence(d, counts);

    const baseText = d.baseline?.loaded
      ? "Línea base activa"
      : "Línea base genérica (--init-baseline recomendado)";
    $("#hero-meta").innerHTML = [
      `<span>SO: <strong>${esc(d.os_detail)}</strong></span>`,
      `<span>Equipo: <strong>${esc(d.host)}</strong></span>`,
      `<span>Usuario: <strong>${esc(d.user)}</strong></span>`,
      `<span>Fecha: <strong>${esc(fmtTs(d.ts))}</strong></span>`,
      `<span>${esc(baseText)}</span>`,
    ].join("");

    const diffEl = $("#hero-diff-strip");
    if (!diff) {
      diffEl.innerHTML = `<span class="pill pill-muted">Primer informe del historial</span>`;
    } else {
      const badges = [];
      if (diff.added.length > 0) {
        badges.push(
          `<span class="pill pill-bad">+${diff.added.length} nuevo${diff.added.length === 1 ? "" : "s"} hallazgo${diff.added.length === 1 ? "" : "s"}</span>`
        );
      }
      if (diff.resolved.length > 0) {
        badges.push(
          `<span class="pill pill-ok">-${diff.resolved.length} resuelto${diff.resolved.length === 1 ? "" : "s"}</span>`
        );
      }
      if (diff.added.length === 0 && diff.resolved.length === 0) {
        badges.push(
          `<span class="pill pill-ok">Sin cambios relevantes vs anterior</span>`
        );
      }
      if (diff.redDelta !== 0) {
        const sign = diff.redDelta > 0 ? "+" : "";
        badges.push(
          `<span class="pill ${diff.redDelta > 0 ? "pill-warn" : "pill-ok"}">${sign}${diff.redDelta} puerto${Math.abs(diff.redDelta) === 1 ? "" : "s"} de red</span>`
        );
      }
      if (diff.updDelta !== null && diff.updDelta !== 0) {
        const sign = diff.updDelta > 0 ? "+" : "";
        const mgr = win ? "winget" : "APT";
        badges.push(
          `<span class="pill ${diff.updDelta > 0 ? "pill-blue" : "pill-ok"}">${sign}${diff.updDelta} ${mgr}</span>`
        );
      }
      badges.push(`<span class="txt-muted mono">vs ${esc(fmtShortDate(diff.prevTs))}</span>`);
      diffEl.innerHTML = badges.join("");
    }

    $("#count-all").textContent = String(d.findings.length);
    $("#count-alta").textContent = String(counts.alta);
    $("#count-media").textContent = String(counts.media);
    $("#count-baja").textContent = String(counts.baja);
    $("#count-info").textContent = String(counts.info);

    $$(".sev-pill").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.sev === state.sevFilter);
    });

    // OS-adaptive tab labels and counters
    const nonInfo = counts.alta + counts.media + counts.baja;
    $("#badge-tab-resumen").textContent = String(nonInfo);
    $("#badge-tab-red").textContent = String(d.listening.length + d.established.length);
    $("#badge-tab-procesos").textContent = String(d.procs.length);
    const persCount = win
      ? d.files.run_entries.length +
        d.files.autostart.length +
        d.files.scheduled_tasks.length
      : d.files.launchers.length +
        d.files.autostart.length +
        d.files.systemd_user.length +
        d.files.local_bin.length +
        d.cron.crontab.length;
    $("#badge-tab-persistencia").textContent = String(persCount);

    const tabSshLabel = $("#label-tab-ssh");
    if (tabSshLabel) {
      tabSshLabel.textContent = win ? "Firewall y Defender" : "SSH y Firewall";
    }
    const fw = d.firewall;
    $("#badge-tab-ssh").textContent = !fw.checked
      ? "PARCIAL"
      : fw.status === "active"
      ? win
        ? "FW ON"
        : "UFW ON"
      : fw.status === "partial"
      ? "FW PARCIAL"
      : fw.status !== "inactive"
      ? "FW ?"
      : win
      ? "FW OFF"
      : "UFW OFF";

    $("#badge-tab-historial").textContent = String(state.history.length);
  }

  // Tab 1: Resumen
  function renderResumen(d, diff) {
    const win = isWinReport(d);
    const redPorts = d.listening.filter((x) => x.scope === "red");
    const redUnexpected = redPorts.filter((x) => !x.expected);
    const redSerious = redUnexpected.filter((x) => !(win && isSmbDefaultRow(d, x)));
    const redNative = redPorts.filter((x) => x.system === "system").length;
    const hasBase = Boolean(d.baseline?.loaded);
    const unusualConns = d.established.filter((x) => !x.known);

    let kpi1;
    if (win) {
      const rdp = d.remote_access.rdp_listening;
      const ssh = d.remote_access.ssh_listening;
      const smb = d.remote_access.smb_exposed;
      const openLabels = [];
      if (rdp) openLabels.push("RDP 3389");
      if (ssh) openLabels.push("SSH 22");
      if (smb) openLabels.push("SMB 445");
      const smbOnlyDefault = smb && !rdp && !ssh && Boolean(smbDefaultFinding(d));
      kpi1 = {
        label: "Acceso remoto (RDP / SSH / SMB)",
        text:
          rdp === null && ssh === null
            ? "Sin comprobar"
            : openLabels.length
            ? openLabels.join(" · ")
            : "Cerrados",
        cls:
          rdp === null && ssh === null
            ? "txt-warn"
            : smbOnlyDefault
            ? "txt-warn"
            : openLabels.length
            ? "txt-bad"
            : "txt-ok",
        sub: smbOnlyDefault
          ? "Compartir archivos activo de serie (ver hallazgo)"
          : openLabels.length
          ? "Puerto(s) de acceso remoto en red"
          : "Sin exposición en 3389, 22 ni 445",
      };
    } else {
      kpi1 = {
        label: "SSH (puerto 22)",
        text:
          d.ssh.listening22 === null
            ? "Sin comprobar"
            : d.ssh.listening22
            ? "ABIERTO"
            : "Apagado",
        cls:
          d.ssh.listening22 === null
            ? "txt-warn"
            : d.ssh.listening22
            ? "txt-bad"
            : "txt-ok",
        sub: `7d: ${d.ssh.accepted ?? "?"} ok · ${d.ssh.failed ?? "?"} fallidos`,
      };
    }

    const fw = d.firewall;
    const kpiFw = {
      label: win ? "Windows Defender Firewall" : "Cortafuegos (UFW)",
      text: !fw.checked
        ? win
          ? "Sin comprobar"
          : "Sin sudo"
        : fw.status === "active"
        ? "Activo"
        : fw.status === "partial"
        ? "PARCIAL"
        : fw.status === "inactive"
        ? "INACTIVO"
        : "NO RECONOCIDO",
      cls: !fw.checked
        ? "txt-warn"
        : fw.status === "active"
        ? "txt-ok"
        : fw.status === "partial" || fw.status === "inactive"
        ? "txt-bad"
        : "txt-warn",
      sub: !fw.checked
        ? win
          ? "No se pudo leer el estado del cortafuegos"
          : "Requiere sudo -n"
        : win && !["active", "partial", "inactive"].includes(fw.status)
        ? `Estado no reconocido · ${fw.rules_total} regla(s)`
        : win
        ? `${fw.profiles.filter((p) => p.state === "on").length}/${fw.profiles.length || 3} perfiles activos · ${fw.rules_total} regla(s)`
        : `Entrada: ${(fw.defaults.incoming || "?").toUpperCase()} · ${fw.rules.length} regla(s)`,
    };

    let kpi5;
    if (win) {
      const def = d.defender;
      kpi5 = {
        label: "Windows Defender",
        text: !def.checked
          ? "Sin comprobar"
          : def.realtime_enabled
          ? "Protegido"
          : "DESACTIVADO",
        cls: !def.checked
          ? "txt-warn"
          : def.realtime_enabled
          ? "txt-ok"
          : "txt-bad",
        sub: def.checked
          ? `Firmas: ${def.signature_age_days ?? "?"}d · ${d.running_count ?? "?"} servicios`
          : `${d.running_count ?? "?"} servicios activos`,
      };
    } else {
      const failedCount = d.failed === null ? "?" : d.failed.length;
      kpi5 = {
        label: "Servicios systemd",
        text: `${failedCount} fallidos`,
        cls:
          d.failed === null
            ? "txt-warn"
            : d.failed.length > 0
            ? "txt-warn"
            : "txt-ok",
        sub: `${d.running_count ?? "?"} activos en ejecución`,
      };
    }

    const upd = d.updates;
    const kpiHtml = `
      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">${esc(kpi1.label)}</span>
          <span class="kpi-value ${kpi1.cls}">${esc(kpi1.text)}</span>
          <span class="kpi-sub mono">${esc(kpi1.sub)}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${esc(kpiFw.label)}</span>
          <span class="kpi-value ${kpiFw.cls}">${esc(kpiFw.text)}</span>
          <span class="kpi-sub">${esc(kpiFw.sub)}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Puertos a la red</span>
          <span class="kpi-value mono ${redSerious.length ? "txt-bad" : redUnexpected.length ? "txt-warn" : ""}">${d.net_ok ? redPorts.length : "?"}</span>
          <span class="kpi-sub">${esc(
            (redUnexpected.length
              ? `${redUnexpected.length} fuera de ${hasBase ? "línea base" : "lo esperado"}`
              : hasBase
              ? "Todos en línea base"
              : "Todos esperados") + (win && redNative ? ` · ${redNative} nativos de Windows` : "")
          )}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Conexiones activas</span>
          <span class="kpi-value mono ${unusualConns.length ? "txt-warn" : "txt-ok"}">${d.net_ok ? d.established.length : "?"}</span>
          <span class="kpi-sub">${d.net_ok ? `${unusualConns.length} IP(s) no habituales` : "Sin comprobar"}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${esc(kpi5.label)}</span>
          <span class="kpi-value mono ${kpi5.cls}">${esc(kpi5.text)}</span>
          <span class="kpi-sub">${esc(kpi5.sub)}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">${win ? "Actualizaciones (winget)" : "Paquetes APT"}</span>
          <span class="kpi-value mono ${upd.upgradable ? "txt-cyan" : upd.upgradable === 0 ? "txt-ok" : "txt-warn"}">${upd.upgradable ?? "—"}</span>
          <span class="kpi-sub">${esc(upd.upgradable === null ? (win ? (upd.optional ? "Desactivado (opción --check-updates)" : "winget no disponible") : "Sin comprobar") : upd.upgradable ? "Pendientes de actualizar" : "Sistema al día")}</span>
        </div>
      </div>`;

    const categories = Array.from(new Set(d.findings.map((f) => f.category)));
    const q = state.findingSearch.trim().toLowerCase();
    const filtered = d.findings.filter((f) => {
      if (state.sevFilter !== "all" && f.sev !== state.sevFilter) return false;
      if (state.findingCat !== "all" && f.category !== state.findingCat) return false;
      if (q) {
        const hay = `${f.title} ${f.msg} ${f.explain} ${f.action} ${f.category}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const catChips = [
      `<button type="button" class="chip ${state.findingCat === "all" ? "is-active" : ""}" data-finding-cat="all">Todas las áreas</button>`,
      ...categories.map(
        (cat) =>
          `<button type="button" class="chip ${state.findingCat === cat ? "is-active" : ""}" data-finding-cat="${esc(cat)}">${esc(categoryLabel(cat, d.os))}</button>`
      ),
    ].join("");

    const findingsBody = filtered.length
      ? `<div class="findings-list">
          ${filtered
            .map((f) => {
              const isNew = diff && diff.addedKeys.has(findingKey(f));
              return `
                <details class="finding-card sev-${esc(f.sev)}">
                  <summary class="finding-summary">
                    <div class="finding-main">
                      <div class="finding-top">
                        <span class="pill ${sevPillClass(f.sev)}">${esc(f.sev.toUpperCase())}</span>
                        <span class="pill pill-muted">${esc(categoryLabel(f.category, d.os))}</span>
                        ${isNew ? `<span class="pill pill-bad">Nuevo</span>` : ""}
                        <span class="finding-title">${esc(f.title)}</span>
                      </div>
                      <p class="finding-preview">${esc(f.msg)}</p>
                    </div>
                    <svg class="finding-chev" viewBox="0 0 20 20" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
                      <path d="M5 7.5L10 12.5L15 7.5" stroke-linecap="round" stroke-linejoin="round"/>
                    </svg>
                  </summary>
                  <div class="finding-body">
                    <div>
                      <div class="finding-block-label">Qué significa</div>
                      <p class="finding-block-text">${esc(f.explain)}</p>
                    </div>
                    <div>
                      <div class="finding-block-label">Qué revisar (solo lectura)</div>
                      <p class="finding-block-text">${formatInlineCode(f.action)}</p>
                    </div>
                    <div>
                      <div class="finding-block-label">Detalle técnico</div>
                      <div class="finding-tech mono">${esc(f.msg)}</div>
                    </div>
                  </div>
                </details>`;
            })
            .join("")}
        </div>`
      : d.findings.length === 0
      ? `<div class="empty-state empty-ok">Todo coincide con la línea base. No hay hallazgos pendientes en este informe.</div>`
      : `<div class="empty-state">Ningún hallazgo coincide con los filtros seleccionados.</div>`;

    const findingsCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Hallazgos didácticos <span class="pill pill-muted mono">${filtered.length}/${d.findings.length}</span></h2>
            <p class="card-subtitle">Haz clic en cualquier tarjeta para ver qué significa, qué comprobar sin modificar el sistema y el detalle técnico.</p>
          </div>
          <div class="chip-group">
            <button type="button" class="btn btn-secondary btn-sm" id="expand-all-btn">Expandir todos</button>
            <button type="button" class="btn btn-secondary btn-sm" id="collapse-all-btn">Contraer</button>
          </div>
        </div>
        <div class="toolbar">
          <div class="chip-group">${catChips}</div>
          <input type="search" id="finding-search" class="search-input" placeholder="Buscar hallazgos…" value="${esc(state.findingSearch)}" aria-label="Buscar hallazgos">
        </div>
        ${findingsBody}
      </section>`;

    // Expandable Updates Card (APT on Linux, winget on Windows)
    const updQ = state.aptSearch.trim().toLowerCase();
    const updFiltered = upd.list.filter(
      (p) =>
        !updQ ||
        `${p.name} ${p.id || ""} ${p.repo} ${p.new_version} ${p.current_version}`
          .toLowerCase()
          .includes(updQ)
    );
    const updTitle = win ? "Actualizaciones (winget)" : "Paquetes APT actualizables";
    const updCmd = win ? "winget upgrade" : "apt list --upgradable";
    const updCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${updTitle} <span class="pill ${upd.upgradable ? "pill-blue" : upd.upgradable === 0 ? "pill-ok" : "pill-muted"} mono">${upd.upgradable ?? "—"}</span></h2>
            <p class="card-subtitle">Listado de paquetes con actualización disponible detectados con <code>${updCmd}</code>.</p>
          </div>
        </div>
        ${
          upd.upgradable === null
            ? `<div class="empty-state">${win ? "<code>winget</code> no está disponible en PATH o se omitió en esta auditoría." : "No se pudo consultar APT en este equipo."}</div>`
            : upd.upgradable === 0
            ? `<div class="empty-state empty-ok">Todas las aplicaciones y paquetes comprobados están actualizados.</div>`
            : `<details class="details-box"${upd.upgradable <= 10 ? " open" : ""}>
                <summary>
                  <span>Ver lista de ${upd.upgradable} paquete(s) actualizable(s)${upd.total_truncated ? " (mostrando los primeros 150)" : ""}</span>
                  <span class="pill pill-blue">Desplegar lista</span>
                </summary>
                <div class="details-inner">
                  <div class="toolbar">
                    <span class="txt-muted">${win ? "Revisa las versiones disponibles antes de actualizar con <code>winget upgrade</code>." : "Los repositorios marcados como <strong>security</strong> contienen parches de seguridad."}</span>
                    <input type="search" id="apt-search" class="search-input" placeholder="Filtrar paquete…" value="${esc(state.aptSearch)}" aria-label="Filtrar paquetes">
                  </div>
                  <div class="table-wrap">
                    <table>
                      <thead>
                        <tr><th>Paquete</th><th>${win ? "Origen" : "Origen / Repo"}</th><th>Actual</th><th>Nueva versión</th><th>${win ? "ID" : "Arq."}</th></tr>
                      </thead>
                      <tbody>
                        ${
                          updFiltered.length
                            ? updFiltered
                                .map((p) => {
                                  const isSec = /security/i.test(p.repo || "");
                                  return `<tr>
                                    <td class="mono"><strong>${esc(p.name)}</strong></td>
                                    <td>${p.repo ? `<span class="pill ${isSec ? "pill-warn" : "pill-muted"} mono">${esc(p.repo)}</span>` : `<span class="txt-muted">—</span>`}</td>
                                    <td class="mono txt-muted">${esc(p.current_version || "—")}</td>
                                    <td class="mono txt-cyan">${esc(p.new_version || p.raw)}</td>
                                    <td class="mono txt-muted">${esc(p.id || p.arch || "—")}</td>
                                  </tr>`;
                                })
                                .join("")
                            : `<tr><td colspan="5" class="txt-muted">Sin paquetes que coincidan con el filtro.</td></tr>`
                        }
                      </tbody>
                    </table>
                  </div>
                </div>
              </details>`
        }
      </section>`;

    let skippedCard = "";
    if (d.skipped.length > 0 || d.errors.length > 0) {
      skippedCard = `
        <section class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Comprobaciones incompletas u omitidas <span class="pill pill-cyan mono">${d.skipped.length + d.errors.length}</span></h2>
              <p class="card-subtitle">El colector informa con transparencia cuando no pudo leer un recurso sin escalar privilegios de forma interactiva.</p>
            </div>
          </div>
          ${
            d.skipped.length
              ? `<div class="finding-block-label">${win ? "Omitidas o restringidas" : "Omitidas por falta de sudo sin contraseña"}</div>
                 <ul class="clean-list">
                   ${d.skipped.map((s) => `<li class="mono"><span>${esc(s)}</span><span class="pill pill-cyan">Omitida</span></li>`).join("")}
                 </ul>`
              : ""
          }
          ${
            d.errors.length
              ? `<div class="finding-block-label mt-sm">Errores de ejecución</div>
                 <ul class="clean-list">
                   ${d.errors.map((e) => `<li class="mono"><span>${esc(e)}</span><span class="pill pill-warn">Error</span></li>`).join("")}
                 </ul>`
              : ""
          }
          ${d.skipped.length ? renderPrivilegeHelper(d, false) : ""}
        </section>`;
    }

    $("#panel-resumen").innerHTML = `<div class="stack">${kpiHtml}${findingsCard}${updCard}${skippedCard}</div>`;
  }

  // Tab 2: Red y Puertos
  function renderRed(d) {
    const win = isWinReport(d);
    const lq = state.listenSearch.trim().toLowerCase();
    const listeningFiltered = d.listening.filter((r) => {
      if (state.listenFilter === "red" && r.scope !== "red") return false;
      if (state.listenFilter === "unexpected" && r.expected) return false;
      if (state.listenFilter === "tcp" && r.proto !== "tcp") return false;
      if (state.listenFilter === "udp" && r.proto !== "udp") return false;
      if (lq) {
        const hay = `${r.proto}/${r.port} ${r.proc} ${r.pid ?? ""} ${r.addr} ${r.scope}`.toLowerCase();
        if (!hay.includes(lq)) return false;
      }
      return true;
    });

    const eq = state.estSearch.trim().toLowerCase();
    const estFiltered = d.established.filter((c) => {
      if (state.estFilter === "unusual" && c.known) return false;
      if (state.estFilter === "known" && !c.known) return false;
      if (eq) {
        const hay = `${c.proto} ${c.proc} ${c.pid ?? ""} ${c.local} ${c.peer}`.toLowerCase();
        if (!hay.includes(eq)) return false;
      }
      return true;
    });

    const redCount = d.listening.filter((x) => x.scope === "red").length;
    const unexpCount = d.listening.filter((x) => !x.expected).length;
    const unusualCount = d.established.filter((x) => !x.known).length;

    const netWarn = !d.net_ok
      ? `<div class="banner banner-warn">No se pudieron leer los sockets de red con <code>${win ? "netstat -ano" : "ss"}</code>. Revisa los errores en la pestaña Resumen.</div>`
      : "";

    const listenCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Puertos en escucha <span class="pill pill-muted mono">${listeningFiltered.length}/${d.listening.length}</span></h2>
            <p class="card-subtitle">Servicios locales (loopback) y servicios accesibles desde interfaces de red.</p>
          </div>
          <input type="search" id="listen-search" class="search-input" placeholder="Buscar puerto, proceso o IP…" value="${esc(state.listenSearch)}" aria-label="Buscar puertos en escucha">
        </div>
        <div class="toolbar">
          <div class="chip-group">
            <button type="button" class="chip ${state.listenFilter === "all" ? "is-active" : ""}" data-listen-filter="all">Todos (${d.listening.length})</button>
            <button type="button" class="chip ${state.listenFilter === "red" ? "is-active" : ""}" data-listen-filter="red">Solo red (${redCount})</button>
            <button type="button" class="chip ${state.listenFilter === "unexpected" ? "is-active" : ""}" data-listen-filter="unexpected">Fuera de línea base (${unexpCount})</button>
            <button type="button" class="chip ${state.listenFilter === "tcp" ? "is-active" : ""}" data-listen-filter="tcp">TCP</button>
            <button type="button" class="chip ${state.listenFilter === "udp" ? "is-active" : ""}" data-listen-filter="udp">UDP</button>
          </div>
        </div>
        ${
          listeningFiltered.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Puerto</th><th>Proceso</th>${win ? "<th>PID</th>" : ""}<th>Dirección</th><th>Alcance</th><th>Línea base</th></tr>
                  </thead>
                  <tbody>
                    ${listeningFiltered
                      .map((r) => {
                        const isSmbDefault = win && isSmbDefaultRow(d, r);
                        const rowCls =
                          win && r.system === "impostor"
                            ? "row-danger"
                            : isSmbDefault && !r.expected
                            ? "row-highlight"
                            : !r.expected && r.scope === "red" && r.proc
                            ? "row-danger"
                            : !r.expected
                            ? "row-highlight"
                            : "";
                        const scopeBadge =
                          r.scope === "red"
                            ? `<span class="pill pill-warn">Red</span>`
                            : `<span class="pill pill-muted">Local</span>`;
                        const baseBadge =
                          win && r.system === "impostor"
                          ? `<span class="pill pill-bad" title="${esc(r.service || "")}">Proceso inesperado</span>`
                          : win && r.system === "system"
                          ? `<span class="pill pill-ok" title="${esc(r.service || "")}">Nativo de Windows</span>`
                          : r.expected
                          ? `<span class="pill pill-ok">Esperado</span>`
                          : win && r.system === "unverified"
                          ? `<span class="pill pill-warn" title="${esc(r.service || "")}">Nativo sin verificar</span>`
                          : isSmbDefault
                          ? `<span class="pill pill-warn">Compartir archivos (de serie)</span>`
                          : !r.proc
                          ? `<span class="pill pill-cyan">${win ? "Sin nombre" : "Sin proceso (sudo)"}</span>`
                          : r.scope === "red"
                          ? `<span class="pill pill-bad">Expuesto nuevo</span>`
                          : `<span class="pill pill-warn">Fuera de base</span>`;
                        return `<tr class="${rowCls}">
                          <td class="mono"><strong>${esc(r.proto)}/${esc(r.port)}</strong></td>
                          <td class="mono">${esc(r.proc || (win ? "—" : "— (sin sudo)"))}</td>
                          ${win ? `<td class="mono txt-muted">${esc(r.pid ?? "—")}</td>` : ""}
                          <td class="mono">${esc(r.addr)}</td>
                          <td>${scopeBadge}</td>
                          <td>${baseBadge}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No hay puertos que coincidan con el filtro actual.</div>`
        }
      </section>`;

    const estCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Conexiones establecidas <span class="pill pill-muted mono">${estFiltered.length}/${d.established.length}</span></h2>
            <p class="card-subtitle">Sesiones TCP/UDP activas en el momento de la auditoría.</p>
          </div>
          <input type="search" id="est-search" class="search-input" placeholder="Buscar proceso o IP destino…" value="${esc(state.estSearch)}" aria-label="Buscar conexiones establecidas">
        </div>
        <div class="toolbar">
          <div class="chip-group">
            <button type="button" class="chip ${state.estFilter === "all" ? "is-active" : ""}" data-est-filter="all">Todas (${d.established.length})</button>
            <button type="button" class="chip ${state.estFilter === "unusual" ? "is-active" : ""}" data-est-filter="unusual">Solo IPs no habituales (${unusualCount})</button>
            <button type="button" class="chip ${state.estFilter === "known" ? "is-active" : ""}" data-est-filter="known">Conocidas (${d.established.length - unusualCount})</button>
          </div>
        </div>
        ${
          estFiltered.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Proceso</th><th>Proto</th><th>Origen local</th><th>Destino remoto</th><th>Estado</th></tr>
                  </thead>
                  <tbody>
                    ${estFiltered
                      .map((c) => {
                        const rowCls = !c.known ? "row-highlight" : "";
                        return `<tr class="${rowCls}">
                          <td class="mono"><strong>${esc(c.proc || (c.pid ? `PID ${c.pid}` : "—"))}</strong></td>
                          <td class="mono txt-muted">${esc(c.proto)}</td>
                          <td class="mono txt-muted">${esc(c.local)}</td>
                          <td class="mono">${esc(c.peer)}</td>
                          <td>${c.known ? `<span class="pill pill-ok">Conocida</span>` : `<span class="pill pill-warn">No habitual</span>`}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No hay conexiones establecidas que coincidan con el filtro.</div>`
        }
      </section>`;

    $("#panel-red").innerHTML = `<div class="stack">${netWarn}${listenCard}${estCard}</div>`;
  }

  // Tab 3: Procesos
  function renderProcesos(d) {
    const win = isWinReport(d);
    const pq = state.procSearch.trim().toLowerCase();
    const list = d.procs
      .filter((p) => !pq || `${p.cmd} ${p.user} ${p.pid}`.toLowerCase().includes(pq))
      .slice()
      .sort((a, b) => {
        if (state.procSort === "mem") return (b.mem_mb || b.mem) - (a.mem_mb || a.mem);
        if (state.procSort === "pid") return a.pid - b.pid;
        return b.cpu - a.cpu;
      });
    const maxCpu = Math.max(1, ...d.procs.map((p) => p.cpu || 0));
    const maxMem = Math.max(1, ...d.procs.map((p) => p.mem_mb || p.mem || 0));

    const servicesCard = win
      ? `<section class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Servicios activos de Windows</h2>
              <p class="card-subtitle">Resumen de servicios en ejecución detectados en solo lectura mediante <code>sc query</code>.</p>
            </div>
          </div>
          <div class="metric-row">
            <div class="mini-stat">
              <span class="mini-stat-label">Servicios activos</span>
              <span class="mini-stat-val mono txt-ok">${d.running_count ?? "?"}</span>
            </div>
            <div class="mini-stat">
              <span class="mini-stat-label">Procesos listados</span>
              <span class="mini-stat-val mono">${d.procs.length}</span>
            </div>
          </div>
        </section>`
      : `<section class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Estado de servicios systemd</h2>
              <p class="card-subtitle">Resumen de unidades en ejecución y unidades fallidas detectadas por <code>systemctl</code>.</p>
            </div>
          </div>
          <div class="metric-row">
            <div class="mini-stat">
              <span class="mini-stat-label">Servicios activos</span>
              <span class="mini-stat-val mono txt-ok">${d.running_count ?? "?"}</span>
            </div>
            <div class="mini-stat">
              <span class="mini-stat-label">Servicios fallidos</span>
              <span class="mini-stat-val mono ${d.failed && d.failed.length ? "txt-warn" : "txt-ok"}">${d.failed === null ? "?" : d.failed.length}</span>
            </div>
          </div>
          ${
            d.failed === null
              ? `<div class="empty-state">No se pudo consultar <code>systemctl --failed</code>.</div>`
              : d.failed.length
              ? `<ul class="clean-list">
                  ${d.failed
                    .map(
                      (unit) =>
                        `<li class="mono"><span>${esc(unit)}</span><span class="pill pill-warn">Fallido</span></li>`
                    )
                    .join("")}
                </ul>
                <div class="didactic-note">Para inspeccionar el motivo sin modificar nada, ejecuta <code>systemctl status ${esc(d.failed[0])}</code>.</div>`
              : `<div class="empty-state empty-ok">Ningún servicio systemd está en estado fallido.</div>`
          }
        </section>`;

    const procsCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Procesos con mayor consumo <span class="pill pill-muted mono">${list.length}/${d.procs.length}</span></h2>
            <p class="card-subtitle">Instantánea capturada con <code>${win ? "Get-Process / tasklist" : "ps"}</code> en el momento de la auditoría.</p>
          </div>
          <div class="topbar-controls">
            <input type="search" id="proc-search" class="search-input" placeholder="Buscar proceso, usuario o PID…" value="${esc(state.procSearch)}" aria-label="Buscar procesos">
            <select id="proc-sort" class="select-input" aria-label="Ordenar procesos">
              <option value="cpu"${state.procSort === "cpu" ? " selected" : ""}>${win ? "Ordenar por CPU (s)" : "Ordenar por % CPU"}</option>
              <option value="mem"${state.procSort === "mem" ? " selected" : ""}>Ordenar por Memoria</option>
              <option value="pid"${state.procSort === "pid" ? " selected" : ""}>Ordenar por PID</option>
            </select>
          </div>
        </div>
        ${
          list.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>PID</th><th>${win ? "Sesión / Usuario" : "Usuario"}</th><th>Proceso</th><th>${win ? "CPU (s)" : "% CPU"}</th><th>Memoria</th></tr>
                  </thead>
                  <tbody>
                    ${list
                      .map((p) => {
                        const memVal = p.mem_mb != null ? `${p.mem_mb.toFixed(0)} MB` : `${p.mem.toFixed(1)}%`;
                        const memPctBar = (100 * (p.mem_mb || p.mem || 0)) / maxMem;
                        return `<tr>
                          <td class="mono txt-muted">${esc(p.pid)}</td>
                          <td class="mono">${esc(p.user)}</td>
                          <td class="mono"><strong>${esc(p.cmd)}</strong></td>
                          <td>
                            <div class="meter-cell">
                              <span class="mono">${win ? p.cpu.toFixed(1) + "s" : p.cpu.toFixed(1) + "%"}</span>
                              ${renderMeterSvg((100 * (p.cpu || 0)) / maxCpu, false)}
                            </div>
                          </td>
                          <td>
                            <div class="meter-cell">
                              <span class="mono">${esc(memVal)}</span>
                              ${renderMeterSvg(memPctBar, true)}
                            </div>
                          </td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No hay procesos que coincidan con el filtro.</div>`
        }
      </section>`;

    $("#panel-procesos").innerHTML = `<div class="stack">${servicesCard}${procsCard}</div>`;
  }

  // Tab 4: Persistencia (Linux vs Windows)
  function renderPersistencia(d) {
    if (isWinReport(d)) {
      renderPersistenciaWindows(d);
      return;
    }

    const lq = state.launcherSearch.trim().toLowerCase();
    const launchers = d.files.launchers.filter((l) => {
      if (state.launcherFilter === "suspicious" && !l.suspicious) return false;
      if (state.launcherFilter === "new" && l.known) return false;
      if (state.launcherFilter === "recent" && !l.recent) return false;
      if (lq) {
        const hay = `${l.name} ${(l.exec || []).join(" ")}`.toLowerCase();
        if (!hay.includes(lq)) return false;
      }
      return true;
    });

    const launchersCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Lanzadores de aplicaciones <span class="pill pill-muted mono">${launchers.length}/${d.files.launchers.length}</span></h2>
            <p class="card-subtitle">Archivos en <code>~/.local/share/applications</code> con inspección del campo <code>Exec=</code>.</p>
          </div>
          <input type="search" id="launcher-search" class="search-input" placeholder="Buscar lanzador o Exec…" value="${esc(state.launcherSearch)}" aria-label="Buscar lanzadores">
        </div>
        <div class="toolbar">
          <div class="chip-group">
            <button type="button" class="chip ${state.launcherFilter === "all" ? "is-active" : ""}" data-launcher-filter="all">Todos</button>
            <button type="button" class="chip ${state.launcherFilter === "suspicious" ? "is-active" : ""}" data-launcher-filter="suspicious">Sospechosos</button>
            <button type="button" class="chip ${state.launcherFilter === "new" ? "is-active" : ""}" data-launcher-filter="new">Fuera de base</button>
            <button type="button" class="chip ${state.launcherFilter === "recent" ? "is-active" : ""}" data-launcher-filter="recent">Recientes (8d)</button>
          </div>
        </div>
        ${
          launchers.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Archivo</th><th>Modificado</th><th>Comando Exec</th><th>Estado</th></tr>
                  </thead>
                  <tbody>
                    ${launchers
                      .map((l) => {
                        const rowCls = l.suspicious ? "row-danger" : !l.known ? "row-highlight" : "";
                        const statusPill = l.suspicious
                          ? `<span class="pill pill-bad">Sospechoso</span>`
                          : l.known
                          ? `<span class="pill pill-ok">Conocido</span>`
                          : `<span class="pill pill-warn">Nuevo</span>`;
                        const recPill = l.recent ? ` <span class="pill pill-cyan">Reciente</span>` : "";
                        return `<tr class="${rowCls}">
                          <td class="mono"><strong>${esc(l.name)}</strong></td>
                          <td class="mono txt-muted">${esc(fmtTs(l.mtime))}</td>
                          <td class="mono txt-muted">${esc((l.exec || []).join(" · ") || "—")}</td>
                          <td>${statusPill}${recPill}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No hay lanzadores que coincidan con el filtro.</div>`
        }
      </section>`;

    const sysdExtraSet = new Set(d.files.systemd_user_extra || []);
    const sysdCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Servicios de usuario (systemd/user) <span class="pill pill-muted mono">${d.files.systemd_user.length}</span></h2>
            <p class="card-subtitle">Unidades y temporizadores en <code>~/.config/systemd/user</code>.</p>
          </div>
        </div>
        ${
          d.files.systemd_user.length || d.files.systemd_user_missing.length
            ? `<ul class="clean-list">
                ${d.files.systemd_user
                  .map(
                    (unit) => `<li class="mono">
                      <span>${esc(unit)}</span>
                      ${sysdExtraSet.has(unit) ? `<span class="pill pill-warn">Nuevo</span>` : `<span class="pill pill-ok">En base</span>`}
                    </li>`
                  )
                  .join("")}
                ${(d.files.systemd_user_missing || [])
                  .map(
                    (unit) => `<li class="mono">
                      <span class="txt-muted">${esc(unit)}</span>
                      <span class="pill pill-cyan">Ausente en disco</span>
                    </li>`
                  )
                  .join("")}
              </ul>`
            : `<div class="empty-state empty-ok">Sin unidades personalizadas en <code>~/.config/systemd/user</code>.</div>`
        }
      </section>`;

    const localBinCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Binarios y scripts locales (~/.local/bin) <span class="pill pill-muted mono">${d.files.local_bin.length}</span></h2>
            <p class="card-subtitle">Ejecutables y enlaces simbólicos con prioridad habitual en el <code>$PATH</code> del usuario.</p>
          </div>
        </div>
        ${
          d.files.local_bin.length
            ? `<div class="table-wrap">
                <table>
                  <thead><tr><th>Nombre</th><th>Tipo</th><th>Línea base</th></tr></thead>
                  <tbody>
                    ${d.files.local_bin
                      .map(
                        (item) => `<tr class="${item.known ? "" : "row-highlight"}">
                          <td class="mono"><strong>${esc(item.name)}</strong></td>
                          <td><span class="pill pill-muted">${esc(item.kind)}</span></td>
                          <td>${item.known ? `<span class="pill pill-ok">Conocido</span>` : `<span class="pill pill-warn">Nuevo</span>`}</td>
                        </tr>`
                      )
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state empty-ok">La carpeta <code>~/.local/bin</code> está vacía o no existe.</div>`
        }
      </section>`;

    const autoExtraSet = new Set(d.files.autostart_extra || []);
    const autostartCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Inicio automático (~/.config/autostart) <span class="pill pill-muted mono">${d.files.autostart.length}</span></h2>
            <p class="card-subtitle">Programas lanzados automáticamente al abrir sesión gráfica.</p>
          </div>
        </div>
        ${
          d.files.autostart.length
            ? `<ul class="clean-list">
                ${d.files.autostart
                  .map(
                    (f) => `<li class="mono">
                      <span>${esc(f)}</span>
                      ${autoExtraSet.has(f) ? `<span class="pill pill-warn">Fuera de base</span>` : `<span class="pill pill-ok">En base</span>`}
                    </li>`
                  )
                  .join("")}
              </ul>`
            : `<div class="empty-state empty-ok">Carpeta <code>~/.config/autostart</code> vacía.</div>`
        }
      </section>`;

    const cronExtraSet = new Set(d.cron.cron_d_extra || []);
    const ctabExtraSet = new Set(d.cron.crontab_extra || []);
    const cronCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Tareas programadas (Cron)</h2>
            <p class="card-subtitle">Crontab personal del usuario y archivos en <code>/etc/cron.d</code>.</p>
          </div>
        </div>
        <div class="finding-block-label">Crontab del usuario (${d.cron.crontab.length})</div>
        ${
          d.cron.crontab.length
            ? `<ul class="clean-list">
                ${d.cron.crontab
                  .map(
                    (ln) => `<li class="mono">
                      <span>${esc(ln)}</span>
                      ${ctabExtraSet.has(ln) ? `<span class="pill pill-warn">Nuevo</span>` : `<span class="pill pill-ok">En base</span>`}
                    </li>`
                  )
                  .join("")}
              </ul>`
            : `<div class="empty-state empty-ok">El usuario no tiene tareas activas en <code>crontab</code>.</div>`
        }
        <div class="didactic-note">
          <strong>/etc/cron.d (${d.cron.cron_d.length}):</strong>
          <div class="diff-strip mt-sm">
            ${
              d.cron.cron_d.length
                ? d.cron.cron_d
                    .map(
                      (item) =>
                        `<span class="pill mono ${cronExtraSet.has(item) ? "pill-warn" : "pill-muted"}">${esc(item)}</span>`
                    )
                    .join(" ")
                : `<span class="txt-muted">Vacío</span>`
            }
          </div>
        </div>
      </section>`;

    $("#panel-persistencia").innerHTML = `
      <div class="stack">
        ${launchersCard}
        <div class="grid-2">${sysdCard}${localBinCard}</div>
        <div class="grid-2">${autostartCard}${cronCard}</div>
      </div>`;
  }

  function renderPersistenciaWindows(d) {
    const rq = state.runSearch.trim().toLowerCase();
    const runFiltered = d.files.run_entries.filter((e) => {
      if (state.runFilter === "suspicious" && !e.suspicious) return false;
      if (state.runFilter === "new" && e.known) return false;
      if (rq) {
        const hay = `${e.hive} ${e.key} ${e.name} ${e.command}`.toLowerCase();
        if (!hay.includes(rq)) return false;
      }
      return true;
    });

    const runCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Registro Run / RunOnce <span class="pill pill-muted mono">${runFiltered.length}/${d.files.run_entries.length}</span></h2>
            <p class="card-subtitle">Entradas leídas en solo lectura con <code>winreg</code> desde <code>HKCU</code> y <code>HKLM\\...\\CurrentVersion\\Run</code>.</p>
          </div>
          <input type="search" id="run-search" class="search-input" placeholder="Buscar entrada o comando…" value="${esc(state.runSearch)}" aria-label="Buscar entradas del Registro Run">
        </div>
        <div class="toolbar">
          <div class="chip-group">
            <button type="button" class="chip ${state.runFilter === "all" ? "is-active" : ""}" data-run-filter="all">Todas (${d.files.run_entries.length})</button>
            <button type="button" class="chip ${state.runFilter === "suspicious" ? "is-active" : ""}" data-run-filter="suspicious">Sospechosas</button>
            <button type="button" class="chip ${state.runFilter === "new" ? "is-active" : ""}" data-run-filter="new">Fuera de base</button>
          </div>
        </div>
        ${
          runFiltered.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Rama</th><th>Nombre</th><th>Comando</th><th>Estado</th></tr>
                  </thead>
                  <tbody>
                    ${runFiltered
                      .map((e) => {
                        const rowCls = e.suspicious ? "row-danger" : !e.known ? "row-highlight" : "";
                        const statusPill = e.suspicious
                          ? `<span class="pill pill-bad">Sospechoso</span>`
                          : e.known
                          ? `<span class="pill pill-ok">Conocido</span>`
                          : `<span class="pill pill-warn">Nuevo</span>`;
                        return `<tr class="${rowCls}">
                          <td class="mono"><span class="pill pill-muted">${esc(e.hive)}\\${esc(e.key)}</span></td>
                          <td class="mono"><strong>${esc(e.name)}</strong></td>
                          <td class="mono txt-muted">${esc(e.command)}</td>
                          <td>${statusPill}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state">No hay entradas de registro que coincidan con el filtro.</div>`
        }
      </section>`;

    const autoExtraSet = new Set(d.files.autostart_extra || []);
    const startupCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Carpeta Inicio (Startup) <span class="pill pill-muted mono">${d.files.autostart.length}</span></h2>
            <p class="card-subtitle">Elementos en <code>%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup</code>.</p>
          </div>
        </div>
        ${
          d.files.autostart.length
            ? `<ul class="clean-list">
                ${d.files.autostart
                  .map(
                    (f) => `<li class="mono">
                      <span>${esc(f)}</span>
                      ${autoExtraSet.has(f) ? `<span class="pill pill-warn">Fuera de base</span>` : `<span class="pill pill-ok">En base</span>`}
                    </li>`
                  )
                  .join("")}
              </ul>`
            : `<div class="empty-state empty-ok">Carpeta Startup del usuario vacía.</div>`
        }
      </section>`;

    const tq = state.taskSearch.trim().toLowerCase();
    const tasksFiltered = d.files.scheduled_tasks.filter(
      (t) =>
        !tq ||
        `${t.name} ${t.command} ${t.author || ""} ${t.run_as || ""}`
          .toLowerCase()
          .includes(tq)
    );
    const tasksCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Tareas programadas activas (no Microsoft) <span class="pill pill-muted mono">${tasksFiltered.length}/${d.files.scheduled_tasks_total}</span></h2>
            <p class="card-subtitle">Consultadas en solo lectura con <code>schtasks /Query /FO CSV /V</code> excluyendo tareas integradas de <code>\\Microsoft\\</code>.</p>
          </div>
          <input type="search" id="task-search" class="search-input" placeholder="Buscar tarea o comando…" value="${esc(state.taskSearch)}" aria-label="Buscar tareas programadas">
        </div>
        ${
          tasksFiltered.length
            ? `<div class="table-wrap">
                <table>
                  <thead>
                    <tr><th>Tarea</th><th>Acción / Comando</th><th>Usuario</th><th>Estado</th></tr>
                  </thead>
                  <tbody>
                    ${tasksFiltered
                      .map((t) => {
                        const rowCls = t.suspicious ? "row-danger" : !t.known ? "row-highlight" : "";
                        const stPill = t.suspicious
                          ? `<span class="pill pill-bad">Sospechoso</span>`
                          : t.known
                          ? `<span class="pill pill-ok">Conocida</span>`
                          : `<span class="pill pill-warn">Nueva</span>`;
                        return `<tr class="${rowCls}">
                          <td class="mono"><strong>${esc(t.name)}</strong></td>
                          <td class="mono txt-muted">${esc(t.command || "—")}</td>
                          <td class="mono txt-muted">${esc(t.run_as || t.author || "—")}</td>
                          <td>${stPill}</td>
                        </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
              </div>`
            : `<div class="empty-state empty-ok">No se detectaron tareas programadas habilitadas fuera de Microsoft.</div>`
        }
      </section>`;

    $("#panel-persistencia").innerHTML = `<div class="stack">${runCard}${startupCard}${tasksCard}</div>`;
  }

  // Tab 5: SSH y Firewall (Linux) / Firewall y Defender (Windows)
  function renderSshFirewall(d) {
    if (isWinReport(d)) {
      renderWindowsFirewallDefender(d);
      return;
    }

    const ufw = d.firewall;
    const policyPill = (pol, dir) => {
      if (!pol) return `<span class="pill pill-muted">—</span>`;
      const up = pol.toUpperCase();
      if (dir === "in") {
        if (pol === "deny" || pol === "reject") return `<span class="pill pill-ok">${esc(up)}</span>`;
        if (pol === "allow") return `<span class="pill pill-bad">${esc(up)}</span>`;
      }
      return `<span class="pill pill-cyan">${esc(up)}</span>`;
    };

    const actionPill = (act) => {
      const up = (act || "").toUpperCase();
      if (up.includes("DENY") || up.includes("REJECT") || up.includes("DENEGAR"))
        return `<span class="pill pill-bad mono">${esc(act)}</span>`;
      if (up.includes("LIMIT") || up.includes("LIMITAR"))
        return `<span class="pill pill-warn mono">${esc(act)}</span>`;
      return `<span class="pill pill-ok mono">${esc(act)}</span>`;
    };

    const ufwStatusBadge = !ufw.checked
      ? `<span class="pill pill-warn">Sin comprobar (sudo)</span>`
      : ufw.status === "active"
      ? `<span class="pill pill-ok">ACTIVO</span>`
      : ufw.status === "inactive"
      ? `<span class="pill pill-bad">INACTIVO</span>`
      : `<span class="pill pill-muted">DESCONOCIDO</span>`;

    const ufwCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Cortafuegos (UFW) ${ufwStatusBadge}</h2>
            <p class="card-subtitle">Estado de filtrado, políticas por defecto y reglas entrantes/salientes.</p>
          </div>
          ${ufw.logging ? `<span class="pill pill-muted mono">Registro: ${esc(ufw.logging)}</span>` : ""}
        </div>
        ${
          ufw.checked
            ? `
              <div class="metric-row">
                <div class="mini-stat">
                  <span class="mini-stat-label">Entrante por defecto</span>
                  <div class="mini-stat-val">${policyPill(ufw.defaults.incoming, "in")}</div>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Saliente por defecto</span>
                  <div class="mini-stat-val">${policyPill(ufw.defaults.outgoing, "out")}</div>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Enrutado por defecto</span>
                  <div class="mini-stat-val">${policyPill(ufw.defaults.routed, "routed")}</div>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Reglas explícitas</span>
                  <div class="mini-stat-val mono">${ufw.rules.length}</div>
                </div>
              </div>
              ${
                ufw.rules.length
                  ? `<div class="table-wrap">
                      <table>
                        <thead><tr><th>Destino / Puerto</th><th>Acción</th><th>Origen</th><th>Comentario</th></tr></thead>
                        <tbody>
                          ${ufw.rules
                            .map(
                              (r) => `<tr>
                                <td class="mono"><strong>${esc(r.to)}</strong></td>
                                <td>${actionPill(r.action)}</td>
                                <td class="mono">${esc(r.from)}</td>
                                <td class="txt-muted">${esc(r.comment || "—")}</td>
                              </tr>`
                            )
                            .join("")}
                        </tbody>
                      </table>
                    </div>`
                  : `<div class="empty-state">${ufw.status === "active" ? "Sin reglas explícitas adicionales (se aplican las políticas por defecto)." : "El cortafuegos está inactivo."}</div>`
              }
              ${
                ufw.raw
                  ? `<details class="details-box">
                      <summary><span>Ver salida sin procesar (ufw status verbose)</span><span class="pill pill-muted">Raw</span></summary>
                      <div class="details-inner"><pre>${esc(ufw.raw)}</pre></div>
                    </details>`
                  : ""
              }`
            : `<div class="empty-state">No se pudo leer UFW porque requiere privilegios <code>sudo -n</code>.</div>
               ${d.skipped.length ? renderPrivilegeHelper(d, false) : ""}`
        }
      </section>`;

    const ssh = d.ssh;
    const akText =
      ssh.authorized_keys_bytes === null
        ? "No existe"
        : ssh.authorized_keys_bytes === 0
        ? "Vacío (0 B)"
        : `${ssh.authorized_keys_count || "?"} clave(s) · ${ssh.authorized_keys_bytes} B`;

    const sshCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">SSH (últimos ${esc(ssh.window_days)} días)</h2>
            <p class="card-subtitle">Exposición del puerto 22, eventos de acceso en <code>journalctl</code> y claves autorizadas.</p>
          </div>
          ${
            ssh.listening22 === null
              ? `<span class="pill pill-warn">Sin comprobar</span>`
              : ssh.listening22
              ? `<span class="pill pill-bad">Puerto 22 abierto</span>`
              : `<span class="pill pill-ok">Puerto 22 cerrado</span>`
          }
        </div>
        <div class="metric-row">
          <div class="mini-stat">
            <span class="mini-stat-label">Accesos aceptados (${esc(ssh.window_days)}d)</span>
            <span class="mini-stat-val mono ${ssh.accepted ? "txt-bad" : ssh.accepted === null ? "txt-warn" : "txt-ok"}">${ssh.accepted ?? "Sin sudo"}</span>
          </div>
          <div class="mini-stat">
            <span class="mini-stat-label">Intentos fallidos (${esc(ssh.window_days)}d)</span>
            <span class="mini-stat-val mono ${ssh.failed ? "txt-warn" : ssh.failed === null ? "txt-warn" : "txt-ok"}">${ssh.failed ?? "Sin sudo"}</span>
          </div>
          <div class="mini-stat">
            <span class="mini-stat-label">~/.ssh/authorized_keys</span>
            <span class="mini-stat-val mono ${ssh.authorized_keys_bytes ? "txt-warn" : "txt-ok"}">${esc(akText)}</span>
          </div>
        </div>
        <div class="didactic-note">
          Si no necesitas acceso SSH entrante en este equipo, mantener <code>sshd</code> detenido y <code>authorized_keys</code> revisado reduce drásticamente la superficie de ataque local y remota.
        </div>
      </section>`;

    const f2b = d.fail2ban;
    const f2bBadge = !f2b.checked
      ? `<span class="pill pill-warn">Sin comprobar</span>`
      : f2b.active
      ? `<span class="pill pill-ok">Cárcel ${esc(f2b.jail)} activa</span>`
      : `<span class="pill pill-muted">Inactiva</span>`;

    const f2bCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Fail2Ban (${esc(f2b.jail || "sshd")}) ${f2bBadge}</h2>
            <p class="card-subtitle">Protección automática frente a intentos repetidos de autenticación.</p>
          </div>
        </div>
        ${
          f2b.checked
            ? `<div class="metric-row">
                <div class="mini-stat">
                  <span class="mini-stat-label">Fallos actuales</span>
                  <span class="mini-stat-val mono">${f2b.currently_failed ?? "—"}</span>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Fallos totales</span>
                  <span class="mini-stat-val mono">${f2b.total_failed ?? "—"}</span>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">IPs bloqueadas ahora</span>
                  <span class="mini-stat-val mono ${f2b.currently_banned ? "txt-warn" : "txt-ok"}">${f2b.currently_banned ?? "—"}</span>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Bloqueos totales</span>
                  <span class="mini-stat-val mono">${f2b.total_banned ?? "—"}</span>
                </div>
              </div>
              ${
                f2b.banned_ips && f2b.banned_ips.length
                  ? `<div class="didactic-note"><strong>IPs bloqueadas actualmente:</strong> ${f2b.banned_ips.map((ip) => `<span class="pill pill-warn mono">${esc(ip)}</span>`).join(" ")}</div>`
                  : `<div class="empty-state empty-ok">No hay direcciones IP bloqueadas en este momento.</div>`
              }
              ${
                f2b.raw
                  ? `<details class="details-box">
                      <summary><span>Ver salida sin procesar (fail2ban-client)</span><span class="pill pill-muted">Raw</span></summary>
                      <div class="details-inner"><pre>${esc(f2b.raw)}</pre></div>
                    </details>`
                  : ""
              }`
            : `<div class="empty-state">Fail2Ban no se pudo leer (requiere <code>sudo -n</code> o no está instalado/activo).</div>`
        }
      </section>`;

    $("#panel-ssh").innerHTML = `
      <div class="stack">
        ${ufwCard}
        <div class="grid-2">${sshCard}${f2bCard}</div>
      </div>`;
  }

  function renderWindowsFirewallDefender(d) {
    const fw = d.firewall;
    const fwBadge = !fw.checked
      ? `<span class="pill pill-warn">Sin comprobar</span>`
      : fw.status === "active"
      ? `<span class="pill pill-ok">ACTIVO</span>`
      : fw.status === "partial"
      ? `<span class="pill pill-bad">PERFIL DESACTIVADO</span>`
      : fw.status === "inactive"
      ? `<span class="pill pill-bad">INACTIVO</span>`
      : `<span class="pill pill-warn">NO RECONOCIDO</span>`;
    const fwSourceCmd =
      fw.source === "powershell" ? "Get-NetFirewallProfile" : "netsh advfirewall show allprofiles";
    const profilePill = (p) =>
      p.state === "on"
        ? `<span class="pill pill-ok">ACTIVADO</span>`
        : p.state === "off"
        ? `<span class="pill pill-bad">DESACTIVADO</span>`
        : `<span class="pill pill-warn" title="Valor leído: ${esc(p.state_raw || "sin dato")}">NO RECONOCIDO</span>`;

    const fwCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Windows Defender Firewall ${fwBadge}</h2>
            <p class="card-subtitle">Estado de los perfiles Dominio, Privado y Público (<code>${esc(fwSourceCmd)}</code>) junto con reglas entrantes activas (<code>netsh advfirewall</code>).</p>
          </div>
          <span class="pill pill-muted mono">Reglas entrantes activas: ${fw.rules_total}</span>
        </div>
        ${
          fw.checked
            ? `<div class="metric-row">
                ${fw.profiles
                  .map(
                    (p) => `<div class="mini-stat">
                      <span class="mini-stat-label">Perfil ${esc(p.name)}</span>
                      <div class="mini-stat-val">
                        ${profilePill(p)}
                      </div>
                      <span class="kpi-sub mono">${esc(p.policy_raw || "—")}</span>
                    </div>`
                  )
                  .join("")}
              </div>
              ${
                fw.rules.length
                  ? `<div class="table-wrap">
                      <table>
                        <thead><tr><th>Puerto / Proto</th><th>Acción</th><th>Perfil</th><th>Origen</th><th>Regla</th></tr></thead>
                        <tbody>
                          ${fw.rules
                            .map(
                              (r) => `<tr>
                                <td class="mono"><strong>${esc(r.to)}</strong></td>
                                <td><span class="pill pill-ok mono">${esc(r.action)}</span></td>
                                <td class="mono txt-muted">${esc(r.profile || "—")}</td>
                                <td class="mono">${esc(r.from)}</td>
                                <td class="txt-muted">${esc(r.comment || "—")}</td>
                              </tr>`
                            )
                            .join("")}
                        </tbody>
                      </table>
                    </div>`
                  : `<div class="empty-state">No se listaron reglas entrantes de permiso activas.</div>`
              }
              ${
                fw.raw
                  ? `<details class="details-box">
                      <summary><span>Ver salida sin procesar (${esc(fwSourceCmd)})</span><span class="pill pill-muted">Raw</span></summary>
                      <div class="details-inner"><pre>${esc(fw.raw)}</pre></div>
                    </details>`
                  : ""
              }`
            : `<div class="empty-state">No se pudo leer el estado de Windows Defender Firewall.</div>`
        }
      </section>`;

    const remotePorts = d.remote_access.ports || [];
    const remoteCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">RDP / SSH / SMB (3389 / 22 / 445)</h2>
            <p class="card-subtitle">Puertos habituales de administración remota y compartición de archivos.</p>
          </div>
        </div>
        <div class="metric-row">
          ${
            remotePorts.length
              ? remotePorts
                  .map(
                    (p) => `<div class="mini-stat">
                      <span class="mini-stat-label">${esc(p.name)} (tcp/${esc(p.port)})</span>
                      <div class="mini-stat-val">
                        ${
                          p.listening === null
                            ? `<span class="pill pill-warn">Sin comprobar</span>`
                            : p.exposed_network && p.port === 445 && smbDefaultFinding(d)
                            ? `<span class="pill pill-warn">ACTIVO (de serie)</span>`
                            : p.exposed_network
                            ? `<span class="pill pill-bad">EXPUESTO</span>`
                            : p.listening
                            ? `<span class="pill pill-warn">Solo local</span>`
                            : `<span class="pill pill-ok">Cerrado</span>`
                        }
                      </div>
                      <span class="kpi-sub mono">${esc(p.proc ? `${p.proc} · ${p.addr}` : "Sin escucha")}</span>
                    </div>`
                  )
                  .join("")
              : `<div class="empty-state">Sin datos de puertos remotos.</div>`
          }
        </div>
        <div class="didactic-note">
          Mantener RDP (<code>3389</code>), OpenSSH (<code>22</code>) y SMB (<code>445</code>) cerrados o restringidos a subredes de confianza reduce notablemente el riesgo de movimiento lateral.
        </div>
      </section>`;

    const def = d.defender;
    const defBadge = !def.checked
      ? `<span class="pill pill-warn">Sin comprobar</span>`
      : def.realtime_enabled
      ? `<span class="pill pill-ok">Protección activa</span>`
      : `<span class="pill pill-bad">Desactivado</span>`;

    const defCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Windows Defender ${defBadge}</h2>
            <p class="card-subtitle">Estado de protección en tiempo real y antigüedad de firmas (<code>Get-MpComputerStatus</code>).</p>
          </div>
        </div>
        ${
          def.checked
            ? `<div class="metric-row">
                <div class="mini-stat">
                  <span class="mini-stat-label">Antivirus</span>
                  <div class="mini-stat-val"><span class="pill ${def.antivirus_enabled ? "pill-ok" : "pill-bad"}">${def.antivirus_enabled ? "ACTIVO" : "INACTIVO"}</span></div>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Tiempo real</span>
                  <div class="mini-stat-val"><span class="pill ${def.realtime_enabled ? "pill-ok" : "pill-bad"}">${def.realtime_enabled ? "ACTIVO" : "DESACTIVADO"}</span></div>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Edad de firmas</span>
                  <span class="mini-stat-val mono ${(def.signature_age_days ?? 0) > 7 ? "txt-warn" : "txt-ok"}">${def.signature_age_days ?? "—"} día(s)</span>
                </div>
                <div class="mini-stat">
                  <span class="mini-stat-label">Último análisis rápido</span>
                  <span class="mini-stat-val mono">${def.quick_scan_age_days ?? "—"} día(s)</span>
                </div>
              </div>
              ${
                def.raw
                  ? `<details class="details-box">
                      <summary><span>Ver salida sin procesar (Get-MpComputerStatus)</span><span class="pill pill-muted">Raw</span></summary>
                      <div class="details-inner"><pre>${esc(def.raw)}</pre></div>
                    </details>`
                  : ""
              }`
            : `<div class="empty-state">Windows Defender no pudo consultarse (restringido para usuario estándar o servicio no disponible).</div>
               ${d.skipped.length ? renderPrivilegeHelper(d, false) : ""}`
        }
      </section>`;

    $("#panel-ssh").innerHTML = `
      <div class="stack">
        ${fwCard}
        <div class="grid-2">${remoteCard}${defCard}</div>
      </div>`;
  }

  // Tab 6: Historial
  function renderHistorial(d, diff) {
    const chrono = state.history.slice(0, 24).reverse();
    const maxF = Math.max(1, ...chrono.map((h) => h.findings));

    const chartBars = chrono
      .map((h) => {
        const pct =
          h.findings === 0 ? 8 : Math.max(14, Math.round((100 * h.findings) / maxF));
        const y = 100 - pct;
        const tone = statusTone(h.status);
        const selected = h.file === state.currentFile;
        const c = h.counts || {};
        const tip = `${fmtTs(h.ts)} · ${h.status} · Índice: ${h.score ?? "—"}/100 · Relevantes: ${h.findings} (Alta: ${c.alta ?? 0}, Media: ${c.media ?? 0}, Baja: ${c.baja ?? 0}, Info: ${c.info ?? 0})`;
        return `
          <button type="button" class="hist-col ${selected ? "is-selected" : ""}" data-hist-file="${esc(h.file)}" title="${esc(tip)}" aria-pressed="${selected ? "true" : "false"}">
            <span class="hist-val mono">${esc(h.findings)}</span>
            <svg class="hist-bar-svg" viewBox="0 0 28 100" preserveAspectRatio="none" aria-hidden="true">
              <rect x="3" y="${y}" width="22" height="${pct}" rx="5" class="bar-fill tone-${tone}"/>
            </svg>
            <span class="hist-date mono">${esc(fmtShortDate(h.ts))}</span>
          </button>`;
      })
      .join("");

    const chartCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Evolución de hallazgos <span class="pill pill-muted mono">${state.history.length} instantánea(s)</span></h2>
            <p class="card-subtitle">Haz clic en cualquier barra para cargar esa auditoría y comparar los cambios frente a la anterior.</p>
          </div>
          <div class="diff-strip">
            <span class="pill pill-bad">Urgente</span>
            <span class="pill pill-warn">Revisar</span>
            <span class="pill pill-cyan">Parcial</span>
            <span class="pill pill-ok">Sin novedades</span>
          </div>
        </div>
        <div class="hist-chart">${chartBars || `<div class="empty-state">Sin historial suficiente.</div>`}</div>
      </section>`;

    const diffCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Diferencias respecto al informe anterior</h2>
            <p class="card-subtitle">${
              diff
                ? `Comparando ${fmtTs(d.ts)} (${d.status}) frente a ${fmtTs(diff.prevTs)} (${diff.prevStatus}).`
                : "Selecciona un informe que tenga una instantánea anterior para ver la comparación."
            }</p>
          </div>
        </div>
        ${
          diff
            ? `<div class="diff-cols">
                <div>
                  <div class="finding-block-label">Hallazgos nuevos (+${diff.added.length})</div>
                  ${
                    diff.added.length
                      ? `<ul class="clean-list">
                          ${diff.added
                            .map(
                              (f) => `<li>
                                <span><strong>${esc(f.title)}</strong></span>
                                <span class="pill ${sevPillClass(f.sev)}">${esc(f.sev.toUpperCase())}</span>
                              </li>`
                            )
                            .join("")}
                        </ul>`
                      : `<div class="empty-state empty-ok">Sin hallazgos nuevos frente al informe anterior.</div>`
                  }
                </div>
                <div>
                  <div class="finding-block-label">Hallazgos resueltos (-${diff.resolved.length})</div>
                  ${
                    diff.resolved.length
                      ? `<ul class="clean-list">
                          ${diff.resolved
                            .map(
                              (f) => `<li>
                                <span>${esc(f.title)}</span>
                                <span class="pill pill-ok">Resuelto</span>
                              </li>`
                            )
                            .join("")}
                        </ul>`
                      : `<div class="empty-state">Sin hallazgos resueltos respecto al informe anterior.</div>`
                  }
                </div>
              </div>`
            : `<div class="empty-state">Este es el informe más antiguo disponible; no hay instantánea previa con la que comparar.</div>`
        }
      </section>`;

    const tableCard = `
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Registro de auditorías guardadas</h2>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Fecha</th><th>Estado</th><th>Índice</th><th>Alta</th><th>Media</th><th>Baja</th><th>Info</th><th>Δ vs prev</th><th></th></tr>
            </thead>
            <tbody>
              ${state.history
                .map((h, i) => {
                  const prev = state.history[i + 1];
                  const delta = prev ? h.findings - prev.findings : null;
                  const deltaBadge =
                    delta === null
                      ? `<span class="txt-muted">—</span>`
                      : delta === 0
                      ? `<span class="pill pill-muted mono">0</span>`
                      : delta > 0
                      ? `<span class="pill pill-bad mono">+${delta}</span>`
                      : `<span class="pill pill-ok mono">${delta}</span>`;
                  const c = h.counts || {};
                  const sel = h.file === state.currentFile;
                  return `<tr class="${sel ? "row-selected" : ""}">
                    <td class="mono"><strong>${esc(fmtTs(h.ts))}</strong></td>
                    <td><span class="status-pill tone-${statusTone(h.status)}">${esc(h.status)}</span></td>
                    <td class="mono">${h.score != null ? `${h.score}/100` : "—"}</td>
                    <td class="mono ${c.alta ? "txt-bad" : "txt-muted"}">${c.alta ?? 0}</td>
                    <td class="mono ${c.media ? "txt-warn" : "txt-muted"}">${c.media ?? 0}</td>
                    <td class="mono ${c.baja ? "txt-cyan" : "txt-muted"}">${c.baja ?? 0}</td>
                    <td class="mono txt-muted">${c.info ?? 0}</td>
                    <td>${deltaBadge}</td>
                    <td><button type="button" class="btn btn-secondary btn-sm" data-hist-file="${esc(h.file)}">${sel ? "Actual" : "Abrir"}</button></td>
                  </tr>`;
                })
                .join("")}
            </tbody>
          </table>
        </div>
      </section>`;

    $("#panel-historial").innerHTML = `<div class="stack">${chartCard}${diffCard}${tableCard}</div>`;
  }

  function renderAll() {
    const d = state.currentReport;
    if (!d) return;
    const diff = computeDiff(d, state.prevReport);
    renderHero(d, diff);
    renderResumen(d, diff);
    renderRed(d);
    renderProcesos(d);
    renderPersistencia(d);
    renderSshFirewall(d);
    renderHistorial(d, diff);
    bindDynamicEvents();
  }

  function switchTab(tab) {
    state.activeTab = tab;
    $$(".tab-btn").forEach((btn) => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    $$(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== `panel-${tab}`);
    });
  }

  function keepFocus(selector) {
    const again = $(selector);
    if (again) {
      again.focus();
      if (typeof again.setSelectionRange === "function") {
        again.setSelectionRange(again.value.length, again.value.length);
      }
    }
  }

  function bindDynamicEvents() {
    const fSearch = $("#finding-search");
    if (fSearch) {
      fSearch.oninput = (ev) => {
        state.findingSearch = ev.target.value;
        renderResumen(state.currentReport, computeDiff(state.currentReport, state.prevReport));
        bindDynamicEvents();
        keepFocus("#finding-search");
      };
    }
    $$("[data-finding-cat]").forEach((btn) => {
      btn.onclick = () => {
        state.findingCat = btn.dataset.findingCat;
        renderResumen(state.currentReport, computeDiff(state.currentReport, state.prevReport));
        bindDynamicEvents();
      };
    });
    const expBtn = $("#expand-all-btn");
    if (expBtn) expBtn.onclick = () => $$(".finding-card").forEach((el) => (el.open = true));
    const colBtn = $("#collapse-all-btn");
    if (colBtn) colBtn.onclick = () => $$(".finding-card").forEach((el) => (el.open = false));

    const aptSearch = $("#apt-search");
    if (aptSearch) {
      aptSearch.oninput = (ev) => {
        state.aptSearch = ev.target.value;
        renderResumen(state.currentReport, computeDiff(state.currentReport, state.prevReport));
        bindDynamicEvents();
        keepFocus("#apt-search");
      };
    }

    $$(".copy-sudoers-btn").forEach((btn) => {
      btn.onclick = async () => {
        const snippet = buildSudoersSnippet(state.currentReport?.user);
        try {
          await navigator.clipboard.writeText(snippet);
          btn.textContent = "Copiado";
          setTimeout(() => (btn.textContent = "Copiar regla"), 1800);
        } catch (_e) {
          btn.textContent = "Selecciona manualmente";
        }
      };
    });

    const listenSearch = $("#listen-search");
    if (listenSearch) {
      listenSearch.oninput = (ev) => {
        state.listenSearch = ev.target.value;
        renderRed(state.currentReport);
        bindDynamicEvents();
        keepFocus("#listen-search");
      };
    }
    $$("[data-listen-filter]").forEach((btn) => {
      btn.onclick = () => {
        state.listenFilter = btn.dataset.listenFilter;
        renderRed(state.currentReport);
        bindDynamicEvents();
      };
    });
    const estSearch = $("#est-search");
    if (estSearch) {
      estSearch.oninput = (ev) => {
        state.estSearch = ev.target.value;
        renderRed(state.currentReport);
        bindDynamicEvents();
        keepFocus("#est-search");
      };
    }
    $$("[data-est-filter]").forEach((btn) => {
      btn.onclick = () => {
        state.estFilter = btn.dataset.estFilter;
        renderRed(state.currentReport);
        bindDynamicEvents();
      };
    });

    const procSearch = $("#proc-search");
    if (procSearch) {
      procSearch.oninput = (ev) => {
        state.procSearch = ev.target.value;
        renderProcesos(state.currentReport);
        bindDynamicEvents();
        keepFocus("#proc-search");
      };
    }
    const procSort = $("#proc-sort");
    if (procSort) {
      procSort.onchange = (ev) => {
        state.procSort = ev.target.value;
        renderProcesos(state.currentReport);
        bindDynamicEvents();
      };
    }

    const launcherSearch = $("#launcher-search");
    if (launcherSearch) {
      launcherSearch.oninput = (ev) => {
        state.launcherSearch = ev.target.value;
        renderPersistencia(state.currentReport);
        bindDynamicEvents();
        keepFocus("#launcher-search");
      };
    }
    $$("[data-launcher-filter]").forEach((btn) => {
      btn.onclick = () => {
        state.launcherFilter = btn.dataset.launcherFilter;
        renderPersistencia(state.currentReport);
        bindDynamicEvents();
      };
    });

    const runSearch = $("#run-search");
    if (runSearch) {
      runSearch.oninput = (ev) => {
        state.runSearch = ev.target.value;
        renderPersistencia(state.currentReport);
        bindDynamicEvents();
        keepFocus("#run-search");
      };
    }
    $$("[data-run-filter]").forEach((btn) => {
      btn.onclick = () => {
        state.runFilter = btn.dataset.runFilter;
        renderPersistencia(state.currentReport);
        bindDynamicEvents();
      };
    });

    const taskSearch = $("#task-search");
    if (taskSearch) {
      taskSearch.oninput = (ev) => {
        state.taskSearch = ev.target.value;
        renderPersistencia(state.currentReport);
        bindDynamicEvents();
        keepFocus("#task-search");
      };
    }

    $$("[data-hist-file]").forEach((btn) => {
      btn.onclick = () => {
        const target = btn.dataset.histFile;
        if (target && target !== state.currentFile) {
          selectReport(target);
        }
      };
    });
  }

  function triggerDownload(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportJson() {
    const d = state.currentReport;
    if (!d) return;
    const base = (state.currentFile || "audit-report.json").replace(/\.json$/i, "");
    triggerDownload(
      `${base}.json`,
      JSON.stringify(d, null, 2) + "\n",
      "application/json;charset=utf-8"
    );
  }

  function exportMarkdown() {
    const d = state.currentReport;
    if (!d) return;
    const win = isWinReport(d);
    const score = computeHealthScore(d);
    const fwLabel = win ? "Windows Defender Firewall" : "Cortafuegos (UFW)";
    const fwText = firewallStatusSpanish(d.firewall, d.os);

    const lines = [
      `# Informe de Auditoría de Seguridad (${d.host})`,
      "",
      `- **Sistema operativo:** ${d.os_detail}`,
      `- **Fecha:** ${fmtTs(d.ts)}`,
      `- **Estado:** ${d.status} (Índice: ${score}/100)`,
      `- **Usuario:** ${d.user}`,
    ];

    if (win) {
      const rdp = d.remote_access.rdp_listening;
      const ssh = d.remote_access.ssh_listening;
      const smb = d.remote_access.smb_exposed;
      lines.push(
        `- **Acceso remoto (RDP 3389 / SSH 22 / SMB 445):** RDP=${rdp === null ? "Sin comprobar" : rdp ? "Expuesto" : "Cerrado"} · SSH=${ssh === null ? "Sin comprobar" : ssh ? "Expuesto" : "Cerrado"} · SMB=${smb === null ? "Sin comprobar" : smb ? "Expuesto" : "Cerrado"}`
      );
      lines.push(`- **${fwLabel}:** ${fwText}`);
      lines.push(
        `- **Windows Defender:** ${!d.defender.checked ? "Sin comprobar" : d.defender.realtime_enabled ? "Activo (tiempo real)" : "Desactivado"}`
      );
      lines.push(
        `- **Actualizaciones (winget):** ${d.updates.upgradable ?? "Sin comprobar"}`
      );
    } else {
      lines.push(
        `- **SSH (puerto 22):** ${d.ssh.listening22 === null ? "Sin comprobar" : d.ssh.listening22 ? "ABIERTO" : "Apagado"}`
      );
      lines.push(`- **${fwLabel}:** ${fwText}`);
      lines.push(
        `- **Servicios systemd fallidos:** ${d.failed === null ? "Sin comprobar" : d.failed.length}`
      );
      lines.push(
        `- **Paquetes APT pendientes:** ${d.updates.upgradable ?? "Sin comprobar"}`
      );
    }

    lines.push("", "## Hallazgos", "");
    if (!d.findings.length) {
      lines.push("Sin novedades frente a la línea base.");
    } else {
      for (const f of d.findings) {
        lines.push(`### [${f.sev.toUpperCase()}] ${f.title}`);
        lines.push(`- **Área:** ${categoryLabel(f.category, d.os)}`);
        lines.push(`- **Detalle:** ${f.msg}`);
        lines.push(`- **Por qué importa:** ${f.explain}`);
        lines.push(`- **Qué revisar:** ${f.action}`);
        lines.push("");
      }
    }
    if (d.skipped.length) {
      lines.push(
        win
          ? "## Comprobaciones omitidas o restringidas"
          : "## Comprobaciones omitidas (sin sudo)"
      );
      for (const s of d.skipped) lines.push(`- \`${s}\``);
      lines.push("");
    }
    const base = (state.currentFile || "audit-report").replace(/\.json$/i, "");
    triggerDownload(
      `${base}.md`,
      lines.join("\n") + "\n",
      "text/markdown;charset=utf-8"
    );
  }

  function setRunUi(running, message = "") {
    state.running = running;
    const btn = $("#run-btn");
    const spinner = $("#run-spinner");
    const label = $("#run-btn-label");
    const prog = $("#run-progress");
    const progTxt = $("#run-progress-text");
    if (btn) btn.disabled = running;
    if (spinner) spinner.classList.toggle("hidden", !running);
    if (prog) prog.classList.toggle("hidden", !running);
    if (progTxt && message) progTxt.textContent = message;
    if (label) {
      const isDemo = state.mode === "demo" || state.mode === "static";
      label.textContent = running
        ? isDemo
          ? "Simulando…"
          : "Auditando…"
        : isDemo
        ? "Simular auditoría"
        : "Ejecutar auditoría";
    }
  }

  async function runAuditAction() {
    if (state.running) return;
    state.runStartedMs = Date.now();
    setRunUi(true, "Iniciando comprobaciones de solo lectura…");
    setBanner("", "info");

    state.runTimer = setInterval(() => {
      const sec = Math.max(1, Math.floor((Date.now() - state.runStartedMs) / 1000));
      const progTxt = $("#run-progress-text");
      if (progTxt) progTxt.textContent = `Analizando sistema (${sec}s)…`;
    }, 500);

    try {
      if (state.mode === "static") {
        await new Promise((r) => setTimeout(r, 950));
        const now = new Date();
        const pad = (n) => String(n).padStart(2, "0");
        const ts = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}T${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
        const prefix = state.demoOs === "windows" ? "audit-win-" : "audit-";
        const fname = `${prefix}${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}_${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}.json`;
        const base = state.currentReport ? JSON.parse(JSON.stringify(state.currentReport)) : null;
        if (base) {
          base.ts = ts;
          state.staticReports.set(fname, base);
          state.reportCache.set(fname, base);
          const summary = summarizeReport(fname, base);
          state.staticByOs[state.demoOs].unshift(summary);
          state.history = state.staticByOs[state.demoOs];
          renderReportSelect();
          await selectReport(fname);
          setBanner(
            `Simulación completada (Modo Demo · ${state.demoOs === "windows" ? "Windows" : "Linux"}): nueva instantánea en memoria sin tocar tu equipo.`,
            "ok"
          );
        }
      } else {
        const runPath =
          state.mode === "demo"
            ? "/api/run?os=" + encodeURIComponent(state.demoOs)
            : "/api/run";
        await apiFetch(runPath, { method: "POST" });
        let status;
        do {
          await new Promise((r) => setTimeout(r, 850));
          status = await apiFetch("/api/status");
        } while (status.running);
        state.reportCache.clear();
        await loadHistoryAndReport();
        const tone = status.last && status.last.startsWith("Error") ? "bad" : "ok";
        setBanner(esc(status.last || "Auditoría completada."), tone);
      }
    } catch (err) {
      setBanner(`Error al ejecutar la auditoría: ${esc(err.message)}`, "bad");
    } finally {
      clearInterval(state.runTimer);
      state.runTimer = null;
      setRunUi(false);
    }
  }

  function init() {
    initTheme();

    const tokenMeta = document.querySelector('meta[name="audit-session-token"]');
    const modeMeta = document.querySelector('meta[name="audit-mode"]');
    state.token = tokenMeta ? tokenMeta.content.trim() : "";
    const declaredMode = modeMeta ? modeMeta.content.trim() : "static";
    state.mode =
      (declaredMode === "live" || declaredMode === "demo") && state.token
        ? declaredMode
        : "static";
    updateModeUI();

    $("#theme-toggle").addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme") || "dark";
      applyTheme(current === "dark" ? "light" : "dark");
    });

    $$(".os-switch-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchDemoOs(btn.dataset.demoOs));
    });

    $("#report-select").addEventListener("change", (ev) => {
      if (ev.target.value) selectReport(ev.target.value);
    });

    $("#run-btn").addEventListener("click", runAuditAction);
    $("#export-json-btn").addEventListener("click", exportJson);
    $("#export-md-btn").addEventListener("click", exportMarkdown);

    $$(".sev-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.sevFilter = btn.dataset.sev;
        if (state.activeTab !== "resumen") switchTab("resumen");
        renderAll();
      });
    });

    $$(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    loadHistoryAndReport();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
