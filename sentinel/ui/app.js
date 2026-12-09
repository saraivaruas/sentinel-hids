"use strict";
// Panel de Sentinel. Todo texto que viene de los eventos se inserta con textContent (nunca como HTML): puede contener datos de un atacante.
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const SEV = ["info", "low", "medium", "high", "critical"];
  const SEV_ES = { info: "info", low: "baja", medium: "media", high: "alta", critical: "crítica" };
  const SEV_COL = { info: "var(--s-info)", low: "var(--s-low)", medium: "var(--s-medium)", high: "var(--s-high)", critical: "var(--s-critical)" };
  const NS = "http://www.w3.org/2000/svg";
  const st = { view: "resumen", ov: null, seen: new Set(), first: true, minSev: "info", auditFilter: "todo", installed: true };

  function el(tag, cls, text, attrs) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    if (attrs) for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  function svg(tag, attrs, text) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    return e;
  }
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); };
  const nf = new Intl.NumberFormat("es-CL");
  const hhmmss = (t) => new Date(t * 1000).toLocaleTimeString("es-CL", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  const when = (t) => new Date(t * 1000).toLocaleString("es-CL", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });
  function ago(sec) {
    if (sec < 60) return "hace " + Math.max(0, Math.round(sec)) + " s";
    if (sec < 3600) return "hace " + Math.round(sec / 60) + " min";
    if (sec < 86400) return "hace " + Math.round(sec / 3600) + " h";
    return "hace " + Math.round(sec / 86400) + " d";
  }
  function left(sec) { return sec <= 0 ? "caducado" : sec >= 3600 ? Math.floor(sec / 3600) + " h " + Math.round((sec % 3600) / 60) + " min" : Math.round(sec / 60) + " min"; }

  async function api(path, body) {
    const r = await fetch(path, body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : undefined);
    if (r.status === 403) { document.body.textContent = "Sesión no válida: abre el panel con el comando «sentinel ui»."; throw new Error("403"); }
    return r.json();
  }
  function toast(msg, err) {
    const t = el("div", "toast" + (err ? " err" : ""), msg);
    $("#toasts").appendChild(t);
    setTimeout(() => t.remove(), err ? 9000 : 6000);
  }
  function confirmDlg(title, text, okLabel) {
    return new Promise((res) => {
      const d = $("#dlg");
      $("#dlg-t").textContent = title; $("#dlg-p").textContent = text; $("#dlg-ok").textContent = okLabel || "Confirmar";
      d.onclose = () => res(d.returnValue === "si");
      d.showModal();
    });
  }
  const NEEDS_PIN = new Set(["resolver", "normal", "aprender", "ajustes", "allow", "unban", "update", "baseline_accept", "fw_aplicar", "fw_config", "fw_config_varios", "pin_establecer", "pin_quitar", "smtp_guardar", "smtp_quitar", "equipo_horario", "ia_guardar", "ia_quitar", "endurecer_aplicar", "endurecer_revertir", "identidad_activar", "identidad_desactivar", "identidad_rotar", "identidad_restaurar", "discrecion_aplicar", "discrecion_revertir", "trabajo_iniciar", "trabajo_terminar", "excepcion_claude", "historial_borrar"]);
  let pinCache = { v: "", until: 0 };
  function askPin() {
    return new Promise((res) => {
      const d = $("#pin-dlg"), i = $("#pin-dlg-in"); i.value = "";
      d.onclose = () => res(d.returnValue === "si" ? i.value : null);
      d.showModal(); setTimeout(() => i.focus(), 50);
    });
  }
  async function runAction(name, extra, btn) {
    const needs = st.pinSet && (NEEDS_PIN.has(name) || (name === "senuelos" && !(extra && extra.on)));
    if (needs && name !== "pin_establecer" && name !== "pin_quitar") {
      let p = Date.now() < pinCache.until ? pinCache.v : await askPin();
      if (p == null) return null;
      pinCache = { v: p, until: Date.now() + 90000 };
      extra = Object.assign({}, extra, { pin: p });
    } else if (st.pinSet && (name === "pin_establecer" || name === "pin_quitar")) {
      if (!extra || extra.pin == null) return null;
    } else if (name === "pin_establecer") { extra = Object.assign({ pin: "" }, extra); }
    if (!st.installed) { toast("Sentinel aún no está instalado en el sistema. Ejecuta el instalador: «sudo ./install.sh» (en Mac, «sudo ./install-mac.sh»).", true); return null; }
    if (btn) { btn.disabled = true; btn.dataset.l = btn.textContent; btn.textContent = "Trabajando…"; }
    try {
      const r = await api("/api/action", Object.assign({ name }, extra || {}));
      toast((r.ok ? "✔ " : "✖ ") + (r.out || (r.ok ? "Listo" : "Falló")).slice(0, 700), !r.ok);
      refresh();
      return r;
    } catch (e) { toast("No se pudo completar la acción", true); return null; }
    finally { if (btn) { btn.disabled = false; btn.textContent = btn.dataset.l; } }
  }

  // ---------- menú lateral (hamburguesa): se recoge a solo íconos; en pantallas angostas es un cajón
  const narrow = () => matchMedia("(max-width: 900px)").matches;
  function setSidebar(open, save) {
    const b = document.body;
    if (narrow()) b.classList.toggle("sb-open", open); else b.classList.toggle("sb-collapsed", !open);
    $("#burger").setAttribute("aria-expanded", String(open));
    if (save && !narrow()) { try { localStorage.setItem("sentinel-sb", open ? "1" : "0"); } catch (e) { /* sin almacenamiento: no pasa nada */ } }
  }
  $("#burger").addEventListener("click", () => setSidebar(narrow() ? !document.body.classList.contains("sb-open") : document.body.classList.contains("sb-collapsed"), true));
  $("#scrim").addEventListener("click", () => setSidebar(false));
  document.querySelectorAll(".nav").forEach((b) => { const t = b.querySelector("span"); if (t) b.setAttribute("title", t.textContent); });
  try { if (!narrow() && localStorage.getItem("sentinel-sb") === "0") setSidebar(false); } catch (e) { /* idem */ }
  // ---------- navegación
  const TITLES = { inicio: ["Primeros pasos", "Deja Sentinel a tu medida en pocos minutos"], resumen: ["Inicio", "Estado de la protección de este equipo"], eventos: ["Avisos", "Todo lo que Sentinel ha detectado"], bloqueos: ["Bloqueos", "Atacantes bloqueados y lista blanca"], postura: ["Postura de seguridad", "Qué tan bien configurado está el equipo"],
    atacantes: ["Atacantes", "Quién intentó entrar, de dónde viene y qué hizo"], paquetes: ["Paquetes", "Qué son y cuáles son peligrosos, explicado fácil"],
    requisitos: ["Requisitos", "Qué necesita Sentinel y qué tiene tu equipo"], correo: ["Correo e informes", "Cómo te llegan los avisos y el informe del equipo"], endurecer: ["Endurecimiento", "Cierra puertas de ataque comunes, con copia y reversión"], ia: ["Asistente de IA", "Explica cada detección en lenguaje sencillo (solo explica, no actúa)"],
    excepciones: ["Excepciones", "Menos ruido: lo que haces tú no tiene por qué alarmar"],
    ajustes: ["Ajustes", "Señuelos, privacidad de red, avisos y notificaciones"], servidores: ["Servidores", "El estado de Sentinel en tus otros servidores"], "fw-puertos": ["Firewall · Puertos", "Qué está abierto desde afuera y qué se cerraría"], "fw-reglas": ["Firewall · Reglas y ajustes", "Reglas actuales y puertos que quieres mantener abiertos"] };
  function go(v) {
    if (!TITLES[v]) v = "resumen";
    st.view = v;
    document.querySelectorAll(".view").forEach((s) => (s.hidden = s.id !== "view-" + v));
    document.querySelectorAll(".nav").forEach((b) => b.setAttribute("aria-current", b.dataset.view === v ? "page" : "false"));
    $("#title").textContent = TITLES[v][0]; $("#subtitle").textContent = TITLES[v][1];
    const actual = document.querySelector('.nav[data-view="' + v + '"]');
    if (actual && actual.closest("#nav-mas")) $("#nav-mas").open = true;      // la página abierta se ve en el menú
    if (location.hash !== "#" + v) history.replaceState(null, "", "#" + v);
    if (narrow()) setSidebar(false);
    if (v.startsWith("fw-")) loadFirewall();
    if (v === "ajustes") { loadSettings(); loadIdentidad(); loadDiscrecion(); }
    if (v === "excepciones") loadExcepciones();
    if (v === "correo") loadCorreo();
    if (v === "ia") { loadIA(); loadClaude(); }
    if (v === "inicio") loadInicio();
    if (v === "endurecer") loadEndurecer();
    if (v === "requisitos") loadRequisitos();
    if (v === "servidores") loadServers();
    if (v === "eventos") loadEvents();
    if (v === "postura") loadAudit();
    if (v === "atacantes") loadAttackers();
    if (v === "paquetes") loadPackets();
    window.scrollTo(0, 0);
  }

  // ---------- icono del estado y anillo
  const ICONS = {
    protegido: "M12 3 4 6v6c0 5 3.4 8 8 9 4.6-1 8-4 8-9V6z M9 12l2 2 4-4",
    revision: "M12 3 4 6v6c0 5 3.4 8 8 9 4.6-1 8-4 8-9V6z M12 8v5 M12 16.5v.01",
    atencion: "M12 3 4 6v6c0 5 3.4 8 8 9 4.6-1 8-4 8-9V6z M12 8v5 M12 16.5v.01",
    peligro: "M12 3 4 6v6c0 5 3.4 8 8 9 4.6-1 8-4 8-9V6z M9 9l6 6 M15 9l-6 6",
  };
  const TXT = { protegido: "Tu equipo está protegido", revision: "Hay cosas para revisar", atencion: "Tu equipo requiere atención", peligro: "Posible intrusión" };
  function ring(target, pct, color, size) {
    clear(target);
    const r = 52, c = 2 * Math.PI * r;
    target.setAttribute("viewBox", "0 0 120 120");
    target.appendChild(svg("circle", { cx: 60, cy: 60, r, fill: "none", stroke: "currentColor", "stroke-opacity": ".13", "stroke-width": 9 }));
    const arc = svg("circle", { cx: 60, cy: 60, r, fill: "none", stroke: color, "stroke-width": 9, "stroke-linecap": "round", "stroke-dasharray": (c * pct) / 100 + " " + c, transform: "rotate(-90 60 60)" });
    target.appendChild(arc);
  }

  // ---------- Resumen
  function renderHero(o) {
    const h = $("#hero");
    h.className = "hero " + o.level;
    $("#hero-eyebrow").textContent = o.alive ? "SENTINEL ACTIVO" : "SENTINEL SIN RESPUESTA";
    $("#hero-h").textContent = TXT[o.level];
    $("#hero-p").textContent = o.why + (o.heartbeat_age != null ? " · último latido " + ago(o.heartbeat_age) : "");
    ring($("#hero-ring"), o.level === "protegido" ? 100 : o.level === "revision" ? 75 : o.level === "atencion" ? 50 : 30, "var(--lv)");
    const ic = $("#hero-icon"); clear(ic); ic.appendChild(svg("path", { d: ICONS[o.level] }));
    const mini = $("#mini"); mini.className = "mini " + (o.alive ? "ok" : "bad");
    $("#mini-t").textContent = o.alive ? "Monitor activo" : "Monitor detenido";
    const lv = $("#live"); lv.classList.toggle("off", !o.alive);
  }
  function renderKpis(o) {
    $("#k-crit").textContent = nf.format(o.counts24.critical);
    $("#k-high").textContent = nf.format(o.counts24.high);
    $("#k-med").textContent = nf.format(o.counts24.medium);
    $("#k-ban").textContent = nf.format(o.bans.length);
    $("#k-fim").textContent = o.baseline ? nf.format(o.baseline.count) : "—";
    $("#k-fim-s").textContent = o.baseline ? "referencia del " + o.baseline.created.slice(0, 10) : "referencia sin crear";
    const nb = $("#nav-bans"); nb.hidden = !o.bans.length; nb.textContent = o.bans.length;
    const hi = o.counts24.high + o.counts24.critical, ne = $("#nav-ev"); ne.hidden = !hi; ne.textContent = hi;
  }
  // Mini-gráficas de 7 días en las tarjetas (área suave, sin números: el número grande ya es el dato)
  function renderSparks(o) {
    [["sp-crit", "critical"], ["sp-high", "high"], ["sp-med", "medium"]].forEach(([id, sev]) => {
      const s = $("#" + id); clear(s);
      const v = (o.days || []).map((d) => d.c[sev]), max = Math.max(1, ...v), n = v.length - 1;
      if (v.length < 2) return;
      const pts = v.map((y, i) => [(i / n) * 100, 26 - (y / max) * 22]);
      const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
      s.appendChild(svg("path", { d: line + " L100 28 L0 28 Z", fill: SEV_COL[sev], "fill-opacity": ".16", stroke: "none" }));
      s.appendChild(svg("path", { d: line, fill: "none", stroke: SEV_COL[sev], "stroke-width": 1.8, "vector-effect": "non-scaling-stroke", "stroke-linejoin": "round" }));
      const t = svg("title", {}, "Últimos 7 días: " + v.join(" · ")); s.appendChild(t);
    });
  }
  // Dona: reparto por gravedad de las últimas 24 horas (cada porción con su nombre y número en la leyenda: nunca solo color)
  function renderDonut(o) {
    const box = $("#donut"), lg = $("#donut-l"); clear(box); clear(lg);
    const order = ["critical", "high", "medium", "low", "info"], total = order.reduce((a, k) => a + o.counts24[k], 0);
    const s = svg("svg", { viewBox: "0 0 120 120", role: "img", "aria-label": "Eventos por gravedad en las últimas 24 horas" });
    const r = 46, c = 2 * Math.PI * r; let off = 0;
    s.appendChild(svg("circle", { cx: 60, cy: 60, r, fill: "none", stroke: "currentColor", "stroke-opacity": ".1", "stroke-width": 14 }));
    if (total) order.forEach((k) => {
      const n = o.counts24[k]; if (!n) return;
      const len = (n / total) * c, gap = total > n ? 2 : 0;
      s.appendChild(svg("circle", { cx: 60, cy: 60, r, fill: "none", stroke: SEV_COL[k], "stroke-width": 14, "stroke-dasharray": Math.max(0, len - gap) + " " + c, "stroke-dashoffset": -off, transform: "rotate(-90 60 60)" }, null));
      off += len;
    });
    s.appendChild(svg("text", { x: 60, y: 58, "text-anchor": "middle", class: "dn-n" }, nf.format(total)));
    s.appendChild(svg("text", { x: 60, y: 74, "text-anchor": "middle", class: "dn-l" }, "eventos"));
    box.appendChild(s);
    order.forEach((k) => {
      const li = el("li"); const i = el("i"); i.style.setProperty("--c", SEV_COL[k]); li.appendChild(i);
      li.appendChild(el("span", null, SEV_ES[k])); li.appendChild(el("b", null, nf.format(o.counts24[k])));
      lg.appendChild(li);
    });
  }
  // Barras horizontales: eventos por módulo (un solo color: aquí importa la cantidad, no la gravedad)
  function renderMods(o) {
    const ul = $("#mods"); clear(ul);
    if (!(o.modules || []).length) { ul.appendChild(el("li", "empty", "Sin eventos relevantes en las últimas 24 horas.")); return; }
    const NAMES = { fim: "Archivos", auth: "Accesos", host: "Equipo", web: "Sitio web", ban: "Bloqueos", decoy: "Señuelos", packets: "Paquetes", monitor: "Monitor", firewall: "Firewall", pin: "PIN", update: "Actualización", test: "Prueba" };
    const m = o.modules[0].n;
    o.modules.forEach((x) => {
      const li = el("li"); li.appendChild(el("span", "hb-n", NAMES[x.name] || x.name)); li.appendChild(el("b", null, nf.format(x.n)));
      const b = el("div", "hb-bar"); const i = el("i"); i.style.width = Math.max(3, (x.n / m) * 100) + "%"; b.appendChild(i); li.appendChild(b); ul.appendChild(li);
    });
  }
  function renderLegend() {
    const lg = $("#legend"); if (lg.firstChild) return;
    ["critical", "high", "medium", "low", "info"].forEach((s) => { const sp = el("span", null, SEV_ES[s]); const i = el("i"); i.style.setProperty("--c", SEV_COL[s]); sp.prepend(i); lg.appendChild(sp); });
  }
  function renderChart(o) {
    const box = $("#chart"); clear(box);
    const W = 720, H = 250, L = 34, B = 26, T = 8, bw = (W - L) / 24;
    const tot = o.hours.map((h) => SEV.reduce((s, k) => s + h.c[k], 0));
    const max = Math.max(4, ...tot), top = Math.ceil(max / 4) * 4;
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Eventos por hora en las últimas 24 horas" });
    for (let i = 0; i <= 4; i++) {
      const y = T + ((H - B - T) * i) / 4;
      s.appendChild(svg("line", { x1: L, x2: W, y1: y, y2: y, stroke: "currentColor", "stroke-opacity": ".1" }));
      s.appendChild(svg("text", { x: L - 6, y: y + 4, "text-anchor": "end" }, String(Math.round(top - (top * i) / 4))));
    }
    o.hours.forEach((h, i) => {
      const g = svg("g", { class: "col" });
      let y = H - B;
      ["info", "low", "medium", "high", "critical"].forEach((k) => {
        const n = h.c[k]; if (!n) return;
        const ht = (n / top) * (H - B - T);
        g.appendChild(svg("rect", { class: "bar", x: L + i * bw + 3, y: y - ht, width: bw - 6, height: ht, rx: 3, fill: SEV_COL[k] }));
        y -= ht + 1;
      });
      const hit = svg("rect", { x: L + i * bw, y: T, width: bw, height: H - B - T, fill: "transparent" });
      hit.addEventListener("mousemove", (e) => tip(e, h, tot[i]));
      hit.addEventListener("mouseleave", () => ($("#tip").hidden = true));
      g.appendChild(hit);
      if (i % 4 === 0 || i === 23) s.appendChild(svg("text", { x: L + i * bw + bw / 2, y: H - 8, "text-anchor": "middle" }, new Date(h.t * 1000).toLocaleTimeString("es-CL", { hour: "2-digit", minute: "2-digit", hour12: false })));
      s.appendChild(g);
    });
    if (!tot.some(Boolean)) s.appendChild(svg("text", { x: W / 2, y: H / 2, "text-anchor": "middle", "font-size": 14 }, "Sin eventos en las últimas 24 horas"));
    box.appendChild(s);
  }
  function tip(e, h, total) {
    const t = $("#tip"); clear(t); t.hidden = false;
    t.appendChild(el("b", null, new Date(h.t * 1000).toLocaleString("es-CL", { weekday: "short", hour: "2-digit", minute: "2-digit", hour12: false }) + " · " + total + " evento(s)"));
    ["critical", "high", "medium", "low", "info"].forEach((k) => { if (h.c[k]) { const d = el("div"); d.appendChild(el("span", null, SEV_ES[k])); d.appendChild(el("b", null, String(h.c[k]))); t.appendChild(d); } });
    t.style.left = Math.min(e.clientX + 14, innerWidth - 200) + "px"; t.style.top = e.clientY + 14 + "px";
  }
  const SVC = { "sentinel-monitor": "Monitor principal", "sentinel-honeypot": "Señuelos", "sentinel-scan.timer": "Revisión cada 30 min", "sentinel-report.timer": "Informe semanal", "sentinel-equipo.timer": "Informe del equipo (08, 16 y 23 h)" };
  function renderServices(o) {
    const ul = $("#svc"); clear(ul);
    Object.keys(SVC).forEach((k) => {
      const v = o.services[k] || "desconocido", ok = v === "active";
      const li = el("li"); li.appendChild(el("span", "n", SVC[k])); li.appendChild(el("em", ok ? "ok-b" : "bad-b", ok ? "activo" : v === "inactive" ? "inactivo" : v));
      ul.appendChild(li);
    });
  }
  function renderIps(o) {
    const ul = $("#ips"); clear(ul);
    if (!o.top_ips.length) { ul.appendChild(el("li", "empty", "Ninguna IP hostil en los últimos 7 días.")); return; }
    const m = o.top_ips[0].n;
    o.top_ips.forEach((x) => {
      const li = el("li"); li.appendChild(el("code", null, x.ip)); li.appendChild(el("span", null, x.n + " ev.")); li.appendChild(x.banned ? el("span", "badge sev-high", "bloqueada") : el("span"));
      const b = el("div", "bar-i"); const i = el("i"); i.style.width = (x.n / m) * 100 + "%"; b.appendChild(i); li.appendChild(b);
      ul.appendChild(li);
    });
  }
  function feedItem(e, now, isNew) {
    const li = el("li", isNew ? "new" : "");
    li.appendChild(el("time", null, hhmmss(e.epoch)));
    li.appendChild(el("span", "badge sev-" + e.sev, SEV_ES[e.sev]));
    const m = el("div", "m"); m.appendChild(el("span", null, e.msg)); m.appendChild(el("small", null, e.source + " · " + e.kind + " · " + ago(now - e.epoch)));
    li.appendChild(m);
    return li;
  }
  function renderFeed(o) {
    const ul = $("#feed"); clear(ul);
    const list = o.events.filter((e) => SEV.indexOf(e.sev) >= 1).slice(0, 12);
    if (!list.length) { ul.appendChild(el("li", "empty", "Sin eventos recientes. Todo tranquilo.")); }
    list.forEach((e) => { const k = e.epoch + e.key; const isNew = !st.first && !st.seen.has(k); ul.appendChild(feedItem(e, o.now, isNew)); });
    o.events.forEach((e) => st.seen.add(e.epoch + e.key));
    st.first = false;
  }
  function renderBans(o) {
    const body = $("#ban-body"); clear(body);
    $("#ban-empty").hidden = o.bans.length > 0;
    o.bans.forEach((b) => {
      const tr = el("tr"); tr.appendChild(el("td", "mono", b.ip)); tr.appendChild(el("td", "msg", b.reason)); tr.appendChild(el("td", null, b.backend)); tr.appendChild(el("td", null, left(b.left)));
      const td = el("td"); const bt = el("button", "btn sm", "Desbloquear");
      bt.addEventListener("click", async () => { if (await confirmDlg("Desbloquear IP", "¿Quitar el bloqueo a " + b.ip + "? Pedirá tu clave de administrador.", "Desbloquear")) runAction("unban", { ip: b.ip }, bt); });
      td.appendChild(bt); tr.appendChild(td); body.appendChild(tr);
    });
  }
  function render(o) {
    st.ov = o; st.installed = o.installed;
    $("#ver").textContent = "v" + o.version;
    renderHero(o); renderKpis(o); renderSparks(o); renderLegend(); renderChart(o); renderDonut(o); renderMods(o); renderServices(o); renderIps(o); renderFeed(o); renderBans(o);
    $("#clock").textContent = new Date().toLocaleTimeString("es-CL", { hour: "2-digit", minute: "2-digit", hour12: false });
  }

  // ---------- Eventos
  const SEVN = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  function chips() {
    const c = $("#sev-chips"); clear(c);
    const all = st.evAll || [], mod = $("#f-mod").value;
    [["info", "Todo"], ["low", "Baja+"], ["medium", "Media+"], ["high", "Alta+"], ["critical", "Crítica"]].forEach(([k, l]) => {
      const n = all.filter((e) => SEVN[e.sev] >= SEVN[k] && (!mod || e.source === mod) && (!e.resolved || $("#f-res").checked)).length;
      const b = el("button", "chip", l + " · " + n, { "aria-pressed": String(st.minSev === k) });
      b.addEventListener("click", () => { st.minSev = k; renderEvents(); });
      c.appendChild(b);
    });
  }
  let evTimer = 0;
  async function loadEvents() {
    const q = new URLSearchParams({ hours: $("#f-hours").value, min: "info", q: $("#f-q").value, limit: 500 });
    st.evAll = await api("/api/events?" + q);
    const sel = $("#f-mod"), cur = sel.value, mods = [...new Set(st.evAll.map((e) => e.source))].sort();
    clear(sel); sel.appendChild(el("option", null, "Todos los módulos", { value: "" }));
    mods.forEach((m) => sel.appendChild(el("option", null, m, { value: m })));
    sel.value = mods.includes(cur) ? cur : "";
    renderEvents();
  }
  function renderEvents() {
    chips();
    const mod = $("#f-mod").value;
    const list = (st.evAll || []).filter((e) => SEVN[e.sev] >= SEVN[st.minSev] && (!mod || e.source === mod) && (!e.resolved || $("#f-res").checked));
    const body = $("#ev-body"); clear(body);
    $("#ev-empty").hidden = list.length > 0;
    list.forEach((e) => {
      const tr = el("tr", e.resolved ? "row done" : "row");
      tr.appendChild(el("td", "mono", when(e.epoch)));
      const t = el("td"); t.appendChild(el("span", "badge sev-" + e.sev, SEV_ES[e.sev])); tr.appendChild(t);
      tr.appendChild(el("td", null, e.source + "/" + e.kind));
      const d = el("td", "msg"); d.appendChild(el("div", null, e.msg)); tr.appendChild(d);
      let pre = null;
      let box = null;
      tr.addEventListener("click", (ev) => {
        if (ev.target.closest("button")) return;
        if (box) { box.remove(); box = null; return; }
        box = el("div", "ev-more"); box.addEventListener("click", (x) => x.stopPropagation()); box.appendChild(el("pre", null, JSON.stringify(e.data || {}, null, 2) + "\nclave: " + e.key));
        if (!e.resolved && SEVN[e.sev] >= 1) {
          const r = el("button", "btn sm", "Marcar como resuelto");
          r.title = "Deja de contar en el resumen y en los informes (sigue en el historial). Pide tu PIN y tu clave";
          r.addEventListener("click", async () => { const x = await runAction("resolver", { epoch: e.epoch, key: e.key }, r); if (x && x.ok) loadEvents(); });
          box.appendChild(r);
        }
        const ex = el("button", "btn sm", "Explicar con IA");
        ex.title = "Una explicación en lenguaje sencillo y qué hacer. Solo explica: no ejecuta nada";
        ex.addEventListener("click", async () => {
          ex.disabled = true; const old = ex.textContent; ex.textContent = "Consultando…";
          let r; try { r = await api("/api/ia/explicar", { epoch: e.epoch, key: e.key }); } catch (x) { r = { texto: "", origen: "fija", error: "No se pudo consultar." }; }
          ex.disabled = false; ex.textContent = old;
          let out = box.querySelector(".ia-out"); if (out) out.remove();
          out = el("div", "ia-out"); out.appendChild(el("p", "ia-t", r.texto));         // siempre como texto, nunca como HTML
          if (r.error) out.appendChild(el("small", "mu", r.error));
          out.appendChild(el("small", "mu", r.origen === "fija" ? "Explicación fija de Sentinel." : r.aviso));
          box.appendChild(out);
        });
        box.appendChild(ex);
        if (e.normal) {
          const b = el("button", "btn sm", "Esto es normal");
          b.title = "Lo acepta como normal para que no vuelva a avisar (pide tu PIN y tu clave)";
          b.addEventListener("click", async () => { const r = await runAction("normal", { epoch: e.epoch, key: e.key }, b); if (r && r.ok) loadEvents(); });
          box.appendChild(b);
        }
        d.appendChild(box);
      });
      body.appendChild(tr);
    });
  }

  // ---------- Servidores (varios Sentinel en un panel)
  async function loadServers() {
    const g = $("#srv-grid"); let r;
    try { r = await api("/api/servers"); } catch (e) { return; }
    clear(g); $("#srv-empty").hidden = r.servers.length > 0;
    const bad = r.servers.filter((s) => !s.ok || (s.data && (s.data.level === "peligro" || s.data.level === "atencion"))).length; const nb = $("#nav-srv"); nb.hidden = !bad; nb.textContent = String(bad);
    r.servers.forEach((s) => {
      const lv = s.ok ? s.data.level : "desconocido", c = el("div", "srv hero-" + lv);
      const h = el("div", "srv-h"); h.appendChild(el("b", null, s.name));
      h.appendChild(el("span", "badge sev-" + (lv === "protegido" ? "low" : lv === "revision" ? "medium" : lv === "desconocido" ? "info" : "critical"), s.ok ? TXT[lv] || lv : "Sin respuesta"));
      c.appendChild(h); c.appendChild(el("small", "mu", s.target));
      if (s.ok) {
        const d = s.data; c.appendChild(el("p", null, d.why));
        const k = el("div", "srv-k");
        [["Críticas", d.counts24.critical], ["Altas", d.counts24.high], ["Medias", d.counts24.medium], ["Bloqueadas", d.bans]].forEach(([l, n]) => { const x = el("div"); x.appendChild(el("b", null, nf.format(n))); x.appendChild(el("span", null, l)); k.appendChild(x); });
        c.appendChild(k);
        c.appendChild(el("small", "mu", (d.hostname || "") + " · Sentinel " + d.version + (d.heartbeat_age != null ? " · latido " + ago(d.heartbeat_age) : "") + (d.firewall && d.firewall.pendientes ? " · firewall: " + d.firewall.pendientes + " cambio(s) pendientes" : "")));
      } else c.appendChild(el("p", "srv-err", s.error));
      const b = el("button", "btn sm", "Quitar"); b.addEventListener("click", async () => { if (!(await confirmDlg("Quitar el servidor", "Se quita de esta lista; no se toca el servidor.", "Quitar"))) return; await api("/api/servers", { op: "remove", target: s.target }); loadServers(); });
      c.appendChild(b); g.appendChild(c);
    });
  }
  $("#srv-reload").addEventListener("click", loadServers);
  $("#srv-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await api("/api/servers", { op: "add", name: $("#srv-name").value, target: $("#srv-target").value });
    toast((r.ok ? "✔ " : "✖ ") + r.out, !r.ok); if (r.ok) { $("#srv-form").reset(); loadServers(); }
  });

  // ---------- Ajustes
  // ---------- requisitos: qué tiene el equipo (✔/✖) y, si aceptas, instalar lo que falta
  let rqFaltan = [];
  async function loadRequisitos() {
    const r = await api("/api/requisitos"), box = $("#rq-list"); clear(box);
    [["obligatorio", "Obligatorios (sin esto Sentinel no funciona)"], ["recomendado", "Recomendados (mejoran la protección)"], ["opcional", "Opcionales (funciones extra)"]].forEach(([nivel, titulo]) => {
      box.appendChild(el("div", "rq-g", titulo));
      r.requisitos.filter((x) => x.nivel === nivel).forEach((x) => {
        const row = el("div", "rq-row"); row.appendChild(el("span", "rq-m " + (x.ok ? "rq-ok" : nivel === "opcional" ? "rq-op" : "rq-no"), x.ok ? "✔" : nivel === "opcional" ? "○" : "✖"));
        const d = el("div"); d.appendChild(el("b", null, x.nombre)); d.appendChild(el("small", null, x.para_que + (!x.ok && x.manual ? " · " + x.manual : ""))); row.appendChild(d); box.appendChild(row);
      });
    });
    rqFaltan = r.paquetes || [];
    const sm = r.resumen, b = $("#rq-st"), ok = sm.faltan.length === 0;
    b.textContent = ok ? "Todo instalado" : sm.obligatorios_ok ? "Faltan opciones" : "Falta lo obligatorio"; b.className = "badge sev-" + (ok ? "low" : sm.obligatorios_ok ? "medium" : "high");
    $("#rq-inst").hidden = !rqFaltan.length;
    $("#rq-note").textContent = ok ? "No hace falta instalar nada." : rqFaltan.length ? "Se instalaría con " + r.gestor + ": " + rqFaltan.join(", ") : "Falta algo que no se puede instalar automáticamente en esta distribución (mira las notas de arriba).";
  }
  $("#rq-inst").addEventListener("click", async (e) => {
    if (!confirm("Se instalará: " + rqFaltan.join(", ") + ".\n\nTe pedirá tu contraseña de administrador. ¿Continuar?")) return;
    toast("Instalando… puede tardar un minuto."); await runAction("requisitos_instalar", {}, e.currentTarget); loadRequisitos();
  });

  // ---------- correo (SMTP) e informe del equipo
  const PRESETS = { gmail: ["smtp.gmail.com", 587, "starttls", "Con Gmail necesitas una «contraseña de aplicación» de 16 letras (Cuenta de Google → Seguridad → Verificación en dos pasos → Contraseñas de aplicaciones). Tu contraseña normal no funciona."],
    outlook: ["smtp-mail.outlook.com", 587, "starttls", "Con Outlook/Microsoft 365 usa tu correo completo como usuario. Si tienes verificación en dos pasos, crea una contraseña de aplicación."], otro: ["", 587, "starttls", "Pídele a tu proveedor el servidor SMTP, el puerto y si usa STARTTLS (587) o SSL (465)."] };
  // ---------- primeros pasos
  async function loadInicio() {
    const r = await api("/api/inicio"), box = $("#ini-list"); clear(box);
    r.pasos.forEach((p) => {
      const row = el("div", "rq-row"); row.appendChild(el("span", "rq-m " + (p.ok ? "rq-ok" : p.obligatorio ? "rq-no" : "rq-op"), p.ok ? "✔" : p.obligatorio ? "✖" : "○"));
      const d = el("div"); d.appendChild(el("b", null, p.titulo)); d.appendChild(el("small", null, p.detalle)); row.appendChild(d);
      if (!p.ok) { const b = el("button", "btn sm", "Ir"); b.addEventListener("click", () => go(p.vista)); row.appendChild(b); }
      box.appendChild(row);
    });
    const b = $("#ini-st"); b.textContent = r.listos + " de " + r.total + " listos"; b.className = "badge sev-" + (r.listos === r.total ? "low" : "medium");
    const n = $("#nav-ini"), faltan = r.total - r.listos; n.hidden = !faltan; n.textContent = String(faltan);
    return r;
  }
  $("#ini-hide").addEventListener("click", () => { try { localStorage.setItem("sentinel-ini", "1"); } catch (e) { /* sin almacenamiento */ } go("resumen"); });
  const hash0 = location.hash;
  (async () => {            // primera vez: si falta algo, abre «Primeros pasos»; después solo deja el aviso numérico
    try { const r = await loadInicio(); let visto = false; try { visto = localStorage.getItem("sentinel-ini") === "1"; } catch (e) { /* idem */ } if (!visto && r.listos < r.total && !hash0) go("inicio"); } catch (e) { /* sin API todavía */ }
  })();
  // ---------- endurecimiento: elegir, aplicar con copia y deshacer
  async function loadEndurecer() {
    const r = await api("/api/endurecer?perfil=" + encodeURIComponent($("#en-perfil").value)), box = $("#en-list"); clear(box);
    const ap = r.medidas.filter((m) => m.estado === "aplicada").length, pe = r.medidas.filter((m) => m.estado === "pendiente"), tot = r.medidas.filter((m) => m.estado !== "no_aplica").length;
    const sc = r.medidas.filter((m) => m.estado === "sin_comprobar").length;
    const b = $("#en-st"); b.textContent = ap + " de " + tot + " aplicadas" + (sc ? " · " + sc + " sin comprobar" : ""); b.className = "badge sev-" + (pe.length || sc ? "medium" : "low");
    r.medidas.forEach((m) => {
      const row = el("div", "rq-row"), mk = el("span", "rq-m " + (m.estado === "aplicada" ? "rq-ok" : m.estado === "pendiente" ? "rq-op" : m.estado === "bloqueada" ? "rq-no" : "rq-op"), m.estado === "aplicada" ? "✔" : m.estado === "pendiente" ? "○" : m.estado === "bloqueada" ? "✖" : m.estado === "sin_comprobar" ? "?" : "–");
      row.appendChild(mk);
      const d = el("div");
      if (m.estado === "pendiente") { const c = el("input", null, "", { type: "checkbox" }); c.dataset.id = m.id; c.checked = true; c.className = "en-chk"; c.setAttribute("aria-label", "Aplicar " + m.titulo); row.insertBefore(c, mk); }
      d.appendChild(el("b", null, m.titulo + (m.estado === "aplicada" ? " (ya aplicada)" : m.estado === "bloqueada" ? " (bloqueada por seguridad)" : m.estado === "no_aplica" ? " (no aplica a este equipo)" : m.estado === "sin_comprobar" ? " (sin comprobar)" : "")));
      if (m.estado !== "aplicada") {
        d.appendChild(el("small", null, "Qué hace: " + m.que_hace)); d.appendChild(el("small", null, "Para qué: " + m.por_que));
        d.appendChild(el("small", null, "Riesgo: " + m.riesgo + (m.nota ? " · " + m.nota : "") + " · Ahora: " + m.detalle));
      }
      row.appendChild(d); box.appendChild(row);
    });
    $("#en-apl").hidden = !pe.length; $("#en-rev").hidden = !r.historial.length;
    $("#en-note").textContent = pe.length ? "" : sc ? "No hay nada pendiente, pero " + sc + " medida(s) no se pudieron comprobar." : "No hay nada pendiente en este perfil.";
  }
  $("#en-perfil").addEventListener("change", loadEndurecer);
  $("#en-apl").addEventListener("click", async (e) => {
    const ids = [...document.querySelectorAll(".en-chk:checked")].map((c) => c.dataset.id);
    if (!ids.length) { toast("Marca al menos una medida.", true); return; }
    if (!(await confirmDlg("Aplicar " + ids.length + " medida(s)", "Se guarda una copia de cada archivo y, si una comprobación falla, el cambio se deshace solo. Puedes deshacer todo después.", "Aplicar"))) return;
    toast("Aplicando…"); await runAction("endurecer_aplicar", { perfil: $("#en-perfil").value, ids }, e.currentTarget); loadEndurecer();
  });
  $("#en-rev").addEventListener("click", async (e) => {
    if (!(await confirmDlg("Deshacer la última tanda", "Se restauran los archivos como estaban antes de aplicar.", "Deshacer"))) return;
    await runAction("endurecer_revertir", {}, e.currentTarget); loadEndurecer();
  });
  // ---------- Conectar con Claude (usa tu usuario: no pide clave de administrador)
  async function loadClaude() {
    const d = await api("/api/claude"), cont = $("#cl-apps"); clear(cont);
    const algun = d.apps.some((a) => a.conectado), b = $("#cl-st");
    b.textContent = algun ? "conectado" : "sin conectar"; b.className = "badge sev-" + (algun ? "low" : "info");
    d.apps.forEach((a) => {
      const fila = el("div", "fix-row");
      const btn = el("button", a.conectado ? "btn" : "btn primary", (a.conectado ? "Desconectar " : "Conectar ") + a.nombre);
      btn.type = "button"; btn.disabled = d.administrador || (!a.disponible && !a.conectado);
      btn.addEventListener("click", async () => {
        if (!a.conectado && !(await confirmDlg("Conectar " + a.nombre, "Claude podrá leer el estado y los registros de Sentinel de este equipo cuando se lo preguntes. No podrá cambiar nada.", "Conectar"))) return;
        btn.disabled = true;
        const r = await api("/api/claude", { app: a.id, op: a.conectado ? "desconectar" : "conectar" });
        toast((r.ok ? "✔ " : "✖ ") + r.out, !r.ok); loadClaude();
      });
      fila.appendChild(btn);
      if (!a.disponible) fila.appendChild(el("span", "hint", "No encontrado en este equipo"));
      cont.appendChild(fila);
    });
    if (d.administrador) cont.appendChild(el("p", "hint", "El panel está abierto como administrador: ábrelo con tu usuario para conectar tu Claude."));
  }
  async function loadIA() {
    const r = await api("/api/ia");
    $("#ia-modo").value = r.modo; $("#ia-lmod").value = r.local_modelo || ""; $("#ia-lurl").value = r.local_url || "http://127.0.0.1:11434"; $("#ia-prov").value = r.proveedor; $("#ia-amod").value = r.api_modelo || ""; $("#ia-aurl").value = r.api_url || "";
    $("#ia-key").value = ""; $("#ia-key").placeholder = r.clave === "guardada" ? "•••• guardada (escribe solo si quieres cambiarla)" : "Pega aquí tu clave";
    const dl = $("#ia-lmods"); clear(dl); (r.modelos_locales || []).forEach((m) => dl.appendChild(el("option", null, "", { value: m })));
    $("#ia-lhelp").textContent = r.modo === "local" ? ((r.modelos_locales || []).length ? "Modelos encontrados en este equipo: " + r.modelos_locales.join(", ") : "No encuentro Ollama o no tiene modelos. Instálalo desde ollama.com y luego ejecuta «ollama pull llama3.2».") : "";
    iaModo();
    const b = $("#ia-st"); b.textContent = r.ok ? "Activo · " + (r.modo === "local" ? "local" : "en la nube") : r.enabled ? "Falta completar" : "Apagado"; b.className = "badge sev-" + (r.ok ? "low" : "info");
  }
  function iaModo() { const api_ = $("#ia-modo").value === "api"; $("#ia-api").hidden = !api_; $("#ia-local").hidden = api_; }
  $("#ia-modo").addEventListener("change", iaModo);
  $("#ia-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("#ia-modo").value === "api" && !confirm("Con la IA en la nube, el texto de cada evento que pidas explicar (sin IPs, correos ni usuarios) se enviará al proveedor. ¿Continuar?")) return;
    await runAction("ia_guardar", { modo: $("#ia-modo").value, local_url: $("#ia-lurl").value.trim(), local_modelo: $("#ia-lmod").value.trim(), proveedor: $("#ia-prov").value, api_url: $("#ia-aurl").value.trim(), api_modelo: $("#ia-amod").value.trim(), clave: $("#ia-key").value }, e.submitter);
    $("#ia-key").value = ""; loadIA();
  });
  $("#ia-test").addEventListener("click", (e) => runAction("ia_probar", {}, e.currentTarget));
  $("#ia-del").addEventListener("click", async (e) => { if (confirm("¿Apagar el asistente de IA y borrar la clave guardada?")) { await runAction("ia_quitar", {}, e.currentTarget); loadIA(); } });
  async function loadCorreo() {
    const r = await api("/api/correo"), s = r.smtp, q = r.equipo;
    $("#co-host").value = s.host || ""; $("#co-port").value = s.port || 587; $("#co-sec").value = s.security || "starttls"; $("#co-user").value = s.user || ""; $("#co-from").value = s.sender || ""; $("#co-to").value = (s.to || []).join(", ");
    $("#co-pass").value = ""; $("#co-pass").placeholder = String(s.password || "").startsWith("guardada") ? "•••• guardada (escribe solo si quieres cambiarla)" : "Contraseña (con Gmail, la de aplicación)";
    const b = $("#co-st"); b.textContent = s.ok ? "Listo para enviar" : s.enabled ? "Falta completar" : "Sin configurar"; b.className = "badge sev-" + (s.ok ? "low" : "medium");
    $("#eq-horas").value = (q.horas || []).join(","); $("#eq-mail").checked = !!q.enviar;
    const mm = (q.siguiente || "").match(/(\d{4})-(\d\d)-(\d\d) (\d\d:\d\d)/);
    $("#eq-next").textContent = mm ? mm[3] + "-" + mm[2] + "-" + mm[1] + " a las " + mm[4] : (q.temporizador_activo ? "—" : "el temporizador está apagado"); $("#eq-last").textContent = q.ultimo_informe ? new Date(q.ultimo_informe * 1000).toLocaleString("es-CL") : "todavía ninguno";
    const e = $("#eq-st"); e.textContent = q.temporizador_activo ? "Programado" : "Apagado"; e.className = "badge sev-" + (q.temporizador_activo ? "low" : "medium");
  }
  document.querySelectorAll("[data-preset]").forEach((bt) => bt.addEventListener("click", () => { const p = PRESETS[bt.dataset.preset]; $("#co-host").value = p[0]; $("#co-port").value = p[1]; $("#co-sec").value = p[2]; $("#co-help").textContent = p[3]; $("#co-host").focus(); }));
  $("#co-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const clave = $("#co-pass").value;
    await runAction("smtp_guardar", { host: $("#co-host").value.trim(), puerto: $("#co-port").value, seguridad: $("#co-sec").value, usuario: $("#co-user").value.trim(), de: $("#co-from").value.trim(), para: $("#co-to").value.trim(), clave }, e.submitter);
    $("#co-pass").value = ""; loadCorreo();
  });
  $("#co-test").addEventListener("click", (e) => runAction("smtp_probar", {}, e.currentTarget));
  $("#co-del").addEventListener("click", async (e) => { if (confirm("¿Quitar el correo de Sentinel? Se borra la contraseña guardada y dejará de enviar alertas e informes por email.")) { await runAction("smtp_quitar", {}, e.currentTarget); loadCorreo(); } });
  $("#eq-form").addEventListener("submit", async (e) => { e.preventDefault(); await runAction("equipo_horario", { horas: $("#eq-horas").value }, e.submitter); loadCorreo(); });
  $("#eq-mail").addEventListener("change", async (e) => { const r = await runAction("ajustes", { pares: { "equipo.enviar_correo": e.target.checked ? "yes" : "no" } }); if (!r || !r.ok) e.target.checked = !e.target.checked; });
  $("#eq-now").addEventListener("click", (e) => { toast("Generando el informe: puede tardar un par de minutos…"); runAction("equipo_enviar", {}, e.currentTarget); });

  async function loadSettings() {
    const s = await api("/api/settings"), v = s.values;
    $("#st-desk").value = v["general.enable_desktop"] === "no" ? "no" : "yes"; $("#st-min").value = v["general.notify_min"]; $("#st-style").value = v["general.notify_style"] || "corner";
    $("#st-secs").value = v["general.notify_seconds"]; $("#st-secs-c").value = v["general.notify_seconds_critical"]; $("#st-popup").value = v["general.popup_min"]; $("#st-hb").value = v["alerts.heartbeat_url"] || ""; $("#st-qf").value = v["general.quiet_from"] || ""; $("#st-qt").value = v["general.quiet_to"] || ""; $("#st-ntfy").value = v["general.ntfy_url"] || ""; $("#st-mail").value = v["general.email_to"] || "";
    st.pinSet = !!s.pin.enabled; $("#pin-st").textContent = st.pinSet ? "activo" : "sin PIN"; $("#pin-st").className = "badge sev-" + (st.pinSet ? "low" : "medium");
    $("#pin-old-l").hidden = !st.pinSet; $("#pin-clear").hidden = !st.pinSet; $("#pin-save").textContent = st.pinSet ? "Cambiar PIN" : "Activar PIN";
    const lr = $("#st-learn"); if (lr) { lr.textContent = s.learning ? "activo hasta " + new Date(s.learning * 1000).toLocaleDateString("es-CL", { day: "2-digit", month: "short" }) : "apagado"; lr.className = "badge sev-" + (s.learning ? "medium" : "info"); $("#st-learn-btn").textContent = s.learning ? "Terminar aprendizaje" : "Aprender por 3 días"; $("#st-learn-btn").dataset.on = s.learning ? "1" : ""; }
    const on = s.honeypot.active;
    $("#st-hp").textContent = on ? "activos" : "apagados"; $("#st-hp").className = "badge sev-" + (on ? "high" : "low");
    $("#st-hp-ports").textContent = s.honeypot.ports.join(", "); $("#st-hp-btn").textContent = on ? "Apagar señuelos" : "Activar señuelos"; $("#st-hp-btn").dataset.on = on ? "1" : "";
    $("#st-note").textContent = s.toast_available ? "" : "Falta GTK para el aviso de esquina (paquete python3-gi): se usará la notificación del sistema.";
  }

  // ---------- Excepciones: modo trabajo, programas y carpetas de confianza, ruido e historial
  async function loadExcepciones() {
    const d = await api("/api/excepciones"), t = d.trabajo;
    const b = $("#ex-trab-st"); b.textContent = t.activo ? "activo hasta " + when(t.hasta) : "apagado"; b.className = "badge sev-" + (t.activo ? "medium" : "info");
    $("#ex-trab-btn").textContent = t.activo ? "Terminar ahora" : "Iniciar"; $("#ex-trab-btn").dataset.on = t.activo ? "1" : ""; $("#ex-horas").disabled = t.activo;
    $("#ex-prog").value = d.programas; $("#ex-dirp").value = d.carpetas_programas; $("#ex-dirt").value = d.carpetas_trabajo;
    const sel = $("#ex-rep"); if (![...sel.options].some((o) => o.value === d.repetir)) { const o = el("option", "", "Cada " + d.repetir + " h"); o.value = d.repetir; sel.appendChild(o); }
    sel.value = d.repetir; $("#ex-ofi").value = d.oficiales; $("#ex-auto").value = d.auto_disponible ? d.auto : "no"; $("#ex-auto").disabled = !d.auto_disponible; $("#ex-auto").title = d.auto_disponible ? "" : "En macOS todavía no hay actualización automática";
  }
  $("#ex-trab-btn").addEventListener("click", async (e) => { const btn = e.currentTarget, on = !!btn.dataset.on; await runAction(on ? "trabajo_terminar" : "trabajo_iniciar", on ? {} : { horas: $("#ex-horas").value }, btn); loadExcepciones(); });
  $("#ex-claude").addEventListener("click", async (e) => { await runAction("excepcion_claude", {}, e.currentTarget); loadExcepciones(); });
  $("#ex-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await runAction("ajustes", { pares: { "excepciones.programas": $("#ex-prog").value.trim(), "excepciones.carpetas_programas": $("#ex-dirp").value.trim(), "excepciones.carpetas_trabajo": $("#ex-dirt").value.trim() } }, e.submitter); loadExcepciones();
  });
  $("#ex-ruido").addEventListener("submit", async (e) => {
    e.preventDefault();
    await runAction("ajustes", { pares: { "ruido.repetir_cada_horas": $("#ex-rep").value, "ruido.aceptar_oficiales": $("#ex-ofi").value, "update.auto": $("#ex-auto").value } }, e.submitter); loadExcepciones();
  });
  $("#ex-borrar").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    if (!(await confirmDlg("Borrar todo el historial", "Se eliminan los eventos, los expedientes de atacantes y los informes. No se puede deshacer.", "Borrar"))) return;
    await runAction("historial_borrar", {}, btn);
  });

  // ---------- Privacidad de red: cambio de MAC e IP (apagado hasta que el usuario lo active)
  async function loadIdentidad() {
    const d = await api("/api/identidad");
    const badge = $("#id-st"); badge.textContent = d.activo ? "activado · cada " + d.cada_horas + " h" : "apagado"; badge.className = "badge sev-" + (d.activo ? "low" : "info");
    const sel = $("#id-horas"), h = String(d.cada_horas);
    if (![...sel.options].some((o) => o.value === h)) { const o = el("option", "", h + " horas"); o.value = h; sel.appendChild(o); }
    sel.value = h;
    $("#id-info").textContent = d.error ? d.error : "Ahora en " + d.interfaz + ": MAC " + d.mac + (d.aleatoria ? " (cambiada)" : " (la de fábrica)") + " · IP " + (d.ip || "sin dirección") + (d.metodo === "auto" ? "" : " (fija: no cambia)") + " · el nombre del equipo " + (d.envia_nombre ? "se envía a la red" : "no se envía") + ".";
    const otros = d.otros || [], warn = $("#id-warn");
    warn.hidden = !otros.length && d.cron_revisado !== false;
    warn.textContent = otros.length ? "⚠ Otros programas ya cambian la MAC o la IP. Para activar, retíralos desde la terminal con «sudo sentinel identidad retirar» (guarda una copia): " + otros.join(" · ") : "Al activar se revisan también las tareas programadas del administrador.";
    $("#id-btn").textContent = d.activo ? "Apagar" : "Activar"; $("#id-btn").dataset.on = d.activo ? "1" : "";
    $("#id-btn").disabled = !d.activo && (!!d.error || otros.length > 0);
    sel.disabled = !!d.activo; $("#id-now").disabled = !!d.error; $("#id-rest").hidden = !d.restaurable;
  }
  const CORTE = "La red se cortará unos segundos y se cerrarán las conexiones abiertas.";
  $("#id-btn").addEventListener("click", async (e) => {
    const btn = e.currentTarget, on = !!btn.dataset.on, horas = $("#id-horas").value;
    if (!on && !(await confirmDlg("Activar el cambio de MAC e IP", "Cada " + horas + " h tu equipo cambiará de MAC e IP. " + CORTE, "Activar"))) return;
    await runAction(on ? "identidad_desactivar" : "identidad_activar", on ? {} : { horas }, btn); loadIdentidad();
  });
  $("#id-now").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    if (!(await confirmDlg("Cambiar MAC e IP ahora", CORTE, "Cambiar"))) return;
    await runAction("identidad_rotar", {}, btn); loadIdentidad();
  });
  $("#id-rest").addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    if (!(await confirmDlg("Volver a la MAC de fábrica", "Se recuperan los ajustes originales de la conexión. " + CORTE, "Restaurar"))) return;
    await runAction("identidad_restaurar", {}, btn); loadIdentidad();
  });

  // ---------- Modo discreto: qué delata al equipo y las medidas que elija el usuario
  async function loadDiscrecion() {
    const d = await api("/api/discrecion"), hall = $("#dc-hall"), med = $("#dc-med"); clear(hall); clear(med);
    const puestas = d.medidas.filter((m) => m.aplicada).length;
    const badge = $("#dc-st"); badge.textContent = puestas ? puestas + " de " + d.medidas.length + " activas" : "apagado"; badge.className = "badge sev-" + (puestas ? "low" : "info");
    if (d.error) hall.appendChild(el("p", "hint", d.error));
    (d.hallazgos || []).forEach((h) => hall.appendChild(el("p", "hint", (h.estado === "expuesto" ? "✖ " : h.estado === "discreto" ? "✔ " : "? ") + h.titulo + ": " + h.detalle)));
    d.medidas.forEach((m) => {
      const l = el("label", "hint chk"), c = el("input"); c.type = "checkbox"; c.value = m.id; c.checked = true; c.disabled = (m.aplicada && !m.sin_efecto) || !!d.error;
      l.appendChild(c); l.appendChild(document.createTextNode(m.titulo + (m.sin_efecto ? " (sin efecto: actívala de nuevo)" : m.aplicada ? " (activa)" : ""))); med.appendChild(l);
    });
    $("#dc-on").disabled = !!d.error || (puestas === d.medidas.length && !d.medidas.some((m) => m.sin_efecto)); $("#dc-off").hidden = !puestas;
  }
  $("#dc-on").addEventListener("click", async (e) => {
    const btn = e.currentTarget, ids = [...document.querySelectorAll("#dc-med input:checked:not(:disabled)")].map((c) => c.value);
    if (!ids.length) { toast("Elige al menos una medida", true); return; }
    const aviso = (ids.includes("ping") ? "Sin respuesta a ping, tampoco responderá a tus otros equipos ni por la VPN. " : "") + (ids.includes("anuncios") ? "Puede dejar de encontrarse solo a impresoras y equipos «.local». " : "");
    if (!(await confirmDlg("Activar el modo discreto", aviso + "Se guarda lo que había y puedes deshacerlo.", "Activar"))) return;
    await runAction("discrecion_aplicar", { ids }, btn); loadDiscrecion();
  });
  $("#dc-off").addEventListener("click", async (e) => { await runAction("discrecion_revertir", {}, e.currentTarget); loadDiscrecion(); });

  // ---------- Postura
  async function loadAudit() {
    const a = await api("/api/audit");
    const sc = $("#score"); clear(sc);
    const s = svg("svg", {}); sc.appendChild(s);
    const v = a.score;
    ring(s, v == null ? 0 : v, v == null ? "var(--mu)" : v >= 80 ? "var(--ok)" : v >= 60 ? "var(--s-medium)" : "var(--s-high)");
    sc.appendChild(el("b", null, v == null ? "…" : String(v))); sc.appendChild(el("small", null, "de 100"));
    $("#score-p").textContent = a.running ? "Revisando el equipo… (puede tardar un minuto)" : a.checks.length + " revisiones · " + a.checks.filter((c) => c.status === "ok").length + " en orden";
    const f = $("#au-filter"); clear(f);
    [["todo", "Todo"], ["problemas", "Pendientes"]].forEach(([k, l]) => { const b = el("button", "chip", l, { "aria-pressed": String(st.auditFilter === k) }); b.addEventListener("click", () => { st.auditFilter = k; loadAudit(); }); f.appendChild(b); });
    const ul = $("#audit"); clear(ul);
    const order = { fallo: 0, aviso: 1, info: 2, ok: 3 };
    a.checks.slice().sort((x, y) => order[x.status] - order[y.status]).filter((c) => st.auditFilter === "todo" || c.status === "fallo" || c.status === "aviso").forEach((c) => {
      const li = el("li"); li.appendChild(el("div", "ic " + c.status, c.status === "ok" ? "✓" : c.status === "fallo" ? "!" : c.status === "aviso" ? "!" : "i"));
      const m = el("div"); m.appendChild(el("h4", null, c.title)); m.appendChild(el("p", null, c.detail));
      if (c.fix && (c.status === "fallo" || c.status === "aviso")) {
        const fx = el("div", "fix"); fx.appendChild(el("code", null, c.fix)); const cp = el("button", "btn sm", "Copiar");
        cp.addEventListener("click", () => { navigator.clipboard.writeText(c.fix).then(() => toast("Comando copiado")).catch(() => toast("No se pudo copiar", true)); });
        fx.appendChild(cp); m.appendChild(fx);
      }
      li.appendChild(m); li.appendChild(el("span", "badge sev-" + (c.status === "fallo" ? "critical" : c.status === "aviso" ? "medium" : c.status === "ok" ? "low" : "info"), c.status));
      ul.appendChild(li);
    });
    if (!ul.firstChild) ul.appendChild(el("li", "empty", a.running ? "Revisando…" : "Nada pendiente."));
    if (a.running) setTimeout(() => st.view === "postura" && loadAudit(), 3500);
  }


  // ---------- Atacantes
  const NIV = { bajo: ["🟢", "Poco peligroso", "low"], medio: ["🟡", "Para vigilar", "medium"], alto: ["🔴", "Peligroso", "critical"] };
  const KIND_ES = { ssh_clave: "Adivinar contraseñas", ssh_usuario_invalido: "Probar usuarios", ssh_llave: "Probar llaves", escaneo_puertos: "Revisar puertas", escaneo_syn: "Escaneo de puertos", escaneo_sigiloso: "Escaneo sigiloso", escaneo_udp: "Escaneo UDP", inundacion_syn: "Inundación de timbres", ping_masivo: "Ping masivo", senuelo: "Cayó en el señuelo", web_rce: "Comandos en el sitio web", web_sqli: "Inyección SQL", web_traversal: "Salir de la carpeta (../)", web_xss: "Scripts (XSS)", web_secretos: "Archivos secretos", web_escaner: "Escáner web", web_sondeo: "Buscar paneles de admin", web_login: "Fuerza bruta de login web", web_404: "Ráfaga de 404" };
  const flag = (cc) => (cc && cc.length === 2 && /^[A-Za-z]+$/.test(cc)) ? String.fromCodePoint(...cc.toUpperCase().split("").map((c) => 127397 + c.charCodeAt(0))) : "🌐";
  let attSel = null, attTimer = 0, glossCache = null;
  async function glossary() { if (!glossCache) glossCache = await api("/api/glossary"); return glossCache; }

  function nivelBadge(n) { const x = NIV[n] || NIV.medio; return el("span", "badge sev-" + x[2], x[0] + " " + x[1]); }
  async function loadAttackers() {
    const q = new URLSearchParams({ q: $("#att-q").value, estado: $("#att-estado").value });
    const r = await api("/api/attackers?" + q);
    const st = $("#att-stats"); clear(st);
    if (r.stats) [["IPs registradas", r.stats.ips], ["Intentos", r.stats.attempts], ["Bloqueadas ahora", r.stats.blocked], ["Paquetes sospechosos", r.stats.packets]].forEach(([l, v]) => { const c = el("div", "chip-stat"); c.appendChild(el("b", null, nf.format(v || 0))); c.appendChild(el("span", null, l)); st.appendChild(c); });
    const ul = $("#att-list"); clear(ul);
    $("#att-empty").hidden = r.items.length > 0;
    const nb = $("#nav-att"); const bl = r.items.filter((x) => x.estado === "bloqueada").length; nb.hidden = !bl; nb.textContent = bl;
    r.items.forEach((x) => {
      const li = el("li", "att" + (x.ip === attSel ? " sel" : ""), null, { tabindex: "0", role: "button" });
      li.appendChild(el("span", "att-flag", flag(x.codigo)));
      const m = el("div", "att-m"); m.appendChild(el("b", "mono", x.ip)); m.appendChild(el("small", null, x.lugar));
      m.appendChild(el("small", null, nf.format(x.intentos) + " intentos · " + ago(r.stats ? core_now() - x.ultima : 0)));
      li.appendChild(m);
      const rt = el("div", "att-r"); rt.appendChild(nivelBadge(x.nivel)); rt.appendChild(el("small", x.estado === "bloqueada" ? "bl" : "", x.estado === "bloqueada" ? "bloqueada" : x.estado));
      li.appendChild(rt);
      const open = () => { attSel = x.ip; loadAttackers(); showAttacker(x.ip); };
      li.addEventListener("click", open); li.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      ul.appendChild(li);
    });
    if (attSel) showAttacker(attSel, true);
  }
  const core_now = () => Date.now() / 1000;

  function infoBox(items) {
    const box = el("div", "info");
    items.forEach(([k, v]) => { const r = el("p"); r.appendChild(el("b", null, k.endsWith("?") ? k + " " : k + ": ")); r.appendChild(document.createTextNode(v)); box.appendChild(r); });
    return box;
  }
  async function showAttacker(ip, silent) {
    const r = await api("/api/attacker?ip=" + encodeURIComponent(ip)).catch(() => null);
    const box = $("#att-det");
    if (!r || r.error) { if (!silent) { clear(box); box.appendChild(el("p", "empty", "Sin expediente para esa IP.")); } return; }
    const d = r.dossier, e = r.explicacion, g = d.ip;
    clear(box);
    const head = el("div", "det-h");
    head.appendChild(el("span", "det-flag", flag(g.country_code)));
    const t = el("div", "det-t"); t.appendChild(el("h2", "mono", g.ip)); t.appendChild(el("p", null, e.donde)); head.appendChild(t);
    const sc = el("div", "det-score"); const sv = svg("svg", {}); ring(sv, e.puntaje, e.nivel === "alto" ? "var(--s-critical)" : e.nivel === "medio" ? "var(--s-medium)" : "var(--ok)"); sc.appendChild(sv); sc.appendChild(el("b", null, String(e.puntaje))); head.appendChild(sc);
    box.appendChild(head);
    const acts = el("div", "det-a"); acts.appendChild(nivelBadge(e.nivel));
    const blocked = d.bans.some((b) => !b.released_at && b.until > core_now());
    if (blocked) { const b = el("button", "btn sm", "Liberar esta IP"); b.addEventListener("click", async () => { if (await confirmDlg("Liberar IP", "¿Quitar el bloqueo a " + g.ip + "? Podrá volver a conectarse. Pedirá tu clave de administrador.", "Liberar")) runAction("unban", { ip: g.ip }, b).then(() => setTimeout(() => showAttacker(g.ip), 800)); }); acts.appendChild(b); }
    else { const b = el("button", "btn sm primary", "Bloquear 24 horas"); b.addEventListener("click", async () => { if (await confirmDlg("Bloquear IP", "¿Bloquear " + g.ip + " durante 24 horas? Pedirá tu clave de administrador.", "Bloquear")) runAction("ban", { ip: g.ip, horas: 24, motivo: "bloqueo manual desde el panel" }, b).then(() => setTimeout(() => showAttacker(g.ip), 800)); }); acts.appendChild(b); }
    const cp = el("button", "btn sm", "Copiar IP"); cp.addEventListener("click", () => navigator.clipboard.writeText(g.ip).then(() => toast("IP copiada")).catch(() => toast("No se pudo copiar", true))); acts.appendChild(cp);
    box.appendChild(acts);
    e.bloques.forEach((b) => {
      const sec = el("section", "blk"); sec.appendChild(el("h3", null, b.titulo));
      if (b.texto) sec.appendChild(el("p", null, b.texto));
      (b.items || []).forEach((i) => {
        const c = el("div", "kid"); const h = el("div", "kid-h"); h.appendChild(el("b", null, i.nombre)); h.appendChild(el("em", null, "×" + nf.format(i.veces))); h.appendChild(nivelBadge(i.nivel)); c.appendChild(h);
        c.appendChild(infoBox([["Qué es", i.nino], ["Para qué sirve", i.sirve], ["¿Es peligroso?", i.peligro]] ));
        if (i.puertos && i.puertos.length) c.appendChild(el("small", "mu", "Puertas: " + i.puertos.join(", ")));
        sec.appendChild(c);
      });
      box.appendChild(sec);
    });
    const rec = el("section", "blk rec"); rec.appendChild(el("h3", null, "¿Qué puedes hacer?")); const ul = el("ul"); e.recomendaciones.forEach((x) => ul.appendChild(el("li", null, x))); rec.appendChild(ul); box.appendChild(rec);
    const det = el("details", "tech"); det.appendChild(el("summary", null, "Ver los datos técnicos (para quien sabe del tema)"));
    const tl = el("table", "tbl"); const th = el("thead"); const tr = el("tr"); ["Hora", "Tipo", "Usuario", "Puerto", "Veces", "Detalle"].forEach((x) => tr.appendChild(el("th", null, x))); th.appendChild(tr); tl.appendChild(th);
    const tb = el("tbody"); d.timeline.forEach((x) => { const r2 = el("tr"); [when(x.ts), KIND_ES[x.kind] || x.kind, x.user || "—", x.port ? x.port + "/" + (x.proto || "tcp") : "—", x.n, x.detail || ""].forEach((v, i) => r2.appendChild(el("td", i === 5 ? "msg" : i === 0 ? "mono" : "", String(v)))); tb.appendChild(r2); }); tl.appendChild(tb);
    det.appendChild(el("h4", null, "Línea de tiempo")); det.appendChild(tl);
    if (d.bans.length) { det.appendChild(el("h4", null, "Historial de bloqueos")); const bt = el("table", "tbl"); const bh = el("thead"); const br = el("tr"); ["Desde", "Hasta", "Liberada", "Por", "Motivo", "Motor"].forEach((x) => br.appendChild(el("th", null, x))); bh.appendChild(br); bt.appendChild(bh); const bb = el("tbody"); d.bans.forEach((x) => { const r3 = el("tr"); [when(x.ts), when(x.until), x.released_at ? when(x.released_at) : "—", x.released_by || (x.manual ? "manual" : "automático"), x.reason || "", x.backend || ""].forEach((v) => r3.appendChild(el("td", null, v))); bb.appendChild(r3); }); bt.appendChild(bb); det.appendChild(bt); }
    box.appendChild(det);
  }

  // ---------- Paquetes
  async function loadPackets() {
    const gl = await glossary();
    const cards = $("#pk-cards"); if (!cards.firstChild) {
      Object.keys(gl.paquetes).filter((k) => k !== "otro").forEach((k) => { const t = gl.paquetes[k]; const c = el("div", "kid"); const h = el("div", "kid-h"); h.appendChild(el("b", null, t.nombre)); h.appendChild(nivelBadge(t.nivel)); c.appendChild(h); c.appendChild(infoBox([["Qué es", t.nino], ["Para qué sirve", t.sirve], ["¿Es peligroso?", t.peligro]])); cards.appendChild(c); });
      const tp = $("#pk-tipos"); Object.keys(gl.tipos).forEach((k) => { const t = gl.tipos[k]; const c = el("div", "kid"); const h = el("div", "kid-h"); h.appendChild(el("b", null, t.nombre)); h.appendChild(nivelBadge(t.nivel)); c.appendChild(h); c.appendChild(infoBox([["Qué es", t.nino], ["Para qué sirve", t.sirve], ["¿Es peligroso?", t.peligro]])); tp.appendChild(c); });
      const dl = $("#gloss"); gl.glosario.forEach(([k, v]) => { dl.appendChild(el("dt", null, k)); dl.appendChild(el("dd", null, v)); });
    }
    const r = await api("/api/packets");
    const lv = $("#pk-live"); lv.classList.toggle("off", !r.captura_viva);
    const cp = r.captura || {}, nd = cp.detectados || 0;
    $("#pk-live-t").textContent = r.captura_viva ? "Capturando ahora · " + nf.format(cp.vistos || 0) + " paquetes vistos · " + nf.format(nd) + " escaneo(s) detectado(s)" + (nd ? "" : " (sin novedades: es lo normal)")
      : cp.ts ? "Sin señal de la captura " + ago(Date.now() / 1000 - cp.ts) + " (¿el monitor está detenido?)" : "Captura apagada (se usan los registros del cortafuegos)";
    const body = $("#pk-body"); clear(body); $("#pk-empty").hidden = r.recientes.length > 0;
    r.recientes.forEach((p) => { const tr = el("tr"); tr.appendChild(el("td", "mono", hhmmss(p.ts))); tr.appendChild(el("td", "mono", p.ip)); tr.appendChild(el("td", null, p.dport ? String(p.dport) : "—"));
      const td = el("td"); td.appendChild(nivelBadge(p.info.nivel)); td.appendChild(document.createTextNode(" " + p.info.nombre)); td.setAttribute("title", p.info.nino); tr.appendChild(td); body.appendChild(tr); });
  }


  // ---------- Actualizaciones
  let upd = null;
  const dismissed = () => { try { return localStorage.getItem("sentinel-upd-later"); } catch (e) { return null; } };
  async function loadUpdate(force) {
    try { upd = force ? await api("/api/update/refresh", {}) : await api("/api/update"); } catch (e) { return; }
    $("#upd-ver").textContent = "v" + upd.current;
    const ul = upd.ultimo_intento;
    $("#upd-last").hidden = !ul; $("#upd-last").textContent = ul ? "Último intento de actualizar: " + ul.resumen : ""; $("#upd-last").className = ul && !ul.ok ? "upd-bad" : "";
    const show = upd.available && dismissed() !== upd.latest;
    $("#upd").hidden = !show;
    if (!show) return;
    $("#upd-t").textContent = "Hay una versión nueva de Sentinel: " + upd.latest;
    $("#upd-s").textContent = "Tienes la " + upd.current + ". Se descarga de GitHub, se verifica su huella y se instala; los servicios se reinician solos. Te pedirá tu clave de administrador.";
    $("#upd-n").hidden = !upd.notes; $("#upd-pre").textContent = upd.notes || "";
  }
  async function doUpdate() {
    if (!(await confirmDlg("Actualizar Sentinel", "Se instalará la versión " + upd.latest + ". Se verifica la huella del archivo antes de instalar y el panel se reiniciará. ¿Continuar?", "Actualizar"))) return;
    const r = await runAction("update", null, $("#upd-go"));
    if (!r || !r.ok) return;
    const bz = $("#busy"); bz.hidden = false; $("#busy-t").textContent = "Reiniciando con la versión " + upd.latest + "…";
    const t0 = Date.now();
    const poll = setInterval(async () => {
      try { const o = await (await fetch("/api/overview")).json(); if (o.version === upd.latest) { clearInterval(poll); location.reload(); } } catch (e) { /* el panel se está reiniciando */ }
      if (Date.now() - t0 > 90000) { clearInterval(poll); bz.hidden = true; toast("Se instaló, pero el panel no volvió solo: ciérralo y ábrelo de nuevo.", true); }
    }, 2000);
  }
  $("#upd-go").addEventListener("click", doUpdate);
  $("#upd-later").addEventListener("click", () => { try { localStorage.setItem("sentinel-upd-later", upd.latest); } catch (e) { /* sin almacenamiento */ } $("#upd").hidden = true; });
  $("#upd-check").addEventListener("click", async () => {
    toast("Buscando actualizaciones…"); try { localStorage.removeItem("sentinel-upd-later"); } catch (e) { /* sin almacenamiento */ }
    await loadUpdate(true); await new Promise((r) => setTimeout(r, 2500)); await loadUpdate(false);
    if (!upd.available) toast(upd.error && !upd.checking ? "No se pudo buscar: " + (upd.error === "sin_publicaciones" ? "todavía no hay versiones publicadas" : upd.error === "sin_conexion" ? "sin conexión con GitHub" : upd.error) : "Estás al día: versión " + upd.current);
  });

  // ---------- ciclo
  // ---------- Firewall (módulo aparte de la detección)
  let fwDeadline = 0;
  setInterval(() => { const b = $("#fw-pending"); if (!fwDeadline || b.hidden) return; const s = Math.round(fwDeadline - Date.now() / 1000); $("#fw-count").textContent = s > 0 ? s + " s" : "revirtiendo…"; if (s < -3) loadFirewall(); }, 1000);
  async function loadFirewall() {
    const f = await api("/api/firewall");
    fwDeadline = f && f.pending ? f.pending.deadline : 0; $("#fw-pending").hidden = !fwDeadline;
    const ok = f && f.ok;
    const age = ok ? Math.max(0, Date.now() / 1000 - Date.parse(f.time) / 1000) : null;
    document.querySelectorAll(".fw-age").forEach((e) => { e.textContent = age == null ? "" : "Información " + ago(age); e.classList.toggle("old", age != null && age > 180); });
    $("#fw-be").textContent = ok ? f.backend : "sin datos"; $("#fw-be").className = "badge sev-" + (ok ? "low" : "medium");
    const ul = $("#fw-plan"); clear(ul);
    const row = (ic, t, d, cls) => { const li = el("li"); li.appendChild(el("div", "ic " + cls, ic)); const m = el("div"); m.appendChild(el("h4", null, t)); if (d) m.appendChild(el("p", null, d)); li.appendChild(m); li.appendChild(el("span")); ul.appendChild(li); };
    if (!ok) {
      $("#fw-sum").textContent = (f && f.error) ? "No pude leer el firewall: " + f.error : "Aún no hay datos: el monitor guarda una foto del firewall cada 5 minutos. Pulsa «Actualizar».";
      $("#fw-apply").disabled = true; $("#nav-fw").hidden = true; clear($("#fw-listen")); clear($("#fw-rules")); return;
    }
    const p = f.plan, n = p.remove.length + p.missing.length + (p.missing_from || []).length;
    $("#fw-sum").textContent = "Quedarán abiertos desde afuera: " + (p.keep_ports.join(", ") || "ninguno") + (f.ssh.ports.length ? " · SSH de este equipo: " + f.ssh.ports.join(", ") : " · este equipo no sirve SSH (tus despliegues por SSH hacia otros servidores no se tocan)") + " · foto de " + when(Date.parse(f.time) / 1000);
    p.remove.forEach((r) => row("−", "Se cerrará: " + r.label, r.comment || "Permite entrar a cualquiera", "aviso"));
    p.missing.forEach((m) => row("+", "Se abrirá el puerto " + m, "Lo pediste en los ajustes (o es el SSH de este equipo)", "info"));
    (p.missing_from || []).forEach(([po, src]) => row("+", "Se abrirá el puerto " + po + " solo desde " + src, "Limitado a ese origen", "info"));
    p.review.forEach((r) => row("?", "Revisar a mano: " + r.label, (/^anywhere/i.test(r.from) ? "Sigue abierta a cualquiera" : "Permite a un equipo concreto (" + r.from + ")") + ": no se toca sola", "info"));
    if (f.ssh.sessions.length) row("✓", "Sesiones SSH abiertas ahora", f.ssh.sessions.join(", ") + " (la conexión abierta sigue; una nueva solo entra desde donde el plan lo permita)", "ok");
    if (!n && !p.review.length) row("✓", "El firewall ya está como lo pediste", "", "ok");
    if (!f.safe) row("!", "El tráfico saliente no está permitido", "No se aplica nada para no cortar tus conexiones SSH de despliegue", "fallo");
    $("#fw-apply").disabled = !n && !f.needs_harden || !f.safe;
    $("#fw-note").textContent = f.needs_harden ? "iptables acepta todo por defecto: al aplicar se pondrá la política de entrada en DROP (dejando pasar lo local y lo ya iniciado)." : "Antes de aplicar se guarda una copia de las reglas.";
    const nb = $("#nav-fw"); nb.hidden = !n; nb.textContent = String(n);
    const lb = $("#fw-listen"); clear(lb);
    const ST = { docker: ["critical", "Sí, salta el firewall (Docker)"], abierto: ["medium", "Sí, abierto"], bloqueado: ["low", "No, bloqueado"], privada: ["info", "Solo red privada"] };
    f.listening.filter((l) => !l.local).forEach((l) => {
      const tr = el("tr"); tr.appendChild(el("td", null, l.proto + "/" + l.port));
      const pr = el("td", null, l.proc || "—"); pr.appendChild(el("div", "hint", l.addr)); tr.appendChild(pr);
      const t = el("td"); const s = ST[l.status] || ["info", l.status]; t.appendChild(el("span", "badge sev-" + s[0], s[1])); if (l.advice) t.appendChild(el("div", "hint", l.advice)); tr.appendChild(t); lb.appendChild(tr);
    });
    if (!lb.firstChild) lb.appendChild(el("tr")).appendChild(el("td", "empty", "Nada escucha hacia afuera."));
    const ru = $("#fw-rules"); clear(ru);
    f.rules.forEach((r) => { const li = el("li"); li.appendChild(el("div", "ic " + (r.action === "ALLOW" ? "ok" : "info"), r.action === "ALLOW" ? "✓" : "×")); const m = el("div"); m.appendChild(el("h4", null, r.label)); m.appendChild(el("p", null, r.action + " desde " + r.from + (r.comment ? " · " + r.comment : ""))); li.appendChild(m); li.appendChild(el("span")); ru.appendChild(li); });
    if (!ru.firstChild) ru.appendChild(el("li", "empty", "Sin reglas de entrada."));
    if (document.activeElement && !["fw-tcp", "fw-udp", "fw-ssh", "fw-backend", "fw-profile", "fw-restrict", "fw-sshlimit"].includes(document.activeElement.id)) {
      $("#fw-tcp").value = f.conf.allow_tcp.join(","); $("#fw-udp").value = f.conf.allow_udp.join(","); $("#fw-ssh").value = f.conf.keep_ssh ? "yes" : "no"; $("#fw-backend").value = f.conf.backend; $("#fw-profile").value = f.conf.profile || "custom"; $("#fw-sshlimit").value = f.conf.ssh_limit ? "yes" : "no"; $("#fw-restrict").value = Object.entries(f.conf.restrict || {}).map(([p, s]) => p + "=" + s.join("|")).join(", ");
    }
  }

  async function refresh() {
    try { render(await api("/api/overview")); } catch (e) { $("#mini").className = "mini bad"; $("#mini-t").textContent = "Sin conexión con el panel"; $("#live").classList.add("off"); }
  }
  document.querySelectorAll(".nav").forEach((b) => b.addEventListener("click", () => go(b.dataset.view)));
  // ---------- Inicio: las cifras y gráficos quedan plegados hasta pedirlos
  function verDetalles(abrir) { $("#det").hidden = !abrir; $("#det-btn").textContent = abrir ? "Ocultar detalles" : "Ver detalles"; $("#det-btn").setAttribute("aria-expanded", String(abrir)); }
  $("#det-btn").addEventListener("click", () => { const abrir = $("#det").hidden; verDetalles(abrir); try { localStorage.setItem("sentinel-det", abrir ? "1" : "0"); } catch (e) { /* sin almacenamiento */ } });
  try { if (localStorage.getItem("sentinel-det") === "1") verDetalles(true); } catch (e) { /* idem */ }
  $("#tile-upd").addEventListener("click", () => $("#upd-check").click());
  document.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click", () => go(b.dataset.goto)));
  document.querySelectorAll("[data-action]").forEach((b) => b.addEventListener("click", () => runAction(b.dataset.action, null, b)));
  document.querySelectorAll(".fw-reload").forEach((b) => b.addEventListener("click", async () => { b.disabled = true; try { await loadFirewall(); toast("Información recargada"); } finally { b.disabled = false; } }));
  $("#fw-confirm").addEventListener("click", async (e) => { await runAction("fw_confirmar", null, e.currentTarget); fwDeadline = 0; loadFirewall(); });
  $("#fw-revert").addEventListener("click", async (e) => { await runAction("fw_revertir", null, e.currentTarget); fwDeadline = 0; loadFirewall(); });
  $("#fw-apply").addEventListener("click", async (e) => {
    if (!(await confirmDlg("Aplicar el plan del firewall", "Se cerrarán los puertos indicados y quedará abierto solo lo que elegiste. Se aplica A PRUEBA: tendrás 90 segundos para confirmar; si no confirmas, vuelve solo a como estaba. Tu conexión SSH actual sigue, pero una nueva solo entrará desde los orígenes que permita el plan.", "Aplicar"))) return;
    const f = await api("/api/firewall"); await runAction("fw_aplicar", { endurecer: !!(f && f.needs_harden) }, e.currentTarget); loadFirewall();
  });
  $("#fw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pares = {}; for (const [k, id] of [["profile", "fw-profile"], ["allow_tcp", "fw-tcp"], ["allow_udp", "fw-udp"], ["restrict", "fw-restrict"], ["keep_ssh", "fw-ssh"], ["ssh_limit", "fw-sshlimit"], ["backend", "fw-backend"]]) pares[k] = $("#" + id).value.trim();
    const r = await runAction("fw_config_varios", { pares }); if (!r || !r.ok) return;
    toast("Ajustes guardados. El plan de Puertos ya está actualizado."); loadFirewall();
  });
  $("#f-mod").addEventListener("change", renderEvents);
  $("#f-res").addEventListener("change", renderEvents);
  $("#st-hp-btn").addEventListener("click", async (e) => {
    const on = !e.currentTarget.dataset.on;
    if (on && !(await confirmDlg("Activar los señuelos", "Se abrirán puertos falsos en este equipo (el firewall los mantiene cerrados hacia afuera). ¿Seguro?", "Activar"))) return;
    await runAction("senuelos", { on }, e.currentTarget); loadSettings();
  });
  $("#st-learn-btn").addEventListener("click", async (e) => { const r = await runAction("aprender", { dias: e.currentTarget.dataset.on ? 0 : 3 }, e.currentTarget); if (r && r.ok) loadSettings(); });
  $("#pin-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if ($("#pin-new").value !== $("#pin-new2").value) { toast("Los PIN nuevos no coinciden", true); return; }
    const r = await runAction("pin_establecer", { pin: $("#pin-old").value, nuevo: $("#pin-new").value });
    if (r && r.ok) { $("#pin-form").reset(); pinCache = { v: "", until: 0 }; loadSettings(); }
  });
  $("#pin-clear").addEventListener("click", async (e) => {
    if (!(await confirmDlg("Quitar el PIN", "Sentinel dejará de pedir PIN para detenerlo o cambiar su configuración.", "Quitar"))) return;
    const p = await askPin(); if (p == null) return;
    const r = await runAction("pin_quitar", { pin: p }, e.currentTarget); if (r && r.ok) { pinCache = { v: "", until: 0 }; loadSettings(); }
  });
  $("#st-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const r = await runAction("ajustes", { pares: { "general.enable_desktop": $("#st-desk").value, "general.notify_min": $("#st-min").value, "general.notify_style": $("#st-style").value, "general.notify_seconds": $("#st-secs").value, "general.notify_seconds_critical": $("#st-secs-c").value, "general.popup_min": $("#st-popup").value, "alerts.heartbeat_url": $("#st-hb").value.trim(), "general.quiet_from": $("#st-qf").value, "general.quiet_to": $("#st-qt").value, "general.ntfy_url": $("#st-ntfy").value.trim(), "general.email_to": $("#st-mail").value.trim() } });
    if (r && r.ok) loadSettings();
  });
  $("#f-hours").addEventListener("change", loadEvents);
  $("#att-q").addEventListener("input", () => { clearTimeout(attTimer); attTimer = setTimeout(loadAttackers, 300); });
  $("#att-estado").addEventListener("change", loadAttackers);
  $("#f-q").addEventListener("input", () => { clearTimeout(evTimer); evTimer = setTimeout(loadEvents, 300); });
  $("#re-audit").addEventListener("click", async () => { await api("/api/audit/refresh", {}); loadAudit(); });
  $("#allow-form").addEventListener("submit", async (e) => { e.preventDefault(); const r = await runAction("allow", { tipo: $("#al-tipo").value, valor: $("#al-valor").value.trim() }); if (r && r.ok) $("#al-valor").value = ""; });
  $("#theme").addEventListener("click", () => { const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark"; document.documentElement.dataset.theme = t; try { localStorage.setItem("sentinel-theme", t); } catch (e) { /* sin almacenamiento */ } });
  try { const t = localStorage.getItem("sentinel-theme"); if (t) document.documentElement.dataset.theme = t; else if (matchMedia("(prefers-color-scheme: light)").matches) document.documentElement.dataset.theme = "light"; } catch (e) { /* sin almacenamiento */ }
  chips();
  go(location.hash.slice(1) || "resumen");
  refresh();
  api("/api/settings").then((s) => { st.pinSet = !!s.pin.enabled; }).catch(() => {});
  loadUpdate(false); setTimeout(() => loadUpdate(false), 4000); setInterval(() => loadUpdate(false), 600000);
  setInterval(() => { if (!document.hidden) { refresh(); if (st.view === "eventos" && !$("#f-q").value) loadEvents(); if (st.view === "atacantes" && !$("#att-q").value) loadAttackers(); if (st.view === "paquetes") loadPackets(); } }, 3000);
  setInterval(() => { if (!document.hidden && st.view.startsWith("fw-")) loadFirewall(); }, 5000);
  setInterval(() => ($("#clock").textContent = new Date().toLocaleTimeString("es-CL", { hour: "2-digit", minute: "2-digit", hour12: false })), 15000);
})();
