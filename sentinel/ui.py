"""Panel gráfico de Sentinel: aplicación web local (solo 127.0.0.1) con llave de acceso. Sin internet ni dependencias externas.

Seguridad: escucha solo en loopback; exige una cookie (SameSite=Strict) que solo vale para el panel que está corriendo; la llave del usuario nunca se
pasa al navegador (va un permiso de un solo uso) ni a un puerto que no demuestre ser su panel; valida Host y Origin (anti DNS-rebinding y CSRF); CSP estricta;
los textos de los eventos (que pueden venir de un atacante) se muestran siempre como texto, nunca como HTML. Las acciones son una lista cerrada
y las que necesitan permisos de administrador pasan por pkexec (la ventana de clave del sistema)."""
from __future__ import annotations

import collections
import glob
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import socketserver
import subprocess
import threading
import time
import urllib.parse
import webbrowser

from . import pin, trabajo
from . import plataforma, servicio
from . import audit, core, endurecer, equipo, explain, geoip, ia, incidents, requisitos, update

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}
UNITS = ("sentinel-monitor", "sentinel-honeypot", "sentinel-scan.timer", "sentinel-report.timer", "sentinel-equipo.timer", "sentinel-update.timer")
DEFAULT_PORT = 8737


def token_path() -> str:
    return os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "sentinel", "ui_token")


def load_token() -> str:
    p = token_path()
    try:
        t = open(p, encoding="utf-8").read().strip()
        if len(t) >= 32:
            return t
    except OSError:
        pass
    os.makedirs(os.path.dirname(p), mode=0o700, exist_ok=True)
    t = secrets.token_urlsafe(32)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(t)
    return t


PERMISO_SEGUNDOS = 120
SESION_ENV = "SENTINEL_UI_SESION"          # solo para que el reinicio tras actualizar no cierre la ventana abierta


def _firmar(token: str, texto: str) -> str:
    return hmac.new(token.encode(), texto.encode(), hashlib.sha256).hexdigest()


def enlace(port: int, token: str) -> str:
    """La dirección que se le pasa al navegador. Lleva un permiso de un solo uso que caduca: lo que se pasa a un programa lo ve cualquier usuario del equipo."""
    vence, azar = int(time.time()) + PERMISO_SEGUNDOS, secrets.token_hex(16)
    return f"http://127.0.0.1:{port}/?b={vence}.{azar}.{_firmar(token, f'permiso:{port}:{vence}:{azar}')}"


def es_mi_panel(port: int, token: str) -> bool:
    """¿Quien escucha en ese puerto conoce la llave de este usuario? Se le pide demostrarlo sin enviársela."""
    azar = secrets.token_hex(16)
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        c.request("GET", f"/saludo?n={azar}", headers={"Host": f"127.0.0.1:{port}"})
        r = c.getresponse()
        return r.status == 200 and hmac.compare_digest(r.read(200), _firmar(token, f"saludo:{port}:{azar}").encode())
    except (OSError, http.client.HTTPException):
        return False
    finally:
        c.close()


class Data:
    """Reúne los datos que muestra el panel (todo de solo lectura) y guarda en caché lo que tarda."""

    def __init__(self, cfg=None):
        self.cfg = cfg or core.load_config()
        self._audit: dict | None = None
        self._audit_at = 0.0
        self._audit_running = False
        self._svc: tuple[float, dict] = (0, {})
        self.lock = threading.Lock()
        self._upd_running = False

    def services(self) -> dict:
        if time.time() - self._svc[0] < 4:
            return self._svc[1]
        res = {}
        for u in UNITS:
            if plataforma.ES_MAC and u == "sentinel-honeypot" and not os.path.exists(servicio.ruta("honeypot")):
                continue                               # señuelos sin activar
            res[u] = servicio.estado(u) or "desconocido"
        self._svc = (time.time(), res)
        return res

    def settings(self) -> dict:
        cfg = core.load_config()
        vals = {f"{s}.{k}": cfg.get(s, k, fallback="") for (s, k) in core.EDITABLE}
        from . import toast
        on = servicio.estado("sentinel-honeypot") == "active"
        st = core.read_json(os.path.join(core.state_dir(), "pin_state.json"), {}) or {}
        from . import hostcheck
        return {"learning": int(hostcheck.learning_until()), "values": vals, "pin": {"enabled": bool(st.get("enabled")), "locked": pin.locked_for()}, "honeypot": {"active": on, "ports": core.csv(cfg.get("honeypot", "ports", fallback=""))}, "toast_available": toast.available()}

    def audit(self, force: bool = False) -> dict:
        with self.lock:
            stale = time.time() - self._audit_at > 900
            if (force or stale or self._audit is None) and not self._audit_running:
                self._audit_running = True
                threading.Thread(target=self._run_audit, daemon=True).start()
            return {**(self._audit or {"score": None, "checks": []}), "running": self._audit_running, "at": self._audit_at}

    def _run_audit(self) -> None:
        try:
            r = audit.run_audit(self.cfg)
            with self.lock:
                self._audit, self._audit_at = r, time.time()
        finally:
            self._audit_running = False

    def overview(self) -> dict:
        now = core.now()
        done = core.resolved_ids()
        ev7 = [e for e in core.read_events(now - 7 * 86400) if core.event_id(e) not in done]       # lo resuelto ya no cuenta
        ev24 = [e for e in ev7 if e["epoch"] >= now - 86400]
        count = lambda lst: {s: sum(1 for e in lst if e["sev"] == s) for s in core.SEV}
        h0 = int(now // 3600) * 3600
        hours = [{"t": h0 - (23 - i) * 3600, "c": {s: 0 for s in core.SEV}} for i in range(24)]
        for e in ev24:
            i = 23 - int((h0 - int(e["epoch"] // 3600) * 3600) // 3600)
            if 0 <= i < 24:
                hours[i]["c"][e["sev"]] += 1
        d0 = int(now // 86400) * 86400                       # 7 días (UTC) para las mini-gráficas de las tarjetas
        days = [{"t": d0 - (6 - i) * 86400, "c": {s: 0 for s in core.SEV}} for i in range(7)]
        for e in ev7:
            i = 6 - int((d0 - int(e["epoch"] // 86400) * 86400) // 86400)
            if 0 <= i < 7:
                days[i]["c"][e["sev"]] += 1
        modules = collections.Counter(e["source"] for e in ev24 if core.SEV[e["sev"]] >= 1)
        ips = collections.Counter(e["data"].get("ip") for e in ev7 if (e.get("data") or {}).get("ip") and core.SEV[e["sev"]] >= 2)
        bans = core.read_json(os.path.join(core.state_dir(), "bans.json"), {}) or {}
        active = {ip: b for ip, b in bans.items() if b["until"] > now}
        svc = self.services()
        hb = core.read_json(os.path.join(core.state_dir(), "heartbeat.json"))
        age = int(now - hb["epoch"]) if hb else None
        meta = core.read_json(os.path.join(core.state_dir(), "fim_meta.json"))
        c24 = count(ev24)
        alive = svc.get("sentinel-monitor") == "active" and age is not None and age < 120
        if c24["critical"]:
            level, why = "peligro", f"{c24['critical']} evento(s) crítico(s) en las últimas 24 horas"
        elif c24["high"] or not alive:
            level, why = "atencion", (f"{c24['high']} evento(s) de gravedad alta en las últimas 24 horas" if c24["high"] else "El monitor de Sentinel no está respondiendo")
        elif c24["medium"]:
            level, why = "revision", f"{c24['medium']} evento(s) para revisar en las últimas 24 horas"
        else:
            level, why = "protegido", "Sin eventos graves en las últimas 24 horas"
        return {"version": core.VERSION, "now": now, "level": level, "why": why, "alive": alive, "heartbeat_age": age, "services": svc,
                "baseline": meta, "counts24": c24, "counts7": count(ev7), "hours": hours, "days": days, "modules": [{"name": k, "n": n} for k, n in modules.most_common(8)], "top_ips": [{"ip": ip, "n": n, "banned": ip in active} for ip, n in ips.most_common(8)],
                "bans": [{"ip": ip, "reason": b["reason"], "backend": b["backend"], "left": int(b["until"] - now)} for ip, b in sorted(active.items(), key=lambda kv: kv[1]["until"])],
                "events": ev7[-60:][::-1], "root": core.is_root(), "installed": sentinel_bin() is not None}

    def _store(self):
        try:
            return incidents.Store(readonly=True)
        except Exception:
            return None

    def attackers(self, q: str = "", status: str = "") -> dict:
        st = self._store()
        if not st:
            return {"items": [], "stats": None}
        try:
            kinds = st.kinds_by_ip()
            items = []
            for r in st.list_ips(200, q, status):
                pts, nivel = explain.puntaje(kinds.get(r["ip"], {}), 0, 0)
                items.append({"ip": r["ip"], "riesgo": pts, "nivel": nivel, "lugar": geoip.place_text(r), "pais": r.get("country"), "codigo": r.get("country_code"), "intentos": r["attempts"], "estado": r["status"],
                              "primera": r["first_seen"], "ultima": r["last_seen"], "bloqueo_hasta": r.get("ban_until"), "paquetes": r.get("pkt_total", 0)})
            return {"items": items, "stats": st.stats()}
        finally:
            st.close()

    def attacker(self, ip: str) -> dict | None:
        st = self._store()
        if not st:
            return None
        try:
            d = st.dossier(ip)
            return {"dossier": d, "explicacion": explain.explicar(d), "paquetes_recientes": st.recent_packets(30, ip)} if d else None
        finally:
            st.close()

    def correo(self) -> dict:
        """Lo que muestra la página «Correo e informes»: el SMTP (sin la contraseña), el horario del informe y cuándo fue el último."""
        from . import mailer
        cfg = core.load_config()
        e = mailer.estado(cfg)
        sig = "" if plataforma.ES_MAC else core.run(["systemctl", "show", "sentinel-equipo.timer", "-p", "NextElapseUSecRealtime", "--value"], 5)[1].strip()  # launchd no dice cuándo toca
        activo = servicio.estado("sentinel-equipo.timer") == "active"
        try:
            informes = sorted(glob.glob(os.path.join(core.state_dir(), "informes", "equipo-*.html")))
            ultimo = os.path.getmtime(informes[-1]) if informes else None
        except OSError:
            ultimo = None
        return {"smtp": {k: e[k] for k in ("enabled", "host", "port", "security", "user", "sender", "to", "password", "ok")},
                "equipo": {"enviar": cfg.getboolean("equipo", "enviar_correo", fallback=True), "horas": equipo.horas_validas(cfg.get("equipo", "horas", fallback=equipo.HORAS_POR_DEFECTO)) or equipo.HORAS_POR_DEFECTO.split(","),
                           "siguiente": sig if sig and sig != "n/a" else "", "temporizador_activo": activo, "ultimo_informe": ultimo}}

    def excepciones(self) -> dict:
        cfg = core.load_config()          # se relee: el usuario acaba de guardar
        t = trabajo.activo()
        v = lambda s, k, d="": cfg.get(s, k, fallback=d)
        return {"programas": v("excepciones", "programas"), "carpetas_programas": v("excepciones", "carpetas_programas"),
                "carpetas_trabajo": v("excepciones", "carpetas_trabajo"), "repetir": v("ruido", "repetir_cada_horas", "168"),
                "oficiales": "yes" if cfg.getboolean("ruido", "aceptar_oficiales", fallback=True) else "no",
                "auto": "yes" if cfg.getboolean("update", "auto", fallback=True) else "no", "auto_disponible": not plataforma.ES_MAC,
                "trabajo": {"activo": bool(t), "hasta": t["hasta"] if t else 0}}

    def identidad(self) -> dict:
        """Apartado «Privacidad de red» de Ajustes: MAC, IP y si el cambio programado está encendido (solo lectura)."""
        from . import identidad
        return identidad.estado(core.load_config())

    def discrecion(self) -> dict:
        """Apartado «Modo discreto» de Ajustes: qué delata al equipo y qué medidas hay puestas (solo lectura)."""
        from . import discrecion
        r = discrecion.revisar(core.load_config())
        puestas, caidas = discrecion.aplicadas(), discrecion.sin_efecto()
        return {**r, "medidas": [{"id": k, "titulo": v, "aplicada": k in puestas, "sin_efecto": k in caidas} for k, v in discrecion.MEDIDAS.items()]}

    def endurecer(self, perfil: str) -> dict:
        """Lo que muestra la página «Endurecimiento»: cada medida con su estado (solo lectura; no cambia nada)."""
        perfil = perfil if perfil in endurecer.PERFILES else "recomendado"
        items = endurecer.plan(perfil)
        return {"perfil": perfil, "perfiles": list(endurecer.PERFILES), "historial": endurecer.historial()[-5:],
                "medidas": [{"id": i.medida.id, "titulo": i.medida.titulo, "estado": i.codigo, "detalle": i.detalle, "que_hace": i.medida.que_hace, "por_que": i.medida.por_que,
                             "riesgo": i.medida.riesgo, "perfil": i.medida.perfil, "nota": i.medida.nota} for i in items]}

    def inicio(self) -> dict:
        """Lista de «primeros pasos»: qué está listo y qué falta, con el lugar del panel donde se resuelve."""
        from . import mailer
        cfg = core.load_config()
        rq = requisitos.resumen()
        sm = mailer.estado(cfg)
        pend = sum(1 for i in endurecer.plan("recomendado") if i.codigo == endurecer.PENDIENTE)
        iae = ia.estado(cfg)
        pasos = [
            {"id": "requisitos", "titulo": "Que el equipo tenga lo que Sentinel necesita", "ok": not rq["faltan"], "detalle": "Todo instalado." if not rq["faltan"] else f"Faltan {len(rq['faltan'])} cosas (se instalan desde el panel).", "vista": "requisitos", "obligatorio": True},
            {"id": "pin", "titulo": "Proteger Sentinel con un PIN", "ok": pin.required(), "detalle": "Sin PIN, quien use tu sesión podría apagar Sentinel o cambiar sus reglas." if not pin.required() else "PIN establecido.", "vista": "ajustes", "obligatorio": False},
            {"id": "correo", "titulo": "Recibir alertas e informes por correo", "ok": bool(sm["ok"]), "detalle": "Listo para enviar." if sm["ok"] else "Falta configurar el correo (SMTP).", "vista": "correo", "obligatorio": False},
            {"id": "endurecer", "titulo": "Endurecer el equipo (opcional, reversible)", "ok": pend == 0, "detalle": "Sin medidas pendientes." if pend == 0 else f"{pend} medida(s) recomendada(s) sin aplicar.", "vista": "endurecer", "obligatorio": False},
            {"id": "ia", "titulo": "Asistente de IA que explica las detecciones (opcional)", "ok": bool(iae["ok"]), "detalle": "Activo." if iae["ok"] else "Apagado; no hace falta para que Sentinel funcione.", "vista": "ia", "obligatorio": False},
        ]
        return {"pasos": pasos, "listos": sum(1 for x in pasos if x["ok"]), "total": len(pasos)}

    def ia(self) -> dict:
        return ia.estado(core.load_config())

    def packets(self) -> dict:
        st = self._store()
        rec = []
        if st:
            try:
                rec = st.recent_packets(60)
            finally:
                st.close()
        for r in rec:
            r["clave"] = explain.clasificar_paquete(r["proto"], r["flags"], r["dport"])
            r["info"] = {k: explain.PAQUETES[r["clave"]][k] for k in ("nombre", "nivel", "nino")}
        stats = core.read_json(os.path.join(core.state_dir(), "packets_stats.json"))
        return {"recientes": rec, "captura": stats, "captura_viva": bool(stats and core.now() - stats.get("ts", 0) < 120 and stats.get("activo"))}

    def update_info(self, force: bool = False) -> dict:
        """Estado de las actualizaciones, sin bloquear el panel: la consulta a GitHub se hace en segundo plano."""
        c = core.read_json(update.cache_path()) or {}
        stale = force or core.now() - c.get("checked_at", 0) > update.TTL or c.get("current") != core.VERSION
        if stale and self.cfg.getboolean("update", "check", fallback=True) and not self._upd_running:
            self._upd_running = True
            def run():
                try:
                    update.check(self.cfg, force=True)
                finally:
                    self._upd_running = False
            threading.Thread(target=run, daemon=True).start()
        base = {"current": core.VERSION, "latest": core.VERSION, "available": False, "enabled": self.cfg.getboolean("update", "check", fallback=True)}
        out = dict(base, **{k: v for k, v in c.items() if k in ("latest", "available", "notes", "release_url", "published", "checked_at", "error")}) if c.get("current") == core.VERSION else base
        out["available"] = bool(out.get("available")) and update.vtuple(out["latest"]) > update.vtuple(core.VERSION)
        out["checking"] = self._upd_running
        ult = update.ultimo()
        out["ultimo_intento"] = dict(ult, resumen=update.describir(ult)) if ult else None
        return out

    @staticmethod
    def glossary() -> dict:
        return {"paquetes": explain.PAQUETES, "tipos": explain.TIPOS, "glosario": explain.GLOSARIO, "niveles": {k: v[1] for k, v in explain.NIVELES.items()}}

    def events(self, hours: int, min_sev: str, q: str, limit: int) -> list[dict]:
        ev = core.read_events(core.now() - hours * 3600, min_sev)
        if q:
            ql = q.lower()
            ev = [e for e in ev if ql in (e["msg"] + e["kind"] + e["source"] + json.dumps(e.get("data") or {}, ensure_ascii=False)).lower()]
        from . import normal
        out = ev[-limit:][::-1]
        done = core.resolved_ids()
        return [dict(e, normal=normal.args_for(e) is not None, resolved=core.event_id(e) in done) for e in out]


def sentinel_bin() -> str | None:
    for p in ("/usr/bin/sentinel", "/usr/local/bin/sentinel"):
        if os.path.exists(p):
            return p
    return shutil.which("sentinel")


def build_action(body: dict) -> list[str]:
    """Convierte una acción pedida por el panel en los argumentos de `sentinel`. Lista cerrada y con valores validados."""
    name = body.get("name")
    if name == "scan":
        return ["scan", "--quiet"]
    if name == "scan_deep":
        return ["scan", "--deep", "--quiet"]
    if name == "report":
        return ["report"]
    if name == "unban":
        ip = str(body.get("ip", ""))
        ipaddress.ip_address(ip)
        return ["bans", "unban", ip]
    if name == "update":
        return ["update", "--instalar"]
    if name == "ban":
        ip = str(body.get("ip", ""))
        ipaddress.ip_address(ip)
        horas = int(body.get("horas", 24))
        if not 1 <= horas <= 720:
            raise ValueError("horas entre 1 y 720")
        motivo = re.sub(r"[^\w .,:()/-]", "", str(body.get("motivo", "bloqueo manual")))[:80] or "bloqueo manual"
        return ["bans", "ban", ip, "--horas", str(horas), "--motivo", motivo]
    if name == "trabajo_iniciar":
        horas = str(body.get("horas", "4"))
        if not (horas.isdecimal() and 1 <= int(horas) <= trabajo.MAX_HORAS):
            raise ValueError(f"la duración va de 1 a {trabajo.MAX_HORAS} horas")
        return ["trabajo", "iniciar", "--horas", str(int(horas))]
    if name == "trabajo_terminar":
        return ["trabajo", "terminar"]
    if name == "excepcion_claude":
        return ["excepciones", "claude"]
    if name == "historial_borrar":
        return ["historial", "borrar", "--si"]                     # el panel ya pidió la confirmación
    if name == "ajustes":
        pares = body.get("pares")
        if not isinstance(pares, dict) or not pares or len(pares) > 12:
            raise ValueError("ajustes inválidos")
        out = ["config"]
        for k, v in pares.items():
            sec, _, key = str(k).partition(".")
            if (sec, key) not in core.EDITABLE or not core.EDITABLE[(sec, key)](str(v)):
                raise ValueError("ajuste no permitido")
            out.append(f"{sec}.{key}={v}")
        return out
    if name == "smtp_guardar":
        host, user, de, para = str(body.get("host", "")).strip(), str(body.get("usuario", "")).strip(), str(body.get("de", "")).strip(), str(body.get("para", "")).strip()
        port, seg = str(body.get("puerto", "587")).strip(), str(body.get("seguridad", "starttls"))
        mail = r"[\w.+-]{1,64}@[\w.-]{1,120}\.[A-Za-z]{2,}"
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,200}", host) or not port.isdigit() or not 1 <= int(port) <= 65535 or seg not in ("starttls", "ssl", "none"):
            raise ValueError("servidor, puerto o seguridad no válidos")
        if user and not re.fullmatch(r"[^\s\x00-\x1f]{1,120}", user) or (de and not re.fullmatch(mail, de)):
            raise ValueError("usuario o remitente no válidos")
        if not para or not all(re.fullmatch(mail, x.strip()) for x in para.split(",")):
            raise ValueError("escribe al menos un correo de destino válido (varios separados por coma)")
        out = ["smtp", "configurar", "--host", host, "--puerto", port, "--seguridad", seg, "--usuario", user, "--de", de, "--para", para]
        clave = str(body.get("clave", ""))
        if clave:
            if "\n" in clave or "\r" in clave or len(clave) > 200:
                raise ValueError("la contraseña no puede tener saltos de línea")
            out.append("--password-stdin")
        return out
    if name == "endurecer_aplicar":
        perfil = str(body.get("perfil", "recomendado"))
        ids = body.get("ids") or []
        validos = {m.id for m in endurecer.MEDIDAS}
        if perfil not in endurecer.PERFILES or not isinstance(ids, list) or not ids or not all(isinstance(x, str) and x in validos for x in ids):
            raise ValueError("elige al menos una medida válida")
        return ["endurecer", "aplicar", "--perfil", perfil, "--solo", ",".join(ids), "--si"]
    if name == "endurecer_revertir":
        return ["endurecer", "revertir"]
    if name == "ia_guardar":
        modo, prov = str(body.get("modo", "local")), str(body.get("proveedor", "anthropic"))
        lurl, lmod, aurl, amod = (str(body.get(k, "")).strip() for k in ("local_url", "local_modelo", "api_url", "api_modelo"))
        if modo not in ("local", "api") or prov not in ("anthropic", "openai") or not ia.url_local_valida(lurl or "http://127.0.0.1:11434") or not ia.url_api_valida(aurl) or not ia.modelo_valido(lmod) or not ia.modelo_valido(amod):
            raise ValueError("modo, dirección o modelo no válidos (el modelo local debe estar en este equipo y la API debe usar https)")
        out = ["ia", "configurar", "--modo", modo, "--local-url", lurl or "http://127.0.0.1:11434", "--local-modelo", lmod, "--proveedor", prov, "--api-url", aurl, "--api-modelo", amod or "claude-haiku-5-5"]
        k = str(body.get("clave", ""))
        if k:
            if re.search(r"[\s\x00-\x1f]", k) or len(k) > 300:
                raise ValueError("la clave no puede tener espacios ni saltos de línea")
            out.append("--key-stdin")
        return out
    if name == "ia_probar":
        return ["ia", "probar"]
    if name == "ia_quitar":
        return ["ia", "quitar"]
    if name == "requisitos_instalar":
        return ["requisitos", "--instalar", "--si"]
    if name == "smtp_probar":
        return ["smtp", "probar"]
    if name == "smtp_quitar":
        return ["smtp", "quitar"]
    if name == "equipo_enviar":
        return ["equipo", "--enviar"]
    if name == "equipo_horario":
        horas = equipo.horas_validas(str(body.get("horas", "")))
        if horas is None:
            raise ValueError("usa de 1 a 6 horas HH:MM separadas por coma")
        return ["equipo", "--horario", ",".join(horas)]
    if name == "senuelos":
        return ["senuelos", "activar" if body.get("on") is True else "desactivar"]
    if name == "discrecion_aplicar":
        from . import discrecion
        ids = body.get("ids")
        if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i in discrecion.MEDIDAS for i in ids):
            raise ValueError("elige al menos una medida válida")
        return ["discrecion", "aplicar", "--solo", ",".join(ids), "--si"]            # el panel ya pidió la confirmación
    if name == "discrecion_revertir":
        return ["discrecion", "revertir"]
    if name == "identidad_activar":
        horas = str(body.get("horas", ""))
        if not (horas.isdecimal() and 1 <= int(horas) <= 168):
            raise ValueError("el intervalo va de 1 a 168 horas")
        return ["identidad", "activar", "--cada", str(int(horas))]
    if name == "identidad_desactivar":
        return ["identidad", "desactivar"]
    if name in ("identidad_rotar", "identidad_restaurar"):
        return ["identidad", name.split("_")[1], "--si"]            # el panel ya pidió la confirmación
    if name == "normal":
        from . import normal
        e = normal.find_event(float(body.get("epoch", 0)), str(body.get("key", "")))
        args = normal.args_for(e) if e else None
        if not args:
            raise ValueError("este evento no se puede marcar como normal")
        return args
    if name == "resolver":
        from . import normal
        e = normal.find_event(float(body.get("epoch", 0)), str(body.get("key", "")))
        if not e:
            raise ValueError("no encontré ese evento")
        return ["resolver", str(e["key"]), str(e["epoch"])]
    if name == "aprender":
        dias = int(body.get("dias", 3))
        if not 0 <= dias <= 30:
            raise ValueError("días entre 0 y 30")
        return ["aprender", str(dias)]
    if name == "pin_establecer":
        if len(str(body.get("nuevo", ""))) < 6 or "\n" in str(body.get("nuevo", "")) or "\n" in str(body.get("pin", "")):
            raise ValueError("el PIN nuevo debe tener al menos 6 caracteres y una sola línea")
        return ["pin", "establecer"]
    if name == "pin_quitar":
        return ["pin", "quitar"]
    if name == "fw_config_varios":
        pares = body.get("pares")
        if not isinstance(pares, dict) or not pares or len(pares) > 10:
            raise ValueError("ajustes inválidos")
        out = ["firewall", "config", "--pares"]
        for k, v in pares.items():
            if k not in ("allow_tcp", "allow_udp", "keep_ssh", "backend", "profile", "ssh_limit", "restrict") or not re.fullmatch(r"[\w,. =|/:-]{0,200}", str(v)):
                raise ValueError("ajuste inválido")
            out.append(f"{k}={v}")
        return out
    if name == "fw_estado":
        return ["firewall", "estado", "--guardar"]
    if name == "fw_aplicar":
        return ["firewall", "aplicar", "--probar", "90"] + (["--endurecer"] if body.get("endurecer") is True else [])      # siempre a prueba: si no confirmas, vuelve atrás
    if name == "fw_confirmar":
        return ["firewall", "confirmar"]
    if name == "fw_revertir":
        return ["firewall", "restaurar", "--pendiente"]
    if name == "fw_config":
        clave, valor = str(body.get("clave", "")), str(body.get("valor", ""))
        if clave not in ("allow_tcp", "allow_udp", "keep_ssh", "backend", "profile", "ssh_limit", "restrict") or not re.fullmatch(r"[\w,. =|/:-]{0,200}" if clave == "restrict" else r"[\w,. -]{0,80}", valor):
            raise ValueError("ajuste inválido")
        return ["firewall", "config", clave, valor]
    if name == "baseline_accept":
        paths = body.get("paths") or []
        if not isinstance(paths, list) or len(paths) > 50 or not all(isinstance(p, str) and p.startswith("/") and re.fullmatch(r"[\w./@+=:,~-]+", p) for p in paths):
            raise ValueError("rutas inválidas")
        return ["baseline", "accept", *paths]
    if name == "allow":
        tipo, val = str(body.get("tipo", "")), str(body.get("valor", ""))
        if tipo == "ip":
            ipaddress.ip_network(val, strict=False)
        elif tipo == "port":
            if not (val.isdigit() and 0 < int(val) < 65536):
                raise ValueError("puerto inválido")
        elif tipo == "proc":
            if not re.fullmatch(r"[\w.-]{1,40}", val):
                raise ValueError("nombre de proceso inválido")
        elif tipo == "path":
            if not (val.startswith("/") and re.fullmatch(r"[\w./*?@+=:,~-]+", val)):
                raise ValueError("ruta inválida")
        else:
            raise ValueError("tipo inválido")
        return ["allow", tipo, val]
    raise ValueError("acción desconocida")


def name_is_pin_change(body: dict) -> bool:
    return body.get("name") == "pin_establecer"


def solo_lectura() -> bool:
    """Dentro de Flatpak el panel solo mira: el motor (root) vive en el equipo y el sandbox no puede cambiarlo."""
    return os.path.exists("/.flatpak-info") and os.environ.get("SENTINEL_FORZAR_ESCRITURA") != "1"


def run_action(body: dict) -> dict:
    if solo_lectura():
        return {"ok": False, "out": "Este panel de Flatpak es de solo lectura. Para cambiar ajustes, aplicar medidas o actualizar, usa el panel del motor de Sentinel (paquete .deb de APT o Snap)."}
    try:
        args = build_action(body)
    except (ValueError, TypeError) as e:
        return {"ok": False, "out": f"Acción rechazada: {e}"}
    binp = sentinel_bin()
    if not binp:
        return {"ok": False, "out": "Sentinel no está instalado en el sistema: ejecuta «sudo ./" + ("install-mac.sh" if plataforma.ES_MAC else "install.sh") + "»."}
    pin_in = str(body.get("pin", ""))[:200]
    smtp_clave = (body.get("name") == "smtp_guardar" and "--password-stdin" in args) or (body.get("name") == "ia_guardar" and "--key-stdin" in args)
    pre = ["--pin-stdin"] if ("pin" in body or smtp_clave) else []         # el PIN y la contraseña SMTP viajan por la entrada estándar, nunca en la lista de procesos
    if name_is_pin_change(body):
        pin_in = pin_in + "\n" + str(body.get("nuevo", ""))[:200]
    elif smtp_clave:
        pin_in = (pin_in + "\n" if "pin" in body else "") + str(body.get("clave", ""))[:200]
    real = os.path.realpath(binp)                    # la política de polkit (org.sentinel.policy) recuerda la clave unos minutos para esta ruta
    env = None
    if core.is_root():
        cmd = [real, *pre, *args]
    elif plataforma.ES_MAC:                          # en macOS no hay pkexec: sudo pide la clave con una ventana del sistema
        ventana = os.path.join(os.path.dirname(real), "askpass")
        if not os.path.exists(ventana):
            return {"ok": False, "out": "Falta la ventana de contraseña: vuelve a instalar con «sudo ./install-mac.sh»."}
        cmd, env = ["sudo", "-A", real, *pre, *args], dict(os.environ, SUDO_ASKPASS=ventana)
    elif not shutil.which("pkexec"):
        return {"ok": False, "out": "Falta pkexec para pedir permisos de administrador."}
    else:
        cmd = ["pkexec", real, *pre, *args]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False, input=(pin_in + "\n") if pre else None, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        return {"ok": False, "out": str(e)}
    out = ((r.stdout or "") + (r.stderr or "")).strip()
    sin_clave = env is not None and r.returncode == 1 and any(x in out for x in ("no password was provided", "a password is required", "incorrect password"))
    if r.returncode == 126 or sin_clave:
        return {"ok": False, "out": "No se autorizó la acción (clave cancelada o incorrecta).", "code": r.returncode}
    return {"ok": r.returncode in (0, 1, 2) if args[0] == "scan" else r.returncode == 0, "out": out[-3000:], "code": r.returncode}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "Sentinel"
    sys_version = ""

    def log_message(self, *a):
        pass

    # ---- seguridad
    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return (self.headers.get("Host") or "") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def _token(self) -> str:
        c = self.headers.get("Cookie") or ""
        m = re.search(r"(?:^|;\s*)sentinel_t=([\w-]+)", c)
        return m.group(1) if m else ""

    def _authed(self) -> bool:
        return hmac.compare_digest(self._token(), self.server.sesion)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, core.texto_json(obj).encode(), "application/json; charset=utf-8")

    def _deny(self, msg: str = "Acceso denegado. Abre el panel con el comando «sentinel ui».") -> None:
        self._send(403, f"<meta charset=utf-8><body style='font:16px system-ui;padding:3rem'><h1>🛡️ Sentinel</h1><p>{msg}</p>".encode(), TYPES[".html"])

    # ---- rutas
    def do_GET(self) -> None:
        if not self._host_ok():
            return self._deny("Host no permitido.")
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/saludo":          # antes de abrir el navegador, «sentinel ui» comprueba que el puerto lo tiene su panel
            n = (q.get("n") or [""])[0]
            if not re.fullmatch(r"[0-9a-f]{32}", n):
                return self._deny()
            return self._send(200, _firmar(self.server.token, f"saludo:{self.server.server_address[1]}:{n}").encode(), "text/plain")
        t, b = (q.get("t") or [""])[0], (q.get("b") or [""])[0]
        if (t and hmac.compare_digest(t.encode(), self.server.token.encode())) or (b and self.server.usar_permiso(b)):      # primera visita: pone la cookie y limpia la URL
            return self._send(302, b"", "text/plain", {"Location": "/", "Set-Cookie": f"sentinel_t={self.server.sesion}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000"})
        if not self._authed():
            return self._deny()
        d: Data = self.server.data
        if u.path in ("/", "/index.html"):
            return self._static("index.html")
        if u.path.startswith("/static/"):
            return self._static(u.path[len("/static/"):])
        if u.path == "/api/overview":
            return self._json(d.overview())
        if u.path == "/api/events":
            hours = max(1, min(720, int((q.get("hours") or ["24"])[0] or 24)))
            sev = (q.get("min") or ["info"])[0]
            return self._json(d.events(hours, sev if sev in core.SEV else "info", (q.get("q") or [""])[0][:100], max(1, min(500, int((q.get("limit") or ["200"])[0] or 200)))))
        if u.path == "/api/servers":
            from . import remote
            return self._json({"servers": remote.poll_all(), "max": remote.MAX_SERVERS})
        if u.path == "/api/settings":
            return self._json(d.settings())
        if u.path == "/api/claude":
            from . import conectar
            return self._json(conectar.estado())
        if u.path == "/api/excepciones":
            return self._json(d.excepciones())
        if u.path == "/api/discrecion":
            return self._json(d.discrecion())
        if u.path == "/api/identidad":
            return self._json(d.identidad())
        if u.path == "/api/firewall":
            return self._json(core.read_json(os.path.join(core.state_dir(), "firewall.json"), {}) or {"ok": False})
        if u.path == "/api/audit":
            return self._json(d.audit())
        if u.path == "/api/attackers":
            return self._json(d.attackers((q.get("q") or [""])[0][:60], (q.get("estado") or [""])[0][:20]))
        if u.path == "/api/attacker":
            ip = (q.get("ip") or [""])[0]
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                return self._json({"error": "IP inválida"}, 400)
            r = d.attacker(ip)
            return self._json(r) if r else self._json({"error": "sin expediente"}, 404)
        if u.path == "/api/update":
            return self._json(d.update_info())
        if u.path == "/api/packets":
            return self._json(d.packets())
        if u.path == "/api/correo":
            return self._json(d.correo())
        if u.path == "/api/inicio":
            return self._json(d.inicio())
        if u.path == "/api/endurecer":
            return self._json(d.endurecer((q.get("perfil") or ["recomendado"])[0]))
        if u.path == "/api/ia":
            return self._json(d.ia())
        if u.path == "/api/requisitos":
            return self._json(requisitos.como_dict())
        if u.path == "/api/glossary":
            return self._json(d.glossary())
        self._send(404, b"no encontrado", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        if not self._host_ok() or not self._authed():
            return self._deny()
        port = self.server.server_address[1]
        origin = self.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
            return self._deny("Origen no permitido.")
        if "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._deny("Tipo no permitido.")
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(min(n, 20000)) or b"{}")
        except (ValueError, OSError):
            return self._json({"ok": False, "out": "Solicitud inválida"}, 400)
        if self.path == "/api/update/refresh":
            return self._json(self.server.data.update_info(force=True))
        if self.path == "/api/audit/refresh":
            return self._json(self.server.data.audit(force=True))
        if self.path == "/api/servers":
            from . import remote
            if body.get("op") == "add":
                ok, msg = remote.add(str(body.get("name", ""))[:80], str(body.get("target", ""))[:160])
            elif body.get("op") == "remove":
                ok, msg = remote.remove(str(body.get("target", ""))[:160]), "Servidor quitado."
            else:
                return self._json({"ok": False, "out": "Operación desconocida"}, 400)
            return self._json({"ok": ok, "out": msg})
        if self.path == "/api/claude":
            from . import conectar
            if solo_lectura() or body.get("op") not in ("conectar", "desconectar"):
                return self._json({"ok": False, "out": "Operación no disponible"}, 400)
            ok, msg = conectar.cambiar(str(body.get("app", "")), body["op"] == "conectar")      # como el propio usuario, sin administrador
            return self._json({"ok": ok, "out": msg})
        if self.path == "/api/ia/explicar":
            from . import normal
            try:
                e = normal.find_event(float(body.get("epoch", 0)), str(body.get("key", ""))[:300])
            except (TypeError, ValueError):
                e = None
            return self._json(ia.explicar(e) if e else {"texto": "", "origen": "fija", "error": "No encontré ese evento."})
        if self.path == "/api/action":
            res = run_action(body)
            if body.get("name") == "update" and res.get("ok"):
                self.server.schedule_restart()      # el panel se reinicia solo con el código nuevo
            return self._json(res)
        self._send(404, b"no encontrado", "text/plain; charset=utf-8")

    def _static(self, name: str) -> None:
        if not re.fullmatch(r"[\w-]+\.(html|js|css|svg)", name):
            return self._send(404, b"no encontrado", "text/plain; charset=utf-8")
        try:
            with open(os.path.join(STATIC, name), "rb") as f:
                body = f.read()
        except OSError:
            return self._send(404, b"no encontrado", "text/plain; charset=utf-8")
        self._send(200, body, TYPES[os.path.splitext(name)[1]])


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, token: str, data: Data):
        super().__init__(("127.0.0.1", port), Handler)
        self.token, self.data = token, data
        # la cookie es de este panel y no la llave: si otro programa la ve (las cookies no distinguen puertos), no sirve para el siguiente
        self.sesion = os.environ.pop(SESION_ENV, "") or secrets.token_urlsafe(32)
        self._usados: dict = {}
        self._turno = threading.Lock()
        self.restart_enabled = True

    def usar_permiso(self, permiso: str) -> bool:
        m = re.fullmatch(r"(\d{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})", permiso)
        if not m:
            return False
        vence, azar, firma = int(m.group(1)), m.group(2), m.group(3)
        ahora = time.time()
        if not ahora <= vence <= ahora + PERMISO_SEGUNDOS + 5 or not hmac.compare_digest(firma, _firmar(self.token, f"permiso:{self.server_address[1]}:{vence}:{azar}")):
            return False
        with self._turno:
            self._usados = {a: v for a, v in self._usados.items() if v >= ahora}
            if azar in self._usados:
                return False
            self._usados[azar] = vence
            return True

    def schedule_restart(self) -> None:
        """Tras actualizar, el panel vuelve a lanzarse a sí mismo (mismo puerto) para usar la versión nueva."""
        if not self.restart_enabled:
            return
        port, binp = self.server_address[1], sentinel_bin() or "sentinel"
        def go():
            try:
                self.server_close()
                os.environ[SESION_ENV] = self.sesion
                os.execv(binp, [binp, "ui", "--sin-abrir", "--port", str(port)])
            except OSError:
                os._exit(0)
        threading.Timer(1.5, go).start()


def open_window(url: str) -> None:
    """Abre el panel como una ventana de aplicación (sin barra de direcciones) si hay Chrome/Chromium; si no, en el navegador."""
    for b in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"):
        exe = shutil.which(b)
        if exe:
            try:
                subprocess.Popen([exe, f"--app={url}", "--window-size=1320,900", "--class=Sentinel"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return
            except OSError:
                continue
    webbrowser.open(url)


def installed_version(core_file: str | None = None) -> str | None:
    """Versión que hay instalada ahora en disco (lee el archivo, no lo importa): si cambió, este panel está corriendo código viejo."""
    try:
        with open(core_file or core.__file__, encoding="utf-8") as f:
            m = re.search(r'^VERSION = "([\d.]+)"', f.read(), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def watch_updates(srv, every: float = 20.0, core_file: str | None = None) -> None:
    """Si se instala una versión nueva mientras el panel está abierto (apt, instalador), el panel se reinicia solo con el código nuevo."""
    def loop():
        while True:
            time.sleep(every)
            v = installed_version(core_file)
            if v and v != core.VERSION:
                srv.schedule_restart()
                return
    threading.Thread(target=loop, daemon=True).start()


def run_ui(port: int = DEFAULT_PORT, open_browser: bool = True, cfg=None) -> int:
    token = load_token()
    try:
        srv = Server(port, token, Data(cfg))
    except OSError:
        if not es_mi_panel(port, token):
            print(f"El puerto {port} lo usa un programa que no es tu panel de Sentinel (o un panel de una versión anterior: ciérralo y repite). No se abre el navegador; puedes elegir otro con --port.")
            return 1
        print(f"El panel ya está abierto en el puerto {port}.")
        if open_browser:
            open_window(enlace(port, token))
        return 0
    print(f"Panel de Sentinel en http://127.0.0.1:{port}/  (solo este equipo). Ctrl+C para cerrar.")
    if open_browser:
        threading.Timer(0.6, lambda: open_window(enlace(port, token))).start()
    watch_updates(srv)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
