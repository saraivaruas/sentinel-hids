"""Vigilancia de los registros de acceso de tus sitios web (nginx, apache): detecta inyección SQL, rutas prohibidas, archivos secretos, ejecución de comandos,
escáneres, ráfagas de errores 404 y fuerza bruta de inicio de sesión, y bloquea a quien insiste. Solo lee los registros; no toca el servidor web."""
from __future__ import annotations

import collections
import glob
import ipaddress
import os
import re
import time
import urllib.parse

from . import core
from .packets import podar

# el usuario lo escribe quien se conecta y puede llevar espacios o corchetes, pero no comillas sin escapar (nginx y apache las escapan)
LINE = re.compile(r'^(\S+) \S+ (?:""|(?:\\.|[^"\\])*?) \[[^\]]+\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)"((?: "[^"]*")*))?')

SQLI = re.compile(r"union\s+(?:all\s+)?select|\bor\s+1\s*=\s*1|'\s*or\s*'|information_schema|sleep\s*\(\s*\d|benchmark\s*\(|load_file\s*\(|into\s+outfile|;\s*drop\s+table|extractvalue\s*\(|updatexml\s*\(")
TRAVERSAL = re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow|/proc/self|boot\.ini|win\.ini|%00")
SECRETOS = re.compile(r"/\.env(?:\.|$|\?)|/\.git(?:/|$)|/\.svn/|wp-config(?:\.php)?(?:\.|~|$|\?)|/\.aws/|/id_rsa|/\.ssh/|phpinfo\.php|/\.ds_store|\.sql(?:\.gz)?(?:$|\?)|\.(?:bak|old|swp|orig)(?:$|\?)|/backup\.(?:zip|tar|gz)|/\.htpasswd|/composer\.(?:json|lock)$|/config\.(?:php|yml|json)\.(?:bak|old)")
RCE = re.compile(r"\$\{jndi:|\$%7bjndi|\$\{\$\{|;\s*(?:wget|curl)\s|\|\s*(?:sh|bash)\b|`[^`]{1,40}`|\bbase64_decode\s*\(|\beval\s*\(|<\?php|\bsystem\s*\(|\bexec\s*\(|\bpassthru\s*\(|cmd=|/bin/(?:ba)?sh|%24%7bjndi|\(\)\s*\{\s*:;\s*\}")
XSS = re.compile(r"<script|%3cscript|javascript:|onerror\s*=|onload\s*=|<svg[^>]*on\w+=")
SONDEO = re.compile(r"/wp-login\.php|/xmlrpc\.php|/wp-admin|/phpmyadmin|/pma/|/adminer|/manager/html|/cgi-bin/|/vendor/phpunit|/actuator|/solr/|/jenkins|/console|/boaform|/hnap1|/remote/login|/owa/|/ecp/")
LOGIN = re.compile(r"login|signin|sign-in|wp-login|xmlrpc|/auth|/session|/token|password")
FORMULARIO = re.compile(r"login|signin|sign-in|wp-login|xmlrpc|password")      # al fallar suelen volver a mostrar la página (200)
RECHAZO = (400, 401, 403, 422, 429)


SIEMPRE_200 = re.compile(r"wp-login\.php|xmlrpc\.php")
DE_API = re.compile(r"/api/|/auth/")                      # aquí un 200 es un acceso correcto
REDIRIGE_MAS = 3          # muchas aplicaciones redirigen tanto si falla como si entra: hacen falta estas veces más intentos


def _acceso(path: str, status: int) -> str:
    """Qué dice una petición de inicio de sesión: «web_login» (falló), «web_login_redir» (no se sabe) o «» (funcionó)."""
    ruta = path.split("?")[0]
    formulario = bool(FORMULARIO.search(ruta))
    if status in RECHAZO or (status == 200 and formulario and (SIEMPRE_200.search(ruta) or not DE_API.search(ruta))):
        return "web_login"
    return "web_login_redir" if status in (302, 303) and formulario else ""


ESCANERES = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|nuclei|acunetix|nessus|openvas|havij|hydra|fuzz faster|ffuf|feroxbuster|burp|w3af|netsparker|metasploit|jaeles", re.I)


VHOST = re.compile(r"^\S+:\d{1,5} (?=\S+ \S+ )")        # formato vhost_combined de Apache: «sitio:puerto» antes de la dirección


def _ip_valida(texto: str) -> bool:
    try:
        ipaddress.ip_address(texto.split("%")[0].strip("[]"))
        return True
    except ValueError:
        return False


def _sin_vhost(line: str) -> str:
    """Quita el «sitio:puerto» del principio (vhost_combined). Una dirección IPv6 también tiene «:», así que solo se quita si lo primero no es
    una IP y lo segundo sí."""
    m = VHOST.match(line)
    if m:
        primero, resto = m.group(0).strip(), line[m.end():]
        if not _ip_valida(primero) and _ip_valida(resto.split(" ", 1)[0]):
            return resto
    return line


def _reenviadas(extras: str) -> list[str]:
    """Las IP de X-Forwarded-For: es el último campo entre comillas de la línea que sea una lista de direcciones (nginx lo agrega al final).
    Acepta «ip:puerto» y «[ipv6]:puerto». Devuelve [] si no hay, o si trae algo que no es una IP (como «unknown»)."""
    for campo in reversed(re.findall(r'"([^"]*)"', extras or "")):
        if not campo or campo == "-":
            continue
        ips = []
        for x in campo.split(","):
            x = x.strip()
            if re.fullmatch(r"\[[^\]]+\]:\d+", x):
                x = x[1:x.index("]")]
            elif re.fullmatch(r"\d+\.\d+\.\d+\.\d+:\d+", x):
                x = x.rsplit(":", 1)[0]
            if not _ip_valida(x):
                return []
            ips.append(x.strip("[]"))
        return ips
    return []


def parse(line: str) -> dict | None:
    m = LINE.match(_sin_vhost(line))
    if not m:
        return None
    ip, method, raw, status, ua, extras = m.groups()
    path = urllib.parse.unquote_plus(urllib.parse.unquote(raw)).lower()[:600]
    return {"ip": ip, "method": method.upper(), "raw": raw[:300], "path": path, "status": int(status), "ua": (ua or "")[:200], "xff": _reenviadas(extras)}


def classify(r: dict) -> list[str]:
    """Qué intentos hay en una petición (puede ser más de uno)."""
    out, p, st = [], r["path"], r["status"]
    if RCE.search(p):
        out.append("web_rce")
    if SQLI.search(p):
        out.append("web_sqli")
    if TRAVERSAL.search(p):
        out.append("web_traversal")
    if XSS.search(p):
        out.append("web_xss")
    if SECRETOS.search(p) and (st != 200 or "/.env" in p):        # pedirlos es sospechoso; que respondan 200 con un .env es además una fuga
        out.append("web_secretos")
    if r["ua"] and ESCANERES.search(r["ua"]):
        out.append("web_escaner")
    if SONDEO.search(p) and st in (401, 403, 404, 405, 301, 302) and r["method"] == "GET":
        out.append("web_sondeo")
    if r["method"] == "POST" and LOGIN.search(p) and _acceso(p, st):
        out.append(_acceso(p, st))
    if st == 404 and not out:
        out.append("web_404")
    return out


def _es_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%")[0].strip("[]")).is_loopback
    except ValueError:
        return True          # algo que no es una IP no se puede atribuir a nadie


class WebWatch:
    def __init__(self, cfg, alerter: core.Alerter, allow: core.Allow, banner: core.Banner, intel=None):
        self.cfg, self.alerter, self.allow, self.banner, self.intel = cfg, alerter, allow, banner, intel
        g = lambda k, d: cfg.getint("weblog", k, fallback=d)
        self.win, self.n404, self.nlogin, self.nattack, self.nsondeo = g("window", 600), g("scan_404", 30), g("login_fail", 15), g("attack_hits", 3), g("probe_hits", 8)
        self.ban_on = cfg.getboolean("weblog", "ban", fallback=True)
        self.hits: dict[tuple, collections.deque] = collections.defaultdict(collections.deque)
        self.fired: dict[tuple, float] = {}
        self.pos: dict[str, tuple[int, int]] = {}
        self.max_ips = max(100, g("max_ips", 20000))          # contadores (IP + clase de ataque) que se recuerdan a la vez; pasado esto se olvidan los más viejos
        self._purga_t = 0.0
        self.proxies = []
        for x in core.csv(cfg.get("weblog", "proxies", fallback="")):
            try:
                self.proxies.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                pass          # una entrada mal escrita no debe tumbar la vigilancia

    def es_proxy(self, ip: str) -> bool:
        """¿Es un proxy en que se confía (el propio equipo o uno de «proxies»)? Su X-Forwarded-For es creíble y él nunca se bloquea."""
        try:
            a = ipaddress.ip_address(ip.split("%")[0].strip("[]"))
        except ValueError:
            return False
        return a.is_loopback or any(a in n for n in self.proxies if n.version == a.version)

    def declarado(self, ip: str) -> bool:
        """¿El usuario lo escribió en «proxies»? Solo de esos se acepta bloquear al visitante que dicen."""
        try:
            a = ipaddress.ip_address(ip.split("%")[0].strip("[]"))
        except ValueError:
            return False
        return any(a in n for n in self.proxies if n.version == a.version)

    def cliente(self, r: dict) -> str | None:
        """La IP del visitante real. Si la línea viene de un proxy en que se confía y trae X-Forwarded-For, es la última dirección de esa lista que no
        sea otro proxy de confianza (las anteriores las puede inventar el visitante). Sin eso, un proxy no dice quién es el visitante: None."""
        if not self.es_proxy(r["ip"]):
            return r["ip"]
        for ip in reversed(r.get("xff") or []):
            if not self.es_proxy(ip):
                return ip
        return None

    def paths(self) -> list[str]:
        out = []
        for pat in core.csv(self.cfg.get("weblog", "paths", fallback="")):
            out += glob.glob(pat)
        return sorted({p for p in out if os.path.isfile(p)})

    def _purga(self, t: float) -> None:
        """Cada minuto olvida los contadores cuya ventana ya venció (y, si hay más de `max_ips`, los más viejos): sin esto cada visitante se queda en memoria."""
        if t - self._purga_t < 60 and len(self.hits) <= self.max_ips:
            return
        self._purga_t = t
        podar(self.hits, lambda k, q: not q or t - q[-1] > (60 if k[1] == "web_404" else self.win), lambda q: q[-1] if q else 0, self.max_ips)
        podar(self.fired, lambda k, ts: t - ts > self.win, lambda ts: ts, self.max_ips)

    def _count(self, ip: str, kind: str, t: float) -> int:
        self._purga(t)
        q = self.hits[(ip, kind)]
        q.append(t)
        window = 60 if kind == "web_404" else self.win
        while q and t - q[0] > window:
            q.popleft()
        return len(q)

    def feed(self, line: str, t: float | None = None) -> list[str]:
        """Analiza una línea del registro; devuelve los tipos de ataque que disparó una alerta."""
        r = parse(line)
        if not r or _es_loopback(r["ip"]) and not r["xff"]:
            return []        # loopback: casi siempre es un proxy inverso local, y ahí se mezclan todos los visitantes bajo una sola dirección
        cliente = self.cliente(r)
        if cliente is None:
            return []        # un proxy sin X-Forwarded-For: no se sabe quién es el visitante, y culpar al proxy bloquearía a todos
        if cliente != r["ip"]:
            r["via"], r["ip"] = r["ip"], cliente
            r["sin_bloqueo"] = not self.declarado(r["via"])          # un loopback que el usuario no declaró: su X-Forwarded-For lo puede escribir cualquiera del equipo
        t = t if t is not None else core.now()
        fired = []
        for kind in classify(r):
            n = self._count(r["ip"], kind, t)
            limit = {"web_rce": 1, "web_escaner": 1, "web_404": self.n404, "web_login": self.nlogin, "web_login_redir": self.nlogin * REDIRIGE_MAS,
                     "web_sondeo": self.nsondeo}.get(kind, self.nattack)
            if self.intel and not self.allow.sin_expediente(r["ip"], kind) and kind not in ("web_404", "web_login_redir"):          # una redirección suelta puede ser alguien entrando
                self.intel.attempt(r["ip"], kind, port=80, proto="tcp", detail=f"{r['method']} {r['raw'][:120]} → {r['status']}")
            if n >= limit and t - self.fired.get((r["ip"], kind), 0) > self.win:
                self.fired[(r["ip"], kind)] = t
                tipo = "web_login" if kind == "web_login_redir" else kind
                fired.append(tipo)
                self._alert(r, tipo, n)
        return fired

    LABEL = {"web_rce": "intento de ejecutar comandos", "web_sqli": "inyección SQL", "web_traversal": "salir de la carpeta del sitio (../)", "web_xss": "inyección de scripts (XSS)",
             "web_secretos": "búsqueda de archivos secretos (.env, .git, copias de seguridad)", "web_escaner": "escáner de vulnerabilidades", "web_sondeo": "búsqueda de paneles de administración",
             "web_login": "fuerza bruta de inicio de sesión", "web_404": "ráfaga de páginas inexistentes (escaneo)"}

    def _alert(self, r: dict, kind: str, n: int) -> None:
        via = f" (a través del proxy {r['via']})" if r.get("via") else ""
        if r.get("sin_bloqueo"):
            via = f" (a través del proxy local {r['via']}; no se bloquea: para bloquear, decláralo en [weblog] proxies)"
        claro = kind in self.allow.CLAROS
        bloquea = self.ban_on and not self.es_proxy(r["ip"]) and not r.get("sin_bloqueo")          # nunca se bloquea un proxy: detrás de una CDN sería cortar el sitio a todos
        graves = kind in ("web_rce", "web_sqli", "web_traversal", "web_escaner", "web_login")
        self.alerter.emit("high" if graves else "medium", "web", kind, f"{self.LABEL[kind].capitalize()} desde {r['ip']} ({n} vez/veces): {r['method']} {r['raw'][:100]} → {r['status']}{via}{self.allow.nota_proteccion(r['ip'], claro=claro and bloquea)}",
                          key=f"web:{kind}:{r['ip']}:{int(core.now() // 3600)}", ip=r["ip"], path=r["raw"][:160], status=r["status"])
        if bloquea:
            self.banner.ban(r["ip"], f"ataque web: {self.LABEL[kind]}", claro=claro)

    def follow(self, stop=lambda: False, poll: float = 1.0) -> None:
        """Sigue los registros como `tail -F` (aguanta la rotación) y analiza solo lo nuevo."""
        for p in self.paths():
            try:
                st = os.stat(p); self.pos[p] = (st.st_ino, st.st_size)
            except OSError:
                pass
        while not stop():
            for p in self.paths():
                try:
                    st = os.stat(p)
                    ino, off = self.pos.get(p, (st.st_ino, 0))
                    if ino != st.st_ino or st.st_size < off:
                        off = 0                                    # el registro rotó
                    if st.st_size > off:
                        with open(p, "r", encoding="utf-8", errors="replace") as f:
                            f.seek(off)
                            for ln in f.read(5_000_000).splitlines():
                                self.feed(ln)
                            off = f.tell()
                    self.pos[p] = (st.st_ino, off)
                except OSError:
                    pass
            time.sleep(poll)
