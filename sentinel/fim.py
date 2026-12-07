"""Vigilante de integridad: compara el estado de archivos críticos contra una referencia (SHA-256, permisos, dueño) y busca puertas traseras web."""
from __future__ import annotations

import bisect
import contextlib
import fcntl
import fnmatch
import glob
import hashlib
import importlib.util
import marshal
import os
import pwd
import re
import stat
import time

from . import core, excepciones, malware, pkgcheck, plataforma, trabajo

CRITICAL = [r"^/etc/(passwd|master\.passwd|shadow|gshadow|group|sudoers)(\.|$)", r"^/etc/sudoers\.d/", r"/\.ssh/authorized_keys2?$", r"^/etc/ld\.so\.preload$", r"^/etc/pam\.d/", r"^/root/\.ssh/",
            # módulos PAM (cargan en cada inicio de sesión) y configuración del cargador de librerías: equivalen a /etc/pam.d y a ld.so.preload
            r"^/(usr/)?lib(64)?/([^/]+/)?security/", r"^/etc/ld\.so\.conf(\.d/|$)"]
HIGH = [r"^/etc/ssh/", r"^/usr/local/(s)?bin/", r"^/etc/systemd/system/", r"^/etc/cron", r"^/etc/rc\.local$", r"^/opt/sentinel", r"^/etc/profile", r"^/etc/environment$",
        r"/\.(bashrc|profile|bash_profile|bash_login|zshrc)$", r"/\.config/autostart/", r"/\.config/systemd/user/",
        r"^/var/spool/cron/", r"^/etc/(bash\.bashrc|bashrc|zshrc|zshenv|zprofile|zlogin)$", r"^/etc/zsh/", r"^/etc/xdg/autostart/", r"^/etc/init\.d/", r"^/etc/update-motd\.d/", r"^/etc/apt/apt\.conf\.d/",
        r"^/etc/udev/rules\.d/", r"^/etc/modprobe\.d/", r"^/etc/modules-load\.d/", r"^/etc/crowdsec/", r"^/etc/ufw/", r"^/etc/hosts$", r"^/etc/sentinel/", r"/\.ssh/",
        # macOS (ya normalizadas sin /private): programas de arranque, tareas programadas y la llave del administrador
        r"^/Library/Launch(Daemons|Agents)/", r"^/Users/[^/]+/Library/LaunchAgents/", r"^/var/at/tabs/", r"^/etc/periodic/", r"^/var/root/\.ssh/"]

# Firmas de puertas traseras y shells inversas (patrones comunes, no exhaustivos).
SIGNATURES = {
    "php: eval de datos codificados": re.compile(rb"eval\s*\(\s*(?:base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(", re.I),
    "php: ejecución de comandos desde la petición": re.compile(rb"(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I),
    "php: eval de la petición": re.compile(rb"eval\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.I),
    "php: asserts con la petición": re.compile(rb"assert\s*\(\s*\$_(?:GET|POST|REQUEST)", re.I),
    "shell inversa (/dev/tcp)": re.compile(rb"/dev/tcp/\d{1,3}(?:\.\d{1,3}){3}/\d+"),
    "shell inversa (bash -i)": re.compile(rb"bash\s+-i\s+>&\s*/dev/tcp/"),
    "shell inversa (nc -e)": re.compile(rb"\bn(?:c|cat)\b[^\n]{0,40}\s-e\s+/bin/(?:ba)?sh"),
    "python: shell inversa": re.compile(rb"socket\.socket\([^)]{0,200}\)[\s\S]{0,200}(?:pty\.spawn|os\.dup2)"),
    "descarga y ejecución (curl|sh)": re.compile(rb"(?:curl|wget)\s+[^\n|;]{4,200}\|\s*(?:ba)?sh"),
}


# Lugares de persistencia de Linux que se vigilan siempre (se suman a «paths» del usuario; no se reemplazan con él).
PERSISTENCIA_LINUX = [
    "/var/spool/cron/crontabs", "/etc/cron.weekly", "/etc/cron.monthly",
    "/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", "/etc/zsh", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/zlogin",      # Debian guarda los de zsh en /etc/zsh; Fedora, en /etc
    "/root/.bashrc", "/root/.profile", "/root/.bash_profile", "/root/.bash_login", "/root/.zshrc", "/root/.config/systemd/user", "/root/.config/autostart",
    "/home/*/.bashrc", "/home/*/.profile", "/home/*/.bash_profile", "/home/*/.bash_login", "/home/*/.zshrc", "/home/*/.config/systemd/user",
    "/etc/xdg/autostart", "/etc/init.d",
    "/etc/update-motd.d", "/etc/apt/apt.conf.d", "/etc/udev/rules.d", "/etc/modprobe.d", "/etc/modules-load.d", "/etc/ld.so.conf.d", "/etc/ld.so.conf",
    "/lib/*/security", "/usr/lib/*/security", "/lib/security", "/usr/lib64/security", "/lib64/security",      # las dos últimas: Fedora y RHEL
]
SIN_VALOR = ("nologin", "false", "sync", "shutdown", "halt")


def _cuentas_con_shell() -> list[str]:
    """Carpeta .ssh de las cuentas que pueden entrar con un shell válido y viven fuera de /home y /root (las de /home ya van con comodín)."""
    try:
        with open("/etc/shells", encoding="utf-8", errors="replace") as fh:
            validos = {l.strip() for l in fh if l.strip().startswith("/")}
    except OSError:
        validos = set()
    out = set()
    for u in pwd.getpwall():
        sh = u.pw_shell or ""
        if not sh or os.path.basename(sh) in SIN_VALOR or (validos and sh not in validos):
            continue
        h = (u.pw_dir or "").rstrip("/")
        if not h or h == "/root" or h.startswith("/home/") or not os.path.isdir(h):
            continue
        out.add(h + "/.ssh")
    return sorted(out)


def persistencia(cfg) -> tuple[list[str], list[str]]:
    """(rutas fijas, rutas según las cuentas del equipo) de persistencia a vigilar, ya sin las que el usuario quitó. En macOS no se aplica (otra tarea)."""
    if plataforma.ES_MAC or not cfg.getboolean("fim", "persistencia", fallback=True):
        return [], []
    quitar = core.csv(cfg.get("fim", "persistencia_quitar", fallback=""))

    def queda(r: str) -> bool:
        return not any(fnmatch.fnmatch(r, q) for q in quitar)
    return [r for r in PERSISTENCIA_LINUX if queda(r)], [r for r in _cuentas_con_shell() if queda(r)]


def raices(cfg) -> list[str]:
    """Todo lo que se vigila: las rutas del usuario, la persistencia de Linux y las carpetas web. Lo que no existe se ignora."""
    fijas, cuentas = persistencia(cfg)
    base = expand(core.csv(cfg.get("fim", "paths", fallback="")) + core.csv(cfg.get("fim", "www", fallback="")))
    vistos = {os.path.realpath(r) for r in base}
    extra = []
    for r in expand(fijas + cuentas):
        real = os.path.realpath(r)       # en distribuciones con /lib → /usr/lib la misma carpeta de PAM aparecería dos veces
        if real not in vistos:
            vistos.add(real)
            extra.append(r)
    return sorted(set(base) | set(extra))


def raices_declaradas(cfg) -> list[str]:
    """Todo lo que la configuración manda vigilar, exista o no hoy (las rutas con comodín quedan sin expandir). Sirve para saber
    qué parte de la referencia le corresponde a esta revisión: si una raíz entera desapareció, lo suyo se avisa como borrado."""
    fijas, cuentas = persistencia(cfg)
    return core.csv(cfg.get("fim", "paths", fallback="")) + core.csv(cfg.get("fim", "www", fallback="")) + fijas + cuentas


def alcance(raices: list[str], declaradas: list[str]):
    """Función «¿está esta ruta dentro de alguna raíz que se revisa?»: las que existen hoy (`raices`) o las declaradas, existan o no."""
    con_comodin = [d.rstrip("/") for d in declaradas if any(c in d for c in "*?[")]
    literales = tuple(r.rstrip("/") + "/" for r in raices) + tuple(d.rstrip("/") + "/" for d in declaradas if not any(c in d for c in "*?["))
    patrones = [(d.count("/"), d) for d in con_comodin]

    def dentro(p: str) -> bool:
        if p.startswith(literales) or p + "/" in literales:
            return True
        return any(fnmatch.fnmatchcase("/".join(p.split("/")[:n + 1]), d) for n, d in patrones)      # solo se llega aquí con lo que no está en ninguna raíz actual
    return dentro


def normalizar(path: str) -> str:
    """En macOS /etc, /var y /tmp son enlaces a /private/...: se quita ese prefijo para que /private/etc/sudoers valga como /etc/sudoers."""
    for d in ("/private/etc", "/private/var", "/private/tmp"):
        if path == d or path.startswith(d + "/"):
            return path[len("/private"):]
    return path


def classify(path: str, www: list[str]) -> str:
    path = normalizar(path)
    if any(re.search(p, path) for p in CRITICAL):
        return "critical"
    if any(re.search(p, path) for p in HIGH):
        return "high"
    if any(path.startswith(w.rstrip("/") + "/") for w in www):
        return "medium"
    return "medium"


def expand(paths: list[str]) -> list[str]:
    out: list[str] = []
    for p in paths:
        hit = glob.glob(p) if any(c in p for c in "*?[") else [p]
        out += [h for h in hit if os.path.lexists(h)]
    return sorted(set(out))


def _tipo(st: os.stat_result) -> str:
    """f archivo regular, d carpeta, l enlace, p tubo (FIFO), s socket, c dispositivo de caracteres, b de bloques, o otro."""
    m = st.st_mode
    for ok, t in ((stat.S_ISREG, "f"), (stat.S_ISDIR, "d"), (stat.S_ISLNK, "l"), (stat.S_ISFIFO, "p"), (stat.S_ISSOCK, "s"), (stat.S_ISCHR, "c"), (stat.S_ISBLK, "b")):
        if ok(m):
            return t
    return "o"


NOMBRE_TIPO = {"f": "archivo", "d": "carpeta", "l": "enlace", "p": "tubo (FIFO)", "s": "socket", "c": "dispositivo de caracteres", "b": "dispositivo de bloques", "o": "archivo especial"}


PARCIAL_BLOQUE = 1 << 20
CACHE_REFERENCIA = 300          # segundos que la vigilancia en vivo conserva en memoria la referencia ya leída (y su índice) sin usarla
LISTA_RAFAGA = 300             # rutas que se anotan en el aviso de una ráfaga (lo que «Esto es normal» puede aceptar)
ESPERA_CANDADO = 60            # segundos que se espera el candado de la referencia antes de rendirse


def _huella_parcial(path: str, st: os.stat_result) -> str:
    """Huella barata de un archivo grande: SHA-256 de su primer y su último MiB más el tamaño (no ve un cambio en el medio, pero sí
    uno al principio o al final, y el cambio de ctime ya obliga a recalcularla)."""
    f = core.abrir_regular(path, st)
    if f is None:
        return "(ilegible)"
    try:
        with f:
            h = hashlib.sha256(str(st.st_size).encode())
            h.update(f.read(PARCIAL_BLOQUE))
            if st.st_size > 2 * PARCIAL_BLOQUE:
                f.seek(st.st_size - PARCIAL_BLOQUE)
                h.update(f.read(PARCIAL_BLOQUE))
            return h.hexdigest()
    except OSError:
        return "(ilegible)"


def _entry(path: str, st: os.stat_result, hash_max: int, old: dict | None, rehash: bool) -> dict:
    e = {"mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid, "size": st.st_size, "mtime": st.st_mtime_ns, "ctime": st.st_ctime_ns, "ino": st.st_ino, "type": _tipo(st)}
    if e["type"] == "l":
        try:
            e["link"] = os.readlink(path)
        except OSError:
            pass
    elif e["type"] == "f":
        igual = bool(old) and not rehash and (old.get("size"), old.get("mtime"), old.get("ctime"), old.get("ino")) == (e["size"], e["mtime"], e["ctime"], e["ino"])
        # «igual» exige también el ctime: la fecha de modificación se puede devolver con `touch`, el ctime no. Una referencia vieja sin ctime
        # nunca es «igual»: se recalcula una vez y queda completa (si el contenido no cambió, no sale ningún aviso).
        if st.st_size > hash_max or hash_max <= 0:
            e["sha"] = "(grande)"
            if hash_max > 0:                         # con hash_max=0 (vigilancia rápida) no se lee nada
                if igual and old.get("parcial"):
                    e["parcial"] = old["parcial"]
                else:
                    e["parcial"] = _huella_parcial(path, st)
        elif igual and old.get("sha"):
            e["sha"] = old["sha"]
        else:
            h = hashlib.sha256()
            f = core.abrir_regular(path, st)         # solo archivos regulares: un tubo o un dispositivo no se abre ni se lee
            if f is None:
                e["sha"] = "(ilegible)"
            else:
                try:
                    with f:
                        for blk in iter(lambda: f.read(1 << 20), b""):
                            h.update(blk)
                    e["sha"] = h.hexdigest()
                except OSError:
                    e["sha"] = "(ilegible)"
    return e


def _es_del_agente_ssh(path: str, st: os.stat_result) -> bool:
    """OpenSSH reciente (el de macOS 26) crea y borra en ~/.ssh/agent los «sockets» de cada sesión. Se ignoran la carpeta
    y los sockets, que no guardan nada; un archivo cualquiera que aparezca ahí dentro sí se avisa."""
    if stat.S_ISDIR(st.st_mode):
        return path.endswith("/.ssh/agent")
    return stat.S_ISSOCK(st.st_mode) and "/.ssh/agent/" in path


# carpetas excluidas de un sitio web en las que igual se mira el código: ahí suben o esconden las puertas traseras
CODIGO_EN = "*/uploads/*,*/cache/*,*/vendor/*"
DE_TERCEROS = ("*/cache/*", "*/vendor/*")             # cambian solas y a montones: solo se avisa si el contenido es de puerta trasera
CONFIG_WEB = (".htaccess", ".user.ini")               # permiten ejecutar como código lo que no lo parece


def coincide(p: str, patrones) -> bool:
    # «*/.git/*» incluye también la carpeta .git en sí
    return any(fnmatch.fnmatch(p, x) or fnmatch.fnmatch(p + "/", x) for x in patrones)


def snapshot(roots: list[str], excludes: list[str], hash_max: int, old: dict | None = None, rehash: bool = False, max_files: int = 300000, codigo=None, recursivo: bool = True) -> dict:
    """Recorre las rutas sin seguir enlaces simbólicos y devuelve {ruta: atributos}. Con `recursivo=False` una carpeta se anota sola, sin lo que tiene dentro.

    `codigo(ruta, es_carpeta)`: dentro de lo excluido, qué se mira igualmente (las carpetas se recorren pero no se anotan)."""
    snap: dict[str, dict] = {}
    old = old or {}

    def skip(p: str, es_dir: bool) -> bool:
        return coincide(p, excludes) and not (codigo and codigo(p, es_dir))

    def add(p: str) -> None:
        if len(snap) >= max_files:
            return
        try:
            st = os.lstat(p)
        except OSError:
            return
        es_dir = stat.S_ISDIR(st.st_mode)
        if coincide(p, excludes) and (es_dir or skip(p, es_dir)):
            return
        if _es_del_agente_ssh(p, st):
            return
        snap[p] = _entry(p, st, hash_max, old.get(p), rehash)

    def walk(raiz: str) -> None:
        pila = [raiz]              # sin recursión: una torre de carpetas anidadas no puede romper la revisión
        while pila:
            d = pila.pop()
            add(d)
            try:
                with os.scandir(d) as it:
                    for de in it:
                        p = de.path
                        try:
                            es_dir = de.is_dir(follow_symlinks=False)
                            if skip(p, es_dir):
                                continue
                            if es_dir:
                                pila.append(p)
                            else:
                                add(p)
                        except OSError:
                            continue
            except OSError:
                continue

    for r in roots:
        if recursivo and os.path.isdir(r) and not os.path.islink(r):
            walk(r)
        else:
            add(r)
    return snap


def _huella_rapida(e: dict | None):
    if e is None:
        return None
    if e["type"] == "d":
        return ("d", e["mode"], e["uid"], e["gid"], e["ino"])      # la fecha y el tamaño de una carpeta cambian con cada archivo que entra o sale (aunque esté excluido): esos archivos ya se avisan solos
    return (e["type"], e["mode"], e["uid"], e["gid"], e["size"], e["mtime"], e.get("ctime"), e["ino"], e.get("link"))


def cambios_rapidos(roots: list[str], excludes: list[str], prev: dict | None, max_files: int = 300000, codigo=None) -> tuple[set[str], dict]:
    """Vigilancia en vivo por sondeo (para macOS, que no tiene inotify): compara solo los metadatos (tipo, permisos, dueño, tamaño, fecha, inodo), sin leer ni hashear archivos.
    Devuelve (rutas que cambiaron desde la vez anterior, foto actual). La primera vez (prev=None) no hay con qué comparar y devuelve un conjunto vacío."""
    now = snapshot(roots, excludes, 0, max_files=max_files, codigo=codigo)       # hash_max=0: nunca calcula SHA-256
    if prev is None:
        return set(), now
    return {p for p in set(prev) | set(now) if _huella_rapida(prev.get(p)) != _huella_rapida(now.get(p))}, now


CAMBIOS = ("added", "removed", "modified", "perm", "owner", "type", "link", "setuid")


def diff(old: dict, new: dict, www: list[str] | None = None) -> list[dict]:
    """Diferencias entre dos fotos. Cada una: {kind, path, sev, detail}."""
    www = www or []
    out = []
    for p in sorted(set(old) | set(new)):
        o, n = old.get(p), new.get(p)
        sev = classify(p, www)
        if o is None:
            d = {"f": "archivo nuevo", "d": "carpeta nueva", "l": "enlace nuevo"}.get(n["type"]) or f"{NOMBRE_TIPO.get(n['type'], 'archivo especial')} nuevo"
            if n["mode"] & 0o6000 and n["type"] == "f":
                out.append({"kind": "setuid", "path": p, "sev": "critical", "detail": f"archivo nuevo con permiso SUID/SGID ({oct(n['mode'])})"})
            elif n["type"] != "d":
                out.append({"kind": "added", "path": p, "sev": sev, "detail": d})
            else:
                out.append({"kind": "added", "path": p, "sev": "low" if sev == "medium" else sev, "detail": d})
        elif n is None:
            out.append({"kind": "removed", "path": p, "sev": sev if sev in ("critical", "high") else "medium", "detail": "eliminado (el archivo ya no existe: se borró o se reemplazó)"})
        else:
            if o.get("type") != n.get("type"):
                out.append({"kind": "type", "path": p, "sev": "high" if sev == "medium" else sev, "detail": f"cambió de tipo ({o.get('type')} → {n.get('type')})"})
                continue
            if n["type"] == "f" and o.get("sha") != n.get("sha") and "(grande)" not in (o.get("sha"), n.get("sha")):
                out.append({"kind": "modified", "path": p, "sev": sev, "detail": "contenido modificado", "sha": n.get("sha")})
            elif n["type"] == "f" and n["size"] != o["size"] and n.get("sha") == "(grande)":
                out.append({"kind": "modified", "path": p, "sev": sev, "detail": f"tamaño cambió ({o['size']} → {n['size']})"})
            elif n["type"] == "f" and n.get("sha") == "(grande)" and o.get("parcial") and n.get("parcial") and o["parcial"] != n["parcial"] and "(ilegible)" not in (o["parcial"], n["parcial"]):
                out.append({"kind": "modified", "path": p, "sev": sev, "detail": "contenido modificado (archivo grande: cambió su principio o su final)"})
            if n["type"] == "l" and o.get("link") != n.get("link"):
                out.append({"kind": "link", "path": p, "sev": "high" if sev == "medium" else sev, "detail": f"enlace redirigido ({o.get('link')} → {n.get('link')})"})
            if (o["mode"] & 0o6000) != (n["mode"] & 0o6000) and n["mode"] & 0o6000:
                out.append({"kind": "setuid", "path": p, "sev": "critical", "detail": f"se activó SUID/SGID ({oct(o['mode'])} → {oct(n['mode'])})"})
            elif o["mode"] != n["mode"]:
                worse = bool(n["mode"] & 0o002) and not (o["mode"] & 0o002)
                out.append({"kind": "perm", "path": p, "sev": "high" if worse else "low" if sev == "medium" else sev, "detail": f"permisos {oct(o['mode'])} → {oct(n['mode'])}" + (" (ahora escribible por todos)" if worse else "")})
            if (o["uid"], o["gid"]) != (n["uid"], n["gid"]):
                out.append({"kind": "owner", "path": p, "sev": "high" if sev != "medium" else "medium", "detail": f"dueño {o['uid']}:{o['gid']} → {n['uid']}:{n['gid']}"})
    return out


def scan_content(path: str, exts: list[str], limit: int = 2_000_000, cfg=None) -> list[str]:
    """Busca firmas de puertas traseras en un archivo de aplicación web."""
    if os.path.splitext(path)[1].lstrip(".").lower() not in exts:
        return []
    f = core.abrir_regular(path, seguir_enlaces=True)       # un enlace a un archivo regular se revisa; a un tubo o a /dev/zero, no
    if f is None:
        return []
    try:
        with f:
            if os.fstat(f.fileno()).st_size > limit:
                return []
            data = f.read(limit + 1)                         # nunca más del tope, aunque el tamaño declarado mienta
    except OSError:
        return []
    if len(data) > limit:
        return []
    from . import webshell
    found = webshell.analyze(data)
    return found + [x for x in malware.scan(path, cfg) if x not in found]


# Los archivos de Sentinel mismo: si cambian durante una actualización de paquetes es la propia actualización, no un ataque.
SELF_DIRS = ("/opt/sentinel", "/etc/sentinel")
SELF_FILES = ("/usr/bin/sentinel", "/usr/local/bin/sentinel", "/usr/share/applications/sentinel", "/usr/share/icons/hicolor/scalable/apps/sentinel",
              "/etc/systemd/system/sentinel-", "/lib/systemd/system/sentinel-", "/usr/lib/systemd/system/sentinel-", "/etc/logrotate.d/sentinel")


def es_de_sentinel(path: str) -> bool:
    path = normalizar(path)
    if re.match(r"^/etc/systemd/system/[\w.-]+\.wants/sentinel-", path):       # enlaces que crea systemctl enable
        return True
    return any(path == d or path.startswith(d + "/") for d in SELF_DIRS) or path.startswith(SELF_FILES)


def package_activity(window: int = 300, log: str = "/var/log/dpkg.log") -> bool:
    """¿Se instaló o actualizó algún paquete hace poco? Es solo una pista: cualquiera con permiso de administrador puede hacer `touch`
    a ese registro, así que por sí sola NUNCA rebaja un aviso (ver `reclassify`: además el archivo debe coincidir con su paquete)."""
    try:
        return time.time() - os.path.getmtime(log) < window
    except OSError:
        return False


def coincide_con_sentinel(path: str) -> bool:
    """¿Es un archivo de Sentinel idéntico al que publica el paquete `sentinel` (`sentinel.md5sums`)? La configuración (/etc/sentinel)
    nunca: la edita su dueño y es justo lo que un atacante querría cambiar."""
    p = normalizar(path)
    if not es_de_sentinel(p) or p == "/etc/sentinel" or p.startswith("/etc/sentinel/"):
        return False
    return pkgcheck.coincide_con_paquete(p, "sentinel")


def coincide_con_conffile(path: str) -> bool:
    """¿Es un archivo de configuración de un paquete (dpkg `status`) idéntico al que instaló apt? Nunca /etc/sentinel: la edita su dueño."""
    p = normalizar(path)
    if p == "/etc/sentinel" or p.startswith("/etc/sentinel/"):
        return False
    return pkgcheck.coincide_con_conffile(p)


UNIDADES_DE_PAQUETE = ("/lib/systemd/system/", "/usr/lib/systemd/system/")


def enlace_a_unidad_de_paquete(path: str) -> bool:
    """¿Es un enlace de /etc/systemd/system (el que crea `deb-systemd-helper` o `systemctl enable`) cuyo destino es una unidad de
    /lib o /usr/lib/systemd/system que pkgcheck confirma idéntica a la de su paquete? Una unidad creada a mano, de ningún paquete,
    modificada o fuera de esas carpetas no vale. El destino se resuelve respecto de la carpeta del enlace."""
    p = normalizar(path)
    if not p.startswith("/etc/systemd/system/") or not os.path.islink(p):
        return False
    try:
        destino = os.readlink(p)
    except OSError:
        return False
    destino = os.path.normpath(os.path.join(os.path.dirname(p), destino))
    return destino.startswith(UNIDADES_DE_PAQUETE) and pkgcheck.is_pristine(destino)


# nombres con que dpkg deja un archivo a medio instalar; ningún programa los lee como configuración
SUFIJOS_DE_DPKG = (".dpkg-new", ".dpkg-tmp")


def es_temporal_de_dpkg(path: str) -> bool:
    """¿Es un temporal de dpkg en la configuración del sistema? Nunca en /etc/sentinel: ahí no instala ningún paquete."""
    p = normalizar(path)
    return p.startswith("/etc/") and not p.startswith("/etc/sentinel/") and p.endswith(SUFIJOS_DE_DPKG)


def copia_temporal_de_dpkg(path: str, tope: int = 2_000_000) -> bool:
    """¿Es un temporal de dpkg igual a su original en contenido, dueño y permisos? Entonces no agrega nada que no estuviera ya.

    Solo vale la copia exacta: un temporal distinto, sin original o con otros permisos conserva su gravedad."""
    if not es_temporal_de_dpkg(path):
        return False
    fotos = []
    for p in (path, path.rsplit(".", 1)[0]):
        try:
            st = os.lstat(p)
            fh = core.abrir_regular(p, st) if st.st_size <= tope else None
            if fh is None:
                return False
            with fh:
                fotos.append((st.st_mode, st.st_uid, st.st_gid, fh.read(tope + 1)))
        except OSError:
            return False
    return fotos[0] == fotos[1]


def reclassify(path: str, kind: str, sev: str, detail: str, pkg: bool, sigs: list, pristine: bool = False, de_sentinel: bool = False, conffile: bool = False,
               enlace_de_unidad: bool = False, copia_temporal: bool = False) -> tuple[str, str]:
    """Baja la gravedad de cambios que son esperables (la propia actualización de Sentinel, el firewall, apt) para que el informe solo muestre lo real.

    La actividad de paquetes (`pkg`) sola no baja nada: hace falta COMPROBAR que el archivo es el del paquete instalado (`pristine`, por
    pkgcheck), un archivo de configuración idéntico al que anotó dpkg (`conffile`), una copia temporal igual a su original (`copia_temporal`)
    o, en los de Sentinel, el de `sentinel.md5sums` (`de_sentinel`). Sin dpkg (Fedora, macOS, tarball) no se rebaja por esto."""
    if pkg and copia_temporal and not sigs and kind in ("modified", "added"):
        return "info", detail + " — temporal de apt, copia idéntica del archivo que ya existe (actualización de paquetes)"
    if pkg and kind == "removed" and es_temporal_de_dpkg(path):
        return "info", detail + " — temporal de apt que dpkg ya retiró (actualización de paquetes)"
    if pristine and not sigs and kind in ("modified", "added"):
        return "info", detail + " — coincide con el archivo oficial del paquete (no hay nada raro)"
    if pkg and conffile and not sigs and kind in ("modified", "added"):
        return "info", detail + " — archivo de configuración idéntico al que instaló el paquete (actualización de paquetes)"
    if pkg and de_sentinel and not sigs and kind in ("modified", "added", "perm", "owner"):
        return "info", detail + " (actualización de Sentinel: coincide con su paquete)"
    if kind in ("removed", "link", "type") and es_de_sentinel(path) and path.startswith("/etc/systemd/system/"):
        return "low", detail + " — copia antigua de un servicio de Sentinel; el paquete la reemplazó por la de /lib/systemd/system"
    if pkg and enlace_de_unidad and not sigs and kind in ("added", "link"):
        return "info", detail + " — servicio activado por apt: el enlace apunta a la unidad idéntica a la de su paquete (actualización de paquetes)"
    if re.match(r"^/etc/ufw/user6?\.rules$", path) and kind == "modified" and not sigs:
        return "low", detail + " — las reglas del firewall cambiaron; el módulo Firewall avisa con detalle qué regla se agregó o quitó"
    return sev, detail


def cache_verificada(path: str, dueno: int = 0, raiz: str = "") -> bool:
    """¿Esta caché de Python (.pyc) de Sentinel es exactamente la compilación de su .py? Entonces no hay nada que avisar.

    No se excluye la carpeta __pycache__: un .pyc alterado se ejecutaría como administrador, así que solo se acepta el que
    coincide con su código fuente. Solo se abre si es del administrador (marshal no debe leer datos de cualquiera).

    `raiz`: prefijo con que está montado el árbol (solo las pruebas): se quita para decidir si la ruta es de Sentinel."""
    carpeta, nombre = os.path.split(path)
    m = re.fullmatch(r"(\w+)\.cpython-\d+\.pyc", nombre)
    if not m or os.path.basename(carpeta) != "__pycache__" or not es_de_sentinel(path[len(raiz):] if raiz and path.startswith(raiz) else path):
        return False
    fuente = os.path.join(os.path.dirname(carpeta), m.group(1) + ".py")
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != dueno or st.st_mode & 0o022 or st.st_size > 8_000_000:
            return False
        fh = core.abrir_regular(path, st)
        if fh is None:
            return False
        with fh:
            datos = fh.read(st.st_size + 1)
        if datos[:4] != importlib.util.MAGIC_NUMBER:
            return False
        fh = core.abrir_regular(fuente, seguir_enlaces=True)
        if fh is None:
            return False
        with fh:
            codigo = compile(fh.read(8_000_000), fuente, "exec", dont_inherit=True, optimize=0)
        return marshal.loads(datos[16:]) == codigo
    except (OSError, ValueError, EOFError, TypeError, SyntaxError):
        return False


def es_rutina(path: str, kind: str, sev: str, pristine: bool, paquete: bool) -> bool:
    """¿Es un cambio normal que se puede aceptar en la referencia sin avisar? Solo cuando se puede comprobar:
    el archivo es el que publica su paquete, es la caché verificada de Sentinel, o es lo que dejó una actualización de Sentinel."""
    if kind == "removed" and paquete and es_temporal_de_dpkg(path):
        return True      # si se quedara en la referencia, volvería a avisarse como borrado cuando apt ya no esté en marcha
    if sev == "critical":
        return False
    if kind in ("added", "modified"):
        if pristine or cache_verificada(path):
            return True
        if kind == "added" and es_de_sentinel(path):
            if os.path.basename(path) == "__pycache__" and os.path.isdir(path):
                return True
            # el enlace que crea «systemctl enable» hacia un servicio que trae el paquete
            return paquete and os.path.islink(path) and pkgcheck.is_pristine(os.path.realpath(path))
        return False
    if kind == "removed" and es_de_sentinel(path):
        if "/__pycache__/" in path and path.endswith(".pyc") or path.endswith("/__pycache__"):
            return True
        # un archivo que la versión instalada ya no trae
        return pkgcheck.paquete_instalado("/opt/sentinel/bin/sentinel") and path.startswith("/opt/sentinel/") and not pkgcheck.pertenece(path)
    return False


def _ruta_ultima_revision() -> str:
    return os.path.join(core.state_dir(), "ultima_revision_fim.json")


def marcar_revision_completa() -> None:
    """El monitor anota cuándo terminó una revisión completa de archivos: así el temporizador de respaldo no repite el mismo trabajo."""
    try:
        core.atomic_write_json(_ruta_ultima_revision(), {"fin": core.now(), "pid": os.getpid()}, 0o644)
    except OSError:
        pass          # sin disco no se puede anotar: el temporizador hará su revisión, que es lo seguro


def revision_reciente(segundos: float) -> bool:
    """¿Terminó el monitor una revisión completa de archivos hace menos de `segundos`? (Una fecha del futuro no vale.)"""
    fin = (core.read_json(_ruta_ultima_revision(), {}) or {}).get("fin")
    if not isinstance(fin, (int, float)) or isinstance(fin, bool):
        return False
    return 0 <= core.now() - fin < segundos


def entradas_bajo(archivos: dict, claves: list[str], rutas: list[str]) -> dict:
    """Entradas de la referencia que son una de esas rutas o están dentro de ellas. `claves` son las de `archivos` ya ordenadas: con
    bisect cada ruta cuesta un par de búsquedas en vez de recorrer toda la referencia (con 193 000 entradas, 500 rutas tardaban 20 s)."""
    out: dict = {}
    for r in rutas:
        if r in archivos:
            out[r] = archivos[r]
        base = r.rstrip("/")
        ini = bisect.bisect_left(claves, base + "/")
        fin = bisect.bisect_left(claves, base + "0")          # «0» es el carácter que sigue a «/»: todo lo que empieza por «ruta/» queda entre los dos
        for p in claves[ini:fin]:
            out[p] = archivos[p]
    return out


def carpeta_de_rafaga(path: str) -> str:
    """Carpeta bajo la que se juntan los avisos repetidos: como mucho cuatro niveles (p. ej. /var/www/html/mi-sitio)."""
    partes = path.split("/")
    return "/".join(partes[:min(5, len(partes) - 1)]) or "/"


class Fim:
    def __init__(self, cfg, alerter: core.Alerter, allow: core.Allow):
        self.cfg, self.alerter, self.allow = cfg, alerter, allow
        self.path = os.path.join(core.state_dir(), "fim_baseline.json")
        self.www = core.csv(cfg.get("fim", "www", fallback=""))
        self.exts = [e.lower() for e in core.csv(cfg.get("fim", "www_exts", fallback="php"))]
        self.excludes = core.csv(cfg.get("fim", "excludes", fallback=""))
        self.hash_max = cfg.getint("fim", "hash_max_mb", fallback=64) * 1024 * 1024
        self.max_files = cfg.getint("fim", "max_files", fallback=300000)
        self._cache: list | None = None          # [huella del archivo, referencia, claves ordenadas, último uso]: solo para la vigilancia en vivo

    def codigo(self, p: str, es_dir: bool) -> bool:
        """¿Esta ruta excluida se mira igualmente porque puede esconder código en un sitio web?"""
        if not any(p.startswith(w.rstrip("/") + "/") for w in self.www):
            return os.path.basename(p) != ".DS_Store"          # los excludes son del mundo web: fuera de él (cron, PAM, perfiles…) se mira todo
        espiadas = self._codigo_en()
        if not coincide(p, espiadas):
            return False
        if coincide(p, [x for x in self.excludes if x not in espiadas]):
            return False
        nombre = os.path.basename(p).lower()
        return es_dir or nombre in CONFIG_WEB or os.path.splitext(nombre)[1].lstrip(".") in self.exts

    def roots(self) -> list[str]:
        return raices(self.cfg)

    def load(self) -> dict | None:
        return core.read_json(self.path)

    def _base_en_vivo(self) -> tuple[dict | None, list]:
        """Referencia y sus claves ordenadas para la vigilancia en vivo, que revisa tandas de rutas cada pocos segundos. Se leen y se
        ordenan una sola vez y se rehacen solas cuando el archivo cambia (lo escriba este proceso u otro) o pasan CACHE_REFERENCIA
        segundos sin usarse (con cientos de miles de entradas ocupan memoria). Quien las recibe no debe modificarlas."""
        try:
            st = os.stat(self.path)
        except OSError:
            self._cache = None
            return None, []
        huella = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        c, ahora = self._cache, time.monotonic()
        if c and c[0] == huella and ahora - c[3] < CACHE_REFERENCIA:
            c[3] = ahora
            return c[1], c[2]
        base = core.read_json(self.path)
        if not isinstance(base, dict) or not isinstance(base.get("files"), dict):
            self._cache = None
            return base, []
        claves = sorted(base["files"])
        self._cache = [huella, base, claves, ahora]
        return base, claves

    def init(self) -> int:
        snap = snapshot(self.roots(), self.excludes, self.hash_max, max_files=self.max_files, rehash=True, codigo=self.codigo)
        with self._candado():
            core.atomic_write_json(self.path, {"created": core.iso(), "epoch": core.now(), "files": snap, "codigo_en": self._codigo_en(), "persistencia": persistencia(self.cfg)[0]})
        self._meta(core.iso(), len(snap))
        return len(snap)

    @contextlib.contextmanager
    def _candado(self):
        """Candado entre procesos (monitor, «sentinel scan», «baseline accept»…) para todo el que escriba la referencia: de a uno.
        Espera hasta un minuto; si otro la tiene tomada más tiempo, falla con OSError (cada quien decide si reintenta en la próxima pasada)."""
        core.ensure_dir(core.state_dir(), 0o750)
        fd = os.open(os.path.join(core.state_dir(), "fim_baseline.lock"), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            limite = time.monotonic() + ESPERA_CANDADO
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > limite:
                        raise OSError("la referencia de integridad está en uso por otro proceso")
                    time.sleep(0.05)
            yield
        finally:
            os.close(fd)          # al cerrar el descriptor se suelta el candado

    def _actualizar(self, aplicar, crear: bool = False) -> dict | None:
        """Único camino para escribir la referencia. Bajo el candado la vuelve a leer del disco, `aplicar(disco)` le cambia SOLO lo
        de quien escribe (las rutas que absorbe, refresca o acepta) y se guarda. Así lo que otro proceso haya escrito mientras tanto
        (un «baseline accept» durante una revisión) no se pierde. Si `aplicar` devuelve False no se escribe nada.
        Devuelve la referencia escrita, o None si no había nada que escribir (o no hay referencia y `crear` es falso)."""
        with self._candado():
            disco = core.read_json(self.path)
            if not isinstance(disco, dict) or not isinstance(disco.get("files"), dict):
                if not crear:
                    return None
                disco = {"files": {}}
            if aplicar(disco) is False:
                return None
            core.atomic_write_json(self.path, disco)
            self._meta(disco.get("created", core.iso()), len(disco["files"]))
            return disco

    def _codigo_en(self) -> list[str]:
        return core.csv(self.cfg.get("fim", "codigo_en", fallback=CODIGO_EN))

    def _meta(self, created: str, count: int) -> None:
        """Resumen público de la referencia (la referencia completa es solo de root): lo lee el panel gráfico."""
        core.atomic_write_json(os.path.join(core.state_dir(), "fim_meta.json"), {"created": created, "count": count, "updated": core.iso()}, 0o644)

    def scan(self, paths: list[str] | None = None, deep: bool = False) -> list[dict]:
        """Compara con la referencia y registra los hallazgos. Con `paths` solo mira esas rutas (para el modo en vivo)."""
        if paths:
            base, claves = self._base_en_vivo()
        else:
            self._cache = None               # la revisión completa lee la referencia al día y no deja copia en memoria
            base, claves = self.load(), []
        if base is None:
            self.alerter.emit("medium", "fim", "sin_referencia", "No hay referencia de integridad: ejecuta «sentinel baseline init»", key="fim:sinref")
            return []
        old = base["files"]
        if paths:
            roots = [p for p in paths if os.path.lexists(p)]
            sub_old = entradas_bajo(old, claves, paths)
            new = snapshot(roots, self.excludes, self.hash_max, old=sub_old, rehash=True, max_files=self.max_files, codigo=self.codigo)
            old_view = sub_old
        else:
            roots = self.roots()
            new = snapshot(roots, self.excludes, self.hash_max, old=old, rehash=deep, max_files=self.max_files, codigo=self.codigo)
            declaradas = raices_declaradas(self.cfg)
            old.update(self._ampliar_referencia(base, new))
            dentro = alcance(roots, declaradas)
            old_view = {p: v for p, v in old.items() if p in new or dentro(p)}      # lo de una raíz borrada entera también cuenta: se avisa como eliminado
        found = diff(old_view, new, self.www)
        con_hallazgo = {f["path"] for f in found}
        al_dia = {p: old_view[p] for p in old_view if p in new and p not in con_hallazgo and old_view[p] != new[p]}      # sin aviso, pero con datos nuevos (ctime, huella parcial...)
        self._olvidar_resueltos((set(old_view) | set(new)) - {f["path"] for f in found})
        pkg = package_activity()
        malware.start_pass(self.cfg)
        propios = core.read_json(os.path.join(core.state_dir(), "self_changes.json"), {}) or {}
        mios = set(propios.get("paths", [])) if core.now() - propios.get("at", 0) < 900 else set()      # lo que Sentinel cambió al endurecer (últimos 15 min)
        results = []
        confianza = excepciones.Excepciones(self.cfg)
        aceptar_rutina = self.cfg.getboolean("ruido", "aceptar_oficiales", fallback=True)
        en_trabajo = trabajo.activo()
        pendientes: list[tuple[dict, str, str, list, bool]] = []
        for f in found:
            if self.allow.path_ignored(f["path"]):
                continue
            sev, detail = f["sev"], f["detail"]
            sigs = []
            if f["kind"] in ("added", "modified") and any(f["path"].startswith(w.rstrip("/") + "/") for w in self.www):
                sigs = scan_content(f["path"], self.exts, cfg=self.cfg)
                if sigs:
                    sev, detail = "critical", f"posible puerta trasera: {', '.join(sigs)}"
                elif f["kind"] == "added" and os.path.splitext(f["path"])[1].lstrip(".").lower() in self.exts:
                    sev = "high"; detail = "archivo ejecutable nuevo en carpeta web"
            pristine = f["kind"] in ("modified", "added") and not sigs and pkgcheck.is_pristine(f["path"])
            de_sentinel = pkg and not sigs and f["kind"] in ("modified", "added", "perm", "owner") and coincide_con_sentinel(f["path"])
            conffile = pkg and not sigs and not pristine and f["kind"] in ("modified", "added") and coincide_con_conffile(f["path"])
            enlace_de_unidad = pkg and not sigs and f["kind"] in ("added", "link") and enlace_a_unidad_de_paquete(f["path"])
            copia_temporal = pkg and not sigs and f["kind"] in ("added", "modified") and copia_temporal_de_dpkg(f["path"])
            sev, detail = reclassify(f["path"], f["kind"], sev, detail, pkg, sigs, pristine, de_sentinel, conffile, enlace_de_unidad, copia_temporal)
            if f["path"] in mios and not sigs:
                sev, detail = "info", detail + " (cambio hecho por Sentinel)"
            rutina = aceptar_rutina and not sigs and es_rutina(f["path"], f["kind"], f["sev"], pristine, pkg)
            if not sigs and f["sev"] != "critical" and f["kind"] != "setuid" and confianza.en_carpeta_de_trabajo(f["path"]):
                rutina = True
            if en_trabajo and not sigs and f["sev"] != "critical" and f["kind"] != "setuid" and not es_de_sentinel(f["path"]):
                rutina = True
            pendientes.append((f, sev, detail, sigs, rutina))
        if not paths and "codigo_en" not in base:
            pendientes = self._anotar_codigo_previo(base, new, pendientes)
        # un archivo solo se acepta si TODOS sus cambios son de rutina (si además cambió de dueño o permisos, se avisa)
        callados = {f["path"] for f, _, _, sigs, _ in pendientes if not sigs and f["kind"] != "setuid" and coincide(f["path"], self.excludes) and coincide(f["path"], DE_TERCEROS)
                    and not coincide(f["path"], ["*/uploads/*"]) and os.path.basename(f["path"]).lower() not in CONFIG_WEB}      # esos permiten ejecutar lo que no parece código
        callados -= {f["path"] for f, _, _, sigs, _ in pendientes if sigs or f["kind"] == "setuid"}
        pendientes = [x for x in pendientes if x[0]["path"] not in callados]
        if callados:
            self._absorber(new, sorted(callados))
        no_rutina = {f["path"] for f, _, _, _, rutina in pendientes if not rutina}
        aceptadas = []
        avisos = []
        for f, sev, detail, sigs, rutina in pendientes:
            if rutina and f["path"] not in no_rutina:
                aceptadas.append(f["path"])
                continue
            results.append(dict(f, sev=sev, detail=detail))
            avisos.append((f, sev, detail, sigs))
        for f, sev, detail, sigs in self._juntar(avisos):
            clave = f.get("sha") or hashlib.sha256(f["detail"].encode("utf-8", "surrogatepass")).hexdigest()[:12]
            clave += "." + sev          # si el mismo cambio sube de gravedad (p. ej. se quitó una rebaja) es un aviso nuevo, no un repetido
            self.alerter.emit(sev, "fim", f["kind"], f"{f['path']}: {detail}", key=f"fim:{f['kind']}:{f['path']}:{clave}", path=f["path"], detail=detail, signatures=sigs)
        if aceptadas:
            lista = sorted(set(aceptadas))
            self._absorber(new, lista)
            if en_trabajo:       # cada tanda queda anotada con sus rutas: es el registro de lo que cambió durante el trabajo
                self.alerter.emit("info", "fim", "trabajo", f"Modo trabajo: {len(lista)} cambio(s) aceptados sin alertar", key=f"fim:trabajo:{core.now()}", paths=lista[:100])
                self._refrescar(al_dia, new)
                return results
            self.alerter.emit("info", "fim", "rutina", f"{len(set(aceptadas))} cambio(s) de rutina o exceptuados (paquetes oficiales, cachés comprobadas o carpetas de trabajo): aceptados en la referencia", key=f"fim:rutina:{int(core.now() // 86400)}", paths=sorted(set(aceptadas))[:20])
        self._refrescar(al_dia, new)
        return results

    def _refrescar(self, al_dia: dict, new: dict) -> None:
        """Completa en la referencia las entradas SIN hallazgo cuyos datos cambiaron sin que haya nada que avisar (una referencia de
        una versión anterior sin ctime, un ctime que cambió por un chmod de ida y vuelta...). Si no, cada pasada las recalcularía.

        Bajo el candado vuelve a leer la referencia del disco y solo toca una ruta si su entrada sigue siendo la misma con la que se
        comparó (así no pisa un «baseline accept» hecho mientras corría la revisión). Si no hay nada que refrescar, no escribe."""
        if not al_dia:
            return

        def aplicar(disco: dict):
            archivos = disco["files"]
            hechos = [p for p, viejo in al_dia.items() if archivos.get(p) == viejo]
            if not hechos:
                return False
            for p in hechos:
                archivos[p] = new[p]
            disco["updated"] = core.iso()
        try:
            self._actualizar(aplicar)
        except OSError:
            pass          # sin disco no se puede completar: la próxima pasada lo intenta otra vez

    def _ampliar_referencia(self, base: dict, new: dict) -> dict:
        """Una ruta de persistencia que esta referencia aún no conocía (p. ej. tras actualizar Sentinel) entra en silencio la primera vez:
        sus archivos de hoy son el punto de partida, no «archivos nuevos». Desde la siguiente revisión cualquier cambio se avisa."""
        fijas, cuentas = persistencia(self.cfg)
        conocidas = base.get("persistencia")
        if conocidas is None:               # referencia anterior a esta función: todo lo de persistencia es nuevo (también las .ssh de otras cuentas)
            pendientes = fijas + cuentas
        else:
            pendientes = [r for r in fijas if r not in conocidas]
            if not pendientes and conocidas == fijas:
                return {}
        añadidos: dict = {}
        scope = tuple(r.rstrip("/") for r in expand(pendientes))

        def aplicar(disco: dict):
            files = disco["files"]
            for p, v in new.items():
                if p not in files and any(p == r or p.startswith(r + "/") for r in scope):
                    files[p] = v
                    añadidos[p] = v
            disco["persistencia"] = fijas
        try:
            self._actualizar(aplicar)
        except OSError:
            pass
        if añadidos:
            self.alerter.emit("info", "fim", "referencia_ampliada", f"Se empezaron a vigilar más lugares de persistencia: {len(añadidos)} archivo(s) añadidos a la referencia sin alertar", key=f"fim:ampliada:{int(core.now())}")
        return añadidos      # quien llama los suma a lo que conoce: no son «archivos nuevos»

    def _anotar_codigo_previo(self, base: dict, new: dict, pendientes: list) -> list:
        """Primera revisión completa con una referencia de antes de mirar «uploads», «cache» y «vendor»: lo que ya estaba ahí y no parece
        una puerta trasera se anota con un solo aviso (de uno en uno serían miles). Devuelve lo que sí se trata como cambio."""
        graves = {f["path"] for f, _, _, sigs, _ in pendientes if sigs or f["kind"] == "setuid"}
        previos = {f["path"] for f, _, _, _, _ in pendientes if f["kind"] == "added" and coincide(f["path"], self.excludes)} - graves
        self._absorber(new, sorted(previos), codigo_en=self._codigo_en())
        if previos:
            self.alerter.emit("medium", "fim", "codigo_previo", f"{len(previos)} archivo(s) de código que ya estaban en carpetas que antes no se revisaban (uploads, cache, vendor) quedaron anotados en la referencia: revisa que sean tuyos",
                              key="fim:codigo_previo", paths=sorted(previos)[:100])
        return [x for x in pendientes if x[0]["path"] not in previos]

    def _olvidar_resueltos(self, iguales: set) -> None:
        """Lo que vuelve a coincidir con la referencia (se deshizo o se aceptó) deja de contar como «ya avisado»: un cambio nuevo se avisa."""
        def sobra(clave: str) -> bool:
            partes = clave.split(":", 2)
            return len(partes) == 3 and partes[0] == "fim" and (partes[1] in CAMBIOS or partes[1] == "rafaga_alta") and partes[2].rsplit(":", 1)[0] in iguales
        self.alerter.olvidar(sobra)
        ruta = os.path.join(core.state_dir(), "rafagas.json")
        memoria = core.read_json(ruta, {}) or {}
        cambiada = False
        for ident, grupo in list(memoria.items()):
            vistos = grupo.get("vistos", {})
            sobran = [h for h, v in vistos.items() if v[0] in iguales]
            for huella in sobran:
                del vistos[huella]; cambiada = True
            if sobran and not vistos:          # se deshizo la tanda entera: la próxima es otra, aunque llegue enseguida
                del memoria[ident]
        if cambiada:
            try:
                core.atomic_write_json(ruta, memoria)
            except OSError:
                pass

    def _juntar_altos(self, avisos: list) -> list:
        """Una ráfaga de avisos ALTOS en la misma carpeta y la misma pasada (más de `agrupar_altos_desde`, por defecto 5: un chown -R sobre /etc/ssh,
        una copia en /usr/local/bin) sale como un solo aviso con la lista de rutas, y no como decenas de avisos iguales. Lo crítico y las
        puertas traseras nunca se agrupan. Devuelve los avisos que siguen uno por uno."""
        tope = self.cfg.getint("ruido", "agrupar_altos_desde", fallback=5)
        if tope <= 0:
            return avisos
        grupos: dict[str, list] = {}
        for a in avisos:
            if not a[3] and a[1] == "high":
                grupos.setdefault(carpeta_de_rafaga(a[0]["path"]), []).append(a)
        sueltos = [a for a in avisos if a[3] or a[1] != "high" or len(grupos[carpeta_de_rafaga(a[0]["path"])]) <= tope]
        for carpeta, lista in grupos.items():
            if len(lista) <= tope:
                continue
            rutas = sorted(a[0]["path"] for a in lista)
            tipos = {}
            for a in lista:
                tipos[a[0]["kind"]] = tipos.get(a[0]["kind"], 0) + 1
            nombre = {"owner": "de dueño", "perm": "de permisos", "added": "archivos nuevos", "modified": "de contenido", "removed": "eliminados", "type": "de tipo", "link": "de enlace"}
            resumen = ", ".join(f"{n} {nombre.get(k, k)}" for k, n in sorted(tipos.items(), key=lambda kv: -kv[1]))
            digest = hashlib.sha256("\n".join(f"{a[0]['path']}|{a[0].get('sha') or a[0]['detail']}" for a in sorted(lista, key=lambda a: a[0]["path"])).encode("utf-8", "surrogatepass")).hexdigest()[:12]
            muestra = ", ".join(rutas[:5]) + (f" y {len(rutas) - 5} más" if len(rutas) > 5 else "")
            self.alerter.emit("high", "fim", "rafaga_alta", f"{carpeta}: {len(lista)} cambios importantes en la misma revisión ({resumen}). Rutas: {muestra}. Revisa la lista completa antes de aceptarlos.",
                              key=f"fim:rafaga_alta:{rutas[0]}:{digest}", path=carpeta, paths=rutas[:LISTA_RAFAGA], total=len(rutas))
        return sueltos

    def _juntar(self, avisos: list) -> list:
        """Muchos archivos con el mismo cambio en la misma carpeta (un chown -R, una copia, una compilación) son un solo hecho:
        se anota un resumen en vez de miles de avisos. Devuelve los que sí se avisan uno por uno. Esto es para lo
        bajo y medio: las ráfagas de lo alto se juntan aparte (`_juntar_altos`, con lista completa y tope más bajo); lo crítico y las puertas traseras nunca.

        Lo ya resumido no se repite, pero otra tanda (archivos o contenidos distintos) en la misma carpeta es un aviso nuevo."""
        avisos = self._juntar_altos(avisos)
        tope = self.cfg.getint("ruido", "agrupar_desde", fallback=20)
        if tope <= 0:
            return avisos
        grupos: dict[tuple, list] = {}
        sueltos = []
        for a in avisos:
            f, sev, _, sigs = a
            if sigs or core.SEV[sev] >= core.SEV["high"]:
                sueltos.append(a)
                continue
            cambio = f["detail"] if f["kind"] in ("owner", "perm") else f["kind"]
            grupos.setdefault((f["kind"], cambio, carpeta_de_rafaga(f["path"])), []).append(a)
        if not grupos:
            return sueltos
        ruta = os.path.join(core.state_dir(), "rafagas.json")      # la vigilancia en vivo llega por tandas: se recuerda la cuenta unos minutos
        ahora = core.now()
        recordar = self.cfg.getint("ruido", "repetir_cada_horas", fallback=168) * 3600
        memoria = core.read_json(ruta, {}) or {}
        for g in memoria.values():
            g["vistos"] = {h: v for h, v in g.get("vistos", {}).items() if v[1] > ahora}
        memoria = {k: g for k, g in memoria.items() if g.get("hasta", 0) > ahora or g["vistos"]}
        huella = lambda f: hashlib.sha256(f"{f['path']}|{f.get('sha') or f['detail']}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
        for (kind, cambio, carpeta), lista in grupos.items():
            ident = hashlib.sha256(f"{kind}|{cambio}|{carpeta}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
            g = memoria.setdefault(ident, {"vistos": {}})
            lista = [a for a in lista if huella(a[0]) not in g["vistos"]]
            if not lista:
                continue
            en_curso = g.get("hasta", 0) > ahora
            total = (g.get("n", 0) if en_curso else 0) + len(lista)
            inicio = g.get("inicio") if en_curso else int(ahora * 1000)
            g.update(n=total, hasta=ahora + 600, inicio=inicio)
            if total <= tope:
                sueltos += lista
                continue
            g["vistos"].update({huella(a[0]): [a[0]["path"], ahora + recordar] for a in lista})
            sev = max((a[1] for a in lista), key=lambda s: core.SEV[s])
            nombre = {"owner": "cambiaron de dueño", "perm": "cambiaron de permisos", "added": "son nuevos", "modified": "cambiaron", "removed": "se eliminaron"}.get(kind, "cambiaron")
            extra = f" ({cambio})" if kind in ("owner", "perm") else ""
            self.alerter.emit(sev, "fim", "rafaga", f"{carpeta}: muchos archivos {nombre}{extra}. Se anota una sola vez; si fuiste tú, márcalo como normal.",
                              key=f"fim:rafaga:{ident}:{inicio}", path=carpeta, cambio=kind, paths=[a[0]["path"] for a in lista[:LISTA_RAFAGA]], total=len(lista))
        try:
            core.atomic_write_json(ruta, memoria)
        except OSError:
            pass
        return sueltos

    def _absorber(self, new: dict, paths: list[str], **campos) -> None:
        """Pasa a la referencia el estado actual de esas rutas (sin tocar las demás: lo que otro haya escrito desde que empezó la revisión se conserva)."""
        def aplicar(disco: dict):
            files = disco["files"]
            for p in paths:
                if p in new:
                    files[p] = new[p]
                else:
                    files.pop(p, None)
            disco.update(campos, epoch=core.now(), updated=core.iso())
        try:
            self._actualizar(aplicar)
        except OSError:
            pass

    def accept(self, paths: list[str] | None = None, exacto: bool = False) -> int:
        """Acepta el estado actual como nueva referencia (todo o solo algunas rutas).

        Con `exacto`, cada ruta es solo ella misma: una carpeta se acepta sin lo que tiene dentro (lo de dentro sigue avisando por su cuenta).
        Es lo que usa «Esto es normal»: aceptar lo que figura en el aviso y nada más."""
        if not paths:
            return self.init()
        nuevo = snapshot([p for p in paths if os.path.lexists(p)], self.excludes, self.hash_max, rehash=True, max_files=self.max_files, codigo=self.codigo, recursivo=not exacto)

        def aplicar(disco: dict):
            files = disco["files"]
            for p in list(files):
                if p in paths if exacto else any(p == r or p.startswith(r.rstrip("/") + "/") for r in paths):
                    del files[p]
            files.update(nuevo)
            disco.setdefault("created", core.iso())
            disco.update(epoch=core.now(), updated=core.iso())
        return len(self._actualizar(aplicar, crear=True)["files"])
