"""Detectores del equipo: puertos en escucha, procesos sospechosos, lectores de teclado, USB, módulos del kernel, cuentas y archivos SUID."""
from __future__ import annotations

import glob
import os
import pwd
import re
import stat
import time

from . import core, excepciones, pkgcheck, plataforma, procmac, trabajo

LISTEN_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')


def split_addr(local: str) -> tuple[str, int]:
    local = re.sub(r"%[^:\]]*", "", local)  # quita la interfaz («127.0.0.53%lo:53» -> «127.0.0.53:53»)
    host, _, port = local.rpartition(":")
    host = host.strip("[]").split("%")[0]
    return host, int(port) if port.isdigit() else 0


def parse_listeners(text: str) -> dict[str, dict]:
    """Salida de `ss -H -ltnup` -> {«tcp/80»: {proc, addr, scope}}."""
    out: dict[str, dict] = {}
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        host, port = split_addr(f[4])
        if not port:
            continue
        m = LISTEN_RE.search(ln)
        wild = host in ("0.0.0.0", "::", "*", "")
        scope = "todas las interfaces" if wild else "solo local" if host.startswith("127.") or host == "::1" else host
        key = f"{f[0]}/{port}"
        cur = out.get(key)
        if cur and cur["scope"] == "todas las interfaces":
            continue
        out[key] = {"proc": m.group(1) if m else "?", "addr": host, "scope": scope, "port": port, "pid": int(m.group(2)) if m else 0}
    return out


def lsof_a_ss(text: str, conectados: bool = False) -> str:
    """Salida de `lsof -nP -F pcPtn` (macOS) -> líneas con el formato de `ss`, para reutilizar parse_listeners y las comparaciones.

    En escucha:  «tcp LISTEN 0 0 <local> *:* users:(("prog",pid=N,fd=0))».
    Conectados:  «0 0 <local> <remoto> users:(("prog",pid=N,fd=0))» (como `ss -tnp state established`, sin columna de protocolo)."""
    out, pid, cmd, rec = [], "0", "?", {}

    def vaciar():
        nombre, proto = rec.get("n", ""), rec.get("P", "").lower()
        if proto in ("tcp", "udp") and nombre:
            nombre = nombre.split(" (")[0]
            if conectados and "->" in nombre:
                local, remoto = nombre.split("->", 1)
                out.append(f'0 0 {local} {remoto} users:(("{cmd}",pid={pid},fd=0))')
            elif not conectados and "->" not in nombre:
                out.append(f'{proto} {"LISTEN" if proto == "tcp" else "UNCONN"} 0 0 {nombre} *:* users:(("{cmd}",pid={pid},fd=0))')
        rec.clear()

    for ln in text.splitlines():
        if not ln:
            continue
        c, v = ln[0], ln[1:]
        if c == "p":
            vaciar(); pid = v
        elif c == "c":
            cmd = v.replace('"', "'")
        elif c == "f":
            vaciar()
        elif c in "Pn":
            rec[c] = v
    vaciar()
    return "\n".join(out) + "\n"


def listeners() -> dict[str, dict]:
    if plataforma.ES_MAC:
        rc, tcp = core.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcPn"], 20)
        rc2, udp = core.run(["lsof", "-nP", "-iUDP", "-F", "pcPn"], 20)
        return parse_listeners(lsof_a_ss(tcp if rc in (0, 1) else "") + lsof_a_ss(udp if rc2 in (0, 1) else ""))
    rc, out = core.run(["ss", "-H", "-ltnup"], 10)
    return parse_listeners(out) if rc == 0 else {}


# el grupo de control que systemd le pone al servicio de señuelos: sin ser administrador nadie puede meter un proceso en system.slice
CGROUP_SENUELOS = "cgroup:/system.slice/sentinel-honeypot.service"


def parse_senuelos(text: str) -> set[str]:
    """Salida de `ss -H -ltn --cgroup` -> {«tcp/5900», …}: puertos donde TODO lo que escucha es el servicio de señuelos de Sentinel."""
    propios, ajenos = set(), set()
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 5 or f[0] != "LISTEN":
            continue
        port = split_addr(f[3])[1]
        if port:
            (propios if CGROUP_SENUELOS in f[5:] else ajenos).add(f"tcp/{port}")
    return propios - ajenos


def senuelos_escuchando() -> set[str]:
    """Puertos que abre Sentinel como trampa. Si no se puede comprobar (macOS, un `ss` antiguo) devuelve vacío: ante la duda, se muestran."""
    if plataforma.ES_MAC:
        return set()
    rc, out = core.run(["ss", "-H", "-ltn", "--cgroup"], 10)
    return parse_senuelos(out) if rc == 0 else set()


def usb_de_ioreg(texto: str) -> list[str]:
    """Salida de `ioreg -p IOUSB -l -w0` (macOS) -> «idVendor:idProduct nombre», como en Linux."""
    res, actual = set(), {}

    def vaciar():
        if "idVendor" in actual and "idProduct" in actual:
            res.add(f"{int(actual['idVendor']):04x}:{int(actual['idProduct']):04x} {actual.get('USB Product Name', '')}".strip())
        actual.clear()

    for ln in texto.splitlines():
        if "+-o " in ln:
            vaciar(); continue
        m = re.search(r'"(idVendor|idProduct|USB Product Name)" = (?:"(.*)"|(\d+))\s*$', ln)
        if m:
            actual[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    vaciar()
    return sorted(res)


def usb_devices() -> list[str]:
    if plataforma.ES_MAC:
        rc, out = core.run(["ioreg", "-p", "IOUSB", "-l", "-w0"], 20)
        return usb_de_ioreg(out) if rc == 0 else []
    res = []
    for d in glob.glob("/sys/bus/usb/devices/*"):
        try:
            rd = lambda n: open(os.path.join(d, n), encoding="utf-8", errors="ignore").read().strip()
            if os.path.exists(os.path.join(d, "idVendor")):
                res.append(f"{rd('idVendor')}:{rd('idProduct')} {rd('product') if os.path.exists(os.path.join(d, 'product')) else ''}".strip())
        except OSError:
            continue
    return sorted(set(res))


def extensiones_de_terceros(kexts: str, sistema: str) -> list[str]:
    """Extensiones de macOS que no son de Apple: las del núcleo (`kmutil showloaded`) y las de sistema
    (`systemextensionsctl list`: cortafuegos, antivirus, VPN… o programas espía). Las de Apple se cargan y
    descargan solas, así que avisar de ellas solo haría ruido."""
    res = set()
    for ln in kexts.splitlines():
        m = re.search(r"\s([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+) \([^)]*\)", ln)
        if m and not m.group(1).startswith("com.apple."):
            res.add("kext:" + m.group(1))
    for ln in sistema.splitlines():
        m = re.search(r"\t([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+) \([^)]*\)\t", ln)
        if m and not m.group(1).startswith("com.apple.") and "[activated" in ln:
            res.add("sysext:" + m.group(1))
    return sorted(res)


def kernel_modules() -> list[str]:
    if plataforma.ES_MAC:
        rc, kexts = core.run(["kmutil", "showloaded", "--list-only"], 30)
        rc2, sistema = core.run(["systemextensionsctl", "list"], 30)
        return extensiones_de_terceros(kexts if rc == 0 else "", sistema if rc2 == 0 else "")
    try:
        return sorted({ln.split()[0] for ln in open("/proc/modules", encoding="utf-8") if ln.strip()})
    except OSError:
        return []


def _cuentas_pwd() -> dict:
    """Cuentas leídas con `pwd` (en macOS /etc/passwd no trae los usuarios reales: los guarda el servicio de directorio). No se puede saber si falta la contraseña sin pedir permisos extra."""
    users, uid0 = [], []
    for p in pwd.getpwall():
        if not p.pw_shell.endswith(("nologin", "false")):
            users.append(p.pw_name)
        if p.pw_uid == 0 and p.pw_name != "root":
            uid0.append(p.pw_name)
    return {"users": sorted(users), "uid0": uid0, "empty": []}


def accounts() -> dict:
    if plataforma.ES_MAC:
        return _cuentas_pwd()
    users, uid0, empty = [], [], []
    try:
        for ln in open("/etc/passwd", encoding="utf-8"):
            p = ln.strip().split(":")
            if len(p) >= 7:
                shell = p[6]
                if not shell.endswith(("nologin", "false")):
                    users.append(p[0])
                if p[2] == "0" and p[0] != "root":
                    uid0.append(p[0])
    except OSError:
        pass
    try:
        for ln in open("/etc/shadow", encoding="utf-8"):
            p = ln.strip().split(":")
            if len(p) >= 2 and p[1] == "":
                empty.append(p[0])
    except OSError:
        pass
    return {"users": sorted(users), "uid0": uid0, "empty": empty}


SUID_PODA = {"node_modules", ".git", ".cache"}


def _suid_en_python(roots: list[str]) -> list[str]:
    """Lo mismo que `find -perm /6000` pero en Python, porque el `find` de macOS no entiende `/6000`. No sale del disco de cada carpeta (como -xdev)."""
    res = []
    for root in roots:
        try:
            dev = os.stat(root).st_dev
        except OSError:
            continue
        for cur, dirs, files in core.recorrer(root):
            dirs[:] = [d for d in dirs if d not in SUID_PODA and "/docker/" not in os.path.join(cur, d) + "/"
                       and not os.path.join(cur, d).startswith("/snap/") and _mismo_disco(os.path.join(cur, d), dev)]
            for f in files:
                p = os.path.join(cur, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o6000:
                    res.append(p)
    return res


def _mismo_disco(path: str, dev: int) -> bool:
    try:
        return os.lstat(path).st_dev == dev
    except OSError:
        return False


SUID_INCOMPLETO = False          # la última búsqueda de SUID/SGID no terminó (tope de tiempo): su lista no es fiable


def suid_files(roots: list[str] | None = None) -> list[str]:
    """Archivos SUID/SGID en las carpetas indicadas (sin recorrer node_modules, .git, cachés ni contenedores)."""
    roots = [r for r in (roots or (["/usr", "/bin", "/sbin", "/opt", "/etc", "/private/var/tmp", "/private/tmp", "/Users"] if plataforma.ES_MAC else
                                   ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/etc", "/var/tmp", "/tmp", "/dev/shm", "/root", "/home"])) if os.path.isdir(r)]
    global SUID_INCOMPLETO
    SUID_INCOMPLETO = False
    if not roots:
        return []
    if plataforma.ES_MAC:
        return sorted(x for x in _suid_en_python(roots) if x.startswith("/"))
    cmd = ["find", *roots, "-xdev", "(", "-name", "node_modules", "-o", "-name", ".git", "-o", "-name", ".cache", "-o", "-path", "*/docker/*", "-o", "-path", "/snap/*", ")", "-prune", "-o", "-type", "f", "-perm", "/6000", "-print"]
    rc, out = core.run(cmd, 120)
    if rc == 127:                    # `core.run` devuelve 127 si se pasó del tiempo o `find` no se pudo ejecutar: la salida no sirve
        SUID_INCOMPLETO = True
        return []
    return sorted(x for x in out.splitlines() if x.startswith("/"))


def _procesos_proc(me: int):
    """Procesos de Linux leídos de /proc: (pid, comm, exe, función que dice si es de Sentinel)."""
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) == me:
            continue
        base = f"/proc/{d}"
        try:
            exe = os.readlink(f"{base}/exe")
        except OSError:
            continue  # hilo del kernel o sin permiso
        try:
            comm = open(f"{base}/comm", encoding="utf-8", errors="replace").read().strip()
        except OSError:
            comm = os.path.basename(exe)
        yield d, comm, exe, (lambda b=base: _es_de_sentinel(b))


def _procesos_ps(me: int):
    """Procesos de macOS: (pid, comm, exe, función que dice si es de Sentinel). `ps` da la lista y la línea de comandos, pero su
    `comm` es argv[0] (el nombre que el proceso declara); la ruta real sale del sistema (`procmac.ruta_real`). Si no se obtiene
    (sin permiso, proceso del núcleo) el proceso NO se descarta: se revisa por el nombre que declara."""
    rc, out = core.run(["ps", "-axww", "-o", "pid=,comm="], 15)
    if rc != 0:
        return
    rc2, out2 = core.run(["ps", "-axww", "-o", "pid=,command="], 15)
    cmds = {}
    for ln in out2.splitlines() if rc2 == 0 else []:
        p = ln.strip().split(None, 1)
        if len(p) == 2 and p[0].isdigit():
            cmds[p[0]] = p[1]
    for ln in out.splitlines():
        p = ln.strip().split(None, 1)
        if len(p) != 2 or not p[0].isdigit() or int(p[0]) == me:
            continue
        d, declarado = p
        real = procmac.ruta_real(int(d))
        exe = real or declarado
        # con ruta real, el nombre sale de ella (argv[0] no puede ponerse un nombre de la lista blanca); sin ella, del declarado
        comm = os.path.basename(exe)
        if real and not os.path.exists(real):
            exe = real + " (deleted)"         # macOS no lo dice: se nota porque el archivo ya no está
        yield d, comm, exe, (lambda d=d: real is not None and _cmd_es_de_sentinel(cmds.get(d, "").encode("utf-8", "replace").replace(b" ", b"\x00")))


def proc_scan(exec_dirs: list[str], miners: list[str], skip: set[str]) -> list[dict]:
    """Procesos que corren desde carpetas temporales, con el ejecutable borrado (solo Linux) o con nombre de minero."""
    found = []
    me = os.getpid()
    # /tmp en macOS es un enlace a /private/tmp: se comparan las dos formas
    dirs = [x.rstrip("/") + "/" for x in exec_dirs] + [os.path.realpath(x).rstrip("/") + "/" for x in exec_dirs]
    for d, comm, exe, es_nuestro in (_procesos_proc(me) if plataforma.tiene_proc() else _procesos_ps(me)):
        name = os.path.basename(exe.replace(" (deleted)", ""))
        if comm in skip or name in skip:
            continue
        sev = kind = msg = None
        if any(m == name.lower() or m == comm.lower() for m in miners):
            sev, kind, msg = "critical", "minero", f"proceso con nombre de minero de criptomonedas: {comm} (PID {d}, {exe})"
        elif any(exe.startswith(x) for x in dirs):
            sev, kind, msg = "high", "ejecuta_desde_temporal", f"{comm} (PID {d}) ejecuta un programa desde una carpeta temporal: {exe}"
        elif exe.startswith("/memfd:"):
            if not (exe.startswith("/memfd:runc_cloned") and _es_del_administrador(d)):      # los contenedores se ejecutan así a propósito
                sev, kind, msg = "high", "ejecuta_desde_memoria", f"{comm} (PID {d}) ejecuta un programa que solo existe en memoria ({exe}): así se esconde el software malicioso"
        elif exe.endswith(" (deleted)"):
            if exe.startswith(("/tmp", "/var/tmp", "/dev/shm", "/run/user", "/private/tmp", "/private/var")) or (exe.startswith(CASAS) and not any(m in exe for m in DEV_MARKERS)):
                sev, kind, msg = "high", "binario_borrado", f"{comm} (PID {d}) corre con su ejecutable borrado desde {exe}"
            elif RE_CASA_DUDOSA.match(exe) and not any(g in exe for g in GESTORES_CASA):
                sev, kind, msg = "medium", "borrado_en_cache", f"{comm} (PID {d}) corre con su ejecutable borrado de {exe.replace(' (deleted)', '')}: si no actualizaste una aplicación, revísalo (ahí también suele esconderse el software malicioso)"
            elif exe.startswith(CASAS) or _origen_conocido(exe.replace(" (deleted)", "")):
                sev, kind, msg = "low", "reinicio_pendiente", f"{comm} (PID {d}) usa un programa actualizado: conviene reiniciarlo ({exe})"
            else:
                sev, kind, msg = "high", "borrado_sin_paquete", f"{comm} (PID {d}) se está ejecutando desde un programa que ya no existe en el disco y que no es de ningún paquete instalado ({exe.replace(' (deleted)', '')}): puede ser software malicioso que se borró para esconderse"
        if kind == "reinicio_pendiente" and es_nuestro():
            continue      # lo único que se calla de Sentinel: quien se haga pasar por él no puede esconder nada más
        if sev:
            found.append({"sev": sev, "kind": kind, "msg": msg, "pid": int(d), "comm": comm, "exe": exe})
    return found


CASAS = ("/home", "/Users")
# ~/.cache y ~/.local/share: ahí se actualizan solas aplicaciones conocidas (Chrome, JetBrains…), pero también es donde suele esconderse el
# software malicioso. Un programa borrado de ahí avisa en media; lo de compilación (node_modules, .cargo…) sigue en baja.
RE_CASA_DUDOSA = re.compile(r"^/(home|Users)/[^/]+/\.(cache|local/share)/")
GESTORES_CASA = ("/.local/share/flatpak/",)      # Flatpak del usuario: su propio gestor reemplaza el programa entero, como en /var/lib/flatpak
# Carpetas que administra su propio gestor (snap y Flatpak reemplazan el programa entero al actualizar): un programa borrado de ahí es solo un reinicio pendiente
GESTORES_PROPIOS = ("/snap/", "/var/lib/snapd/", "/var/lib/flatpak/")
# macOS no tiene dpkg: lo que viene con el sistema, las aplicaciones instaladas y Homebrew (que reemplaza las versiones al actualizar)
MAC_CONOCIDO = ("/System/", "/usr/", "/bin/", "/sbin/", "/Applications/", "/Library/Apple/", "/opt/homebrew/")


def _origen_conocido(ruta: str) -> bool:
    """¿Se explica que este programa en marcha haya sido reemplazado? Linux: pertenece a un paquete de dpkg o a un gestor propio (snap, Flatpak).
    macOS: está en las carpetas del sistema, las aplicaciones o Homebrew. Sin base de dpkg (otras distribuciones) no hay con qué decidir y se deja como reinicio pendiente."""
    if plataforma.ES_MAC:
        return ruta.startswith(MAC_CONOCIDO)
    if ruta.startswith(GESTORES_PROPIOS):
        return True
    if not pkgcheck.index():
        return True
    return pkgcheck.pertenece(ruta)


# Carpetas de herramientas de desarrollo y gestores de paquetes de usuario: un programa que se actualiza o recompila mientras corre deja el ejecutable «borrado»; no es una amenaza
DEV_MARKERS = ("/node_modules/", "/.npm", "/.nvm/", "/.dotnet/", "/.cache/", "/.local/share/", "/.cargo/", "/go/pkg/", "/bin/Debug/", "/bin/Release/", "/obj/", "/.config/Claude/", "/.config/google-chrome/")


def _es_de_sentinel(base: str) -> bool:
    """¿Es un proceso del propio Sentinel (su monitor, su panel, la bandeja, sus revisiones)?"""
    try:
        cmd = open(f"{base}/cmdline", "rb").read()
    except OSError:
        return False
    return _cmd_es_de_sentinel(cmd)


def _cmd_es_de_sentinel(cmd: bytes) -> bool:
    """La línea de comandos (argumentos separados por \\0) es de Sentinel."""
    return b"-m\x00sentinel" in cmd or b"/opt/sentinel/" in cmd or b"from sentinel.cli import main" in cmd or cmd.split(b"\x00", 1)[0].endswith(b"/sentinel")


SYSTEMD_BINARIOS = {d + n for d in ("/usr/lib/systemd/", "/lib/systemd/") for n in ("systemd", "systemd-executor")}


def _es_systemd_preparando(base: str, comm: str) -> bool:
    """¿Es systemd a punto de ejecutar un servicio? La copia se llama «(chgrp)» o «(urnalctl)» y, hasta que arranca el programa,
    conserva los dispositivos que systemd guarda para la sesión gráfica. Se exige que lo que corre sea el propio systemd: el
    nombre entre paréntesis lo puede imitar cualquiera, el ejecutable (que solo el administrador puede cambiar) no."""
    if not comm.startswith("("):
        return False
    try:
        return os.readlink(f"{base}/exe").replace(" (deleted)", "") in SYSTEMD_BINARIOS
    except OSError:
        return False


def _es_del_administrador(pid: str) -> bool:
    try:
        return os.stat(f"/proc/{pid}").st_uid == 0
    except OSError:
        return False


def programa_protegido(base: str) -> str:
    """El archivo que ejecuta ese proceso, solo si es del administrador y no pueden cambiarlo otros; «» si no."""
    try:
        exe = os.readlink(f"{base}/exe").replace(" (deleted)", "")
        st = os.stat(f"{base}/exe")
    except OSError:
        return ""
    return exe if st.st_uid == 0 and not st.st_mode & 0o022 else ""


def _es_programa_del_sistema(base: str, comm: str) -> bool:
    """¿El proceso es de verdad el programa que dice su nombre? Cualquiera puede llamarse «Xorg»: el archivo que ejecuta tiene que llamarse así,
    ser del administrador y no poder cambiarlo otros."""
    exe = programa_protegido(base)
    return bool(exe) and os.path.basename(exe)[:15] == comm[:15]      # el núcleo corta el nombre a 15 letras


LANZADOR = b'import sys; sys.path.insert(0, sys.argv[1]); sys.argv[0] = "sentinel"; from sentinel.cli import main; sys.exit(main(sys.argv[2:]))'      # el de bin/sentinel
RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def es_sentinel_en_marcha(pid: str) -> bool:
    """¿Es este Sentinel ejecutándose? Se exige la orden exacta de su lanzador, con su carpeta, sobre Python: así no basta con nombrarlo."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            argv = f.read().split(b"\x00")
    except OSError:
        return False
    return os.path.basename(programa_protegido(f"/proc/{pid}")).startswith("python") and argv[1:5] == [b"-I", b"-c", LANZADOR, os.fsencode(RAIZ)]


def input_readers(skip: set[str], del_sistema: set[str] = frozenset()) -> list[dict]:
    """Procesos con un dispositivo de teclado/ratón abierto que no son del sistema gráfico (posible keylogger). Solo informa; nunca detiene procesos.

    `skip`: nombres que el usuario dio por normales. `del_sistema`: nombres que solo valen si el programa es de verdad ese (ver _es_programa_del_sistema)."""
    if not plataforma.tiene_proc():
        return []          # en macOS no hay /dev/input ni /proc: no se puede saber quién lee el teclado con estas herramientas
    found = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            for fd in os.listdir(f"/proc/{d}/fd"):
                try:
                    tgt = os.readlink(f"/proc/{d}/fd/{fd}")
                except OSError:
                    continue
                if tgt.startswith("/dev/input/event") or tgt == "/dev/uinput":
                    comm = open(f"/proc/{d}/comm", encoding="utf-8", errors="replace").read().strip()
                    conocido = comm in skip or (comm in del_sistema and _es_programa_del_sistema(f"/proc/{d}", comm))
                    if not conocido and not _es_systemd_preparando(f"/proc/{d}", comm):
                        found.append({"pid": int(d), "comm": comm, "dev": tgt})
                    break
        except OSError:
            continue
    return found


def hidden_pids() -> list[int]:
    """PIDs visibles en /proc pero ausentes de `ps` en dos muestras seguidas (posible rootkit)."""
    if not plataforma.tiene_proc():
        return []          # sin /proc no hay con qué comparar la lista de `ps`
    def sample():
        proc = {int(d) for d in os.listdir("/proc") if d.isdigit()}
        rc, out = core.run(["ps", "-e", "-o", "pid="], 10)
        return proc, {int(x) for x in out.split() if x.isdigit()}
    a_proc, a_ps = sample()
    time.sleep(1)
    b_proc, b_ps = sample()
    return sorted((a_proc - a_ps) & (b_proc - b_ps) & b_proc & {p for p in b_proc if os.path.exists(f"/proc/{p}/stat")})


def suspicious_connections(ports: set[int], skip: set[str]) -> list[dict]:
    if plataforma.ES_MAC:
        rc, out = core.run(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcPn"], 20)
        out = lsof_a_ss(out if rc in (0, 1) else "", conectados=True)       # lsof sale con 1 cuando no encuentra nada
    else:
        rc, out = core.run(["ss", "-H", "-tnp", "state", "established"], 10)
    res = []
    for ln in out.splitlines():
        f = ln.split()
        if len(f) < 4:
            continue
        host, port = split_addr(f[3])
        m = LISTEN_RE.search(ln)
        proc = m.group(1) if m else "?"
        if port in ports and proc not in skip:
            res.append({"remote": f"{host}:{port}", "proc": proc})
    return res


EPHEMERAL = 32768


def norm_listener(k: str, v: dict) -> tuple:
    """Clave para comparar puertos: los puertos UDP altos (efímeros) cambian solos en cada arranque (syncthing, chrome, timesyncd…),
    así que se comparan por programa y alcance, no por número. Lo mismo con los puertos TCP altos que solo escuchan en este
    equipo, y la dirección local del UDP efímero (cambia con cada red o contenedor)."""
    proto = k.split("/")[0]
    scope = v.get("scope", "")
    if proto == "udp" and v.get("port", 0) >= EPHEMERAL:
        return ("udp-efimero", v.get("proc", ""), scope if scope in ("todas las interfaces", "solo local") else "una dirección")
    if proto == "tcp" and v.get("port", 0) >= EPHEMERAL and scope == "solo local" and v.get("proc", "?") != "?":
        return ("tcp-local-efimero", v.get("proc", ""), scope)
    return (k, v.get("proc", ""), v.get("scope", ""))


def learn_path() -> str:
    return os.path.join(core.state_dir(), "learn.json")


def learning_until() -> float:
    """Hasta cuándo (epoch) el equipo está en modo aprendizaje; 0 si no lo está."""
    t = (core.read_json(learn_path(), {}) or {}).get("until", 0)
    return t if t > core.now() else 0


class HostCheck:
    def __init__(self, cfg, alerter: core.Alerter, allow: core.Allow):
        self.cfg, self.alerter, self.allow = cfg, alerter, allow
        self.path = os.path.join(core.state_dir(), "host_baseline.json")

    def snapshot(self, deep: bool = False) -> dict:
        s = {"listeners": listeners(), "usb": usb_devices() if self.cfg.getboolean("hostcheck", "check_usb", fallback=True) else [],
             "modules": kernel_modules() if self.cfg.getboolean("hostcheck", "check_modules", fallback=True) else [], "accounts": accounts()}
        if deep and self.cfg.getboolean("hostcheck", "suid_scan", fallback=True):
            s["suid"] = suid_files(core.csv(self.cfg.get("hostcheck", "suid_roots", fallback="")) or None)
        return s

    def init(self) -> dict:
        s = self.snapshot(deep=True)
        core.atomic_write_json(self.path, {"created": core.iso(), **s})
        return s

    def run(self, deep: bool = False) -> list[core.Event]:
        out: list[core.Event] = []
        emit = lambda *a, **k: out.append(e) if (e := self.alerter.emit(*a, **k)) else None
        base = core.read_json(self.path)
        cur = self.snapshot(deep=deep)
        if deep and SUID_INCOMPLETO:
            emit("medium", "host", "suid_incompleto", "La búsqueda de archivos SUID/SGID no terminó (se pasó del tiempo máximo o no pudo ejecutarse): la revisión profunda quedó incompleta y no se pudo comparar esa lista", key="host:suid:incompleto")
        if base is None:
            core.atomic_write_json(self.path, {"created": core.iso(), **self.snapshot(deep=True)})
            emit("info", "host", "referencia", "Referencia del equipo creada (puertos, USB, módulos, cuentas, SUID)", key="host:ref")
            base = core.read_json(self.path)
        if learning_until() or trabajo.activo():
            # Modo aprendizaje: lo nuevo (puertos, USB, módulos) se acepta como normal en lugar de avisar, para equipos recién instalados o con programas nuevos.
            nuevos = {k: v for k, v in cur["listeners"].items() if k not in base["listeners"]}
            usb_n = sorted(set(cur["usb"]) - set(base.get("usb", [])))
            mod_n = sorted(set(cur["modules"]) - set(base.get("modules", [])))
            if nuevos or usb_n or mod_n:
                base["listeners"].update(nuevos); base["usb"] = sorted(set(base.get("usb", [])) | set(cur["usb"])); base["modules"] = sorted(set(base.get("modules", [])) | set(cur["modules"]))
                core.atomic_write_json(self.path, base)
                # un solo aviso por hora, con todo lo aceptado desde el anterior: cada puerto nuevo de un servidor de desarrollo llenaba el registro
                acum = getattr(self, "_aprendido", [0, 0, 0]); acum = [acum[0] + len(nuevos), acum[1] + len(usb_n), acum[2] + len(mod_n)]
                hora = int(core.now() // 3600)
                if getattr(self, "_aprendido_hora", None) != hora:
                    emit("info", "host", "aprendido", f"{'Modo aprendizaje' if learning_until() else 'Modo trabajo'}: se aceptaron {acum[0]} puerto(s), {acum[1]} USB y {acum[2]} módulo(s) como normales", key=f"host:learn:{hora}")
                    self._aprendido_hora, acum = hora, [0, 0, 0]
                self._aprendido = acum
        # puertos
        confianza = excepciones.Excepciones(self.cfg)
        known = {norm_listener(k, v) for k, v in base["listeners"].items()}
        for k, v in cur["listeners"].items():
            if v["port"] in self.allow.ports or v["proc"] in self.allow.procs:
                continue
            if (v["scope"] == "solo local" or norm_listener(k, v)[0] == "udp-efimero" and v["scope"] != "todas las interfaces") and confianza.pid_de_confianza(v["proc"], v.get("pid")):
                continue                   # programa de confianza, y nadie de fuera llega a este puerto por esta excepción
            b = base["listeners"].get(k)
            if b is None and norm_listener(k, v) in known:
                continue                   # mismo programa con otro puerto efímero (UDP alto): no es un puerto nuevo de verdad
            if b is None:
                local = v["scope"] == "solo local"
                sev = "low" if local else "high" if v["scope"] == "todas las interfaces" else "medium"     # solo local = nadie de afuera lo alcanza
                norma = norm_listener(k, v)
                clave = f"host:port:{k}:{v['proc']}" if norma[0] == k else "host:port:" + ":".join(norma)     # un solo aviso por programa para los puertos que cambian solos
                emit(sev, "host", "puerto_nuevo", f"Nuevo puerto en escucha {k} ({v['proc']}, {v['scope']})", key=clave, port=v["port"], proto=k.split("/")[0], proc=v["proc"])
            elif b["scope"] != "todas las interfaces" and v["scope"] == "todas las interfaces":
                emit("high", "host", "puerto_expuesto", f"El puerto {k} ({v['proc']}) pasó de local a todas las interfaces", key=f"host:expo:{k}", port=v["port"], proto=k.split("/")[0], proc=v["proc"])
        # cuentas
        a, b = cur["accounts"], base["accounts"]
        for u in a["uid0"]:
            emit("critical", "host", "uid0", f"La cuenta «{u}» tiene privilegios de administrador (UID 0)", key=f"host:uid0:{u}")
        for u in a["empty"]:
            emit("critical", "host", "sin_clave", f"La cuenta «{u}» no tiene contraseña", key=f"host:empty:{u}")
        for u in sorted(set(a["users"]) - set(b["users"])):
            emit("high", "host", "usuario_nuevo", f"Nueva cuenta con acceso al sistema: {u}", key=f"host:user:{u}")
        # USB y módulos
        for d in sorted(set(cur["usb"]) - set(base.get("usb", []))):
            emit("low", "host", "usb_nuevo", f"Nuevo dispositivo USB: {d}", key=f"host:usb:{d}", usb=d)
        for m in sorted(set(cur["modules"]) - set(base.get("modules", []))):
            emit("medium", "host", "modulo_nuevo", f"Nuevo módulo del kernel cargado: {m}", key=f"host:mod:{m}", module=m)
        # SUID (solo en revisión profunda)
        if deep and "suid" in cur:
            for p in sorted(set(cur["suid"]) - set(base.get("suid", []))):
                if not self.allow.path_ignored(p):
                    emit("high", "host", "suid_nuevo", f"Nuevo archivo con permiso SUID/SGID: {p}", key=f"host:suid:{p}")
        # procesos y conexiones
        c = self.cfg
        del_sistema = set(core.csv(c.get("hostcheck", "input_ok", fallback="")))
        for p in proc_scan(core.csv(c.get("hostcheck", "exec_dirs")), [m.lower() for m in core.csv(c.get("hostcheck", "miner_names"))], self.allow.procs):
            if p["kind"] in ("reinicio_pendiente", "borrado_sin_paquete", "borrado_en_cache") and confianza.programa_de_confianza(p["comm"], p["exe"]):
                continue
            emit(p["sev"], "host", p["kind"], p["msg"], key=f"host:{p['kind']}:{p['comm']}:{p['exe']}")
        for r in input_readers(self.allow.procs, del_sistema):
            emit("medium", "host", "lector_de_teclado", f"{r['comm']} (PID {r['pid']}) lee directamente el teclado/ratón ({r['dev']}); revisa que sea legítimo", key=f"host:kbd:{r['comm']}", proc=r["comm"])
        ports = {int(x) for x in core.csv(c.get("hostcheck", "suspicious_ports")) if x.isdigit()}
        for s in suspicious_connections(ports, self.allow.procs):
            emit("high", "host", "conexion_sospechosa", f"{s['proc']} está conectado a {s['remote']}, puerto usado por troyanos, mineros o canales de control", key=f"host:conn:{s['proc']}:{s['remote']}")
        # shell inversa: la misma comprobación del informe del equipo, en cada pasada (no solo unas veces al día). Un aviso por proceso: mientras siga la misma, no se repite
        if c.getboolean("hostcheck", "shell_reversa", fallback=True):
            from . import equipo          # se importa aquí porque equipo ya importa este módulo
            for pid, comm, texto in equipo.indicios_shell_reversa(self.allow.procs):
                emit("high", "host", "shell_reversa", texto, key=f"host:rsh:{comm}:{pid}", pid=int(pid), proc=comm)
        if deep:
            for pid in hidden_pids():
                emit("high", "host", "pid_oculto", f"El proceso {pid} existe en /proc pero no aparece en `ps` (posible rootkit)", key=f"host:hidden:{pid}")
        return out
