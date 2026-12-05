"""Endurecimiento (hardening) guiado: `sentinel endurecer plan | aplicar | revertir | estado`.

Principios (pensado para equipos de otras personas, donde un error hace daño real):
  - NADA se aplica solo: primero un plan (solo lectura) que explica cada medida en lenguaje claro y su riesgo.
  - Cada medida escribe archivos propios (drop-ins en /etc/sysctl.d, /etc/modprobe.d, /etc/ssh/sshd_config.d…); nunca edita los del sistema,
    así que revertir es borrar lo nuestro. Antes de tocar algo se guarda una copia y un manifiesto en /var/lib/sentinel/endurecer/.
    Única excepción: ufw aplica su /etc/ufw/sysctl.conf por encima de todo lo demás, así que ahí se ajustan solo las líneas que contradicen la medida (revertir repone el archivo).
  - Una medida con comprobación (p. ej. `sshd -t`) que falla se revierte sola; las que podrían dejarte fuera (SSH sin contraseña) solo se aplican si es seguro.
  - Tres perfiles acumulativos: básico (sin efectos visibles), recomendado (CIS nivel 1) y estricto (para servidores: puede cambiar hábitos).
Fuentes de las medidas: CIS Benchmarks (Ubuntu/Debian), Lynis y el Kernel Self Protection Project. No es una certificación.
"""
from __future__ import annotations

import fnmatch
import glob
import json
import os
import re
import shutil
import time
from dataclasses import dataclass, field

from . import core, plataforma

PERFILES = ("basico", "recomendado", "estricto")
PERFIL_ES = {"basico": "básico", "recomendado": "recomendado", "estricto": "estricto"}
APLICADA, PENDIENTE, NO_APLICA, BLOQUEADA = "aplicada", "pendiente", "no_aplica", "bloqueada"
SIN_COMPROBAR = "sin_comprobar"          # solo un administrador puede mirarlo y no hay una comprobación reciente
ANOTAR_CADA = 900                        # cada cuánto anota el vigilante lo que ve como administrador
ANOTADO_VALE = 3600                      # una anotación más vieja que esto ya no se da por buena


class SinPermiso(Exception):
    """El estado de una medida depende de un archivo que quien pregunta no puede leer."""


def base_dir() -> str:
    return os.path.join(core.state_dir(), "endurecer")


def anotado_path() -> str:
    return os.path.join(core.state_dir(), "endurecer_estado.json")


class Contexto:
    """Acceso al sistema con un prefijo de raíz (así las pruebas usan una carpeta temporal y nunca tocan el sistema real)."""

    def __init__(self, raiz: str = "/", ejecutar=None) -> None:
        self.raiz = raiz
        self.ejecutar = ejecutar or core.run

    def ruta(self, p: str) -> str:
        return os.path.join(self.raiz, p.lstrip("/")) if self.raiz != "/" else p

    def leer(self, p: str) -> str:
        try:
            with open(self.ruta(p), encoding="utf-8", errors="replace") as f:
                return f.read()
        except OSError:
            return ""

    def leer_protegido(self, p: str) -> str:
        """Como `leer`, pero distingue «no existe» de «no tengo permiso»: en el segundo caso no se puede afirmar nada."""
        try:
            with open(self.ruta(p), encoding="utf-8", errors="replace") as f:
                return f.read()
        except PermissionError as e:
            raise SinPermiso(p) from e
        except OSError:
            return ""

    def existe(self, p: str) -> bool:
        return os.path.exists(self.ruta(p))

    def sysctl(self, clave: str) -> str:
        return self.leer("/proc/sys/" + clave.replace(".", "/")).strip()

    def run(self, cmd: list[str], timeout: int = 30) -> tuple[int, str]:
        return self.ejecutar(cmd, timeout)


@dataclass
class Cambio:
    ruta: str
    contenido: str
    modo: int = 0o644


@dataclass
class Medida:
    id: str
    titulo: str
    que_hace: str                 # en lenguaje claro: qué cambia
    por_que: str                  # qué ataque o problema evita
    riesgo: str                   # ninguno | bajo | medio
    perfil: str                   # basico | recomendado | estricto
    estado: object                # (ctx) -> (código, detalle)
    cambios: object               # (ctx) -> list[Cambio]
    despues: object = None        # (ctx) -> list[list[str]]  comandos tras escribir (recargar sysctl, sshd…)
    comprobar: object = None      # (ctx) -> (ok, mensaje)    se ejecuta tras aplicar; si falla se revierte
    nota: str = ""                # aviso de impacto en el uso diario
    revertir_despues: object = None
    deshacer: object = None       # (ctx) -> list[list[str]]  para medidas que son comandos: se calcula ANTES de aplicar y devuelve el sistema a como estaba


# ---------------------------------------------------------------------------- sysctl
SYSCTL_CARPETAS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")


def _sysctl_archivos(ctx: Contexto) -> list[str]:
    """En el orden en que los aplica `sysctl --system`: por nombre (si se repite, manda la primera carpeta) y /etc/sysctl.conf al final."""
    por_nombre: dict = {}
    for d in SYSCTL_CARPETAS:
        for f in glob.glob(ctx.ruta(d + "/*.conf")):
            por_nombre.setdefault(os.path.basename(f), d + "/" + os.path.basename(f))
    return [por_nombre[n] for n in sorted(por_nombre)] + ["/etc/sysctl.conf"]


LINEA_SYSCTL = re.compile(r"\s*-?([\w./-]+)\s*=\s*(.*?)\s*$")
UFW_SYSCTL = "/etc/ufw/sysctl.conf"


def _ufw_sysctl(ctx: Contexto) -> str:
    """El archivo de parámetros que ufw aplica al arrancar y al recargar (pisa a los de sysctl.d). «» si ufw está apagado o no usa ninguno."""
    if not re.search(r"""(?mi)^\s*ENABLED\s*=\s*["']?yes""", ctx.leer("/etc/ufw/ufw.conf")):
        return ""
    usados = re.findall(r"""(?m)^\s*IPT_SYSCTL=["']?([^"'\s#]*)""", ctx.leer("/etc/default/ufw"))
    return usados[-1] if usados else ""


def _ufw_contradice(ctx: Contexto, valores: dict, tolerar: dict) -> tuple[str, dict]:
    """(archivo, {número de línea: parámetro}) de las líneas con las que ufw dejaría mal algún ajuste de esta medida."""
    ruta = _ufw_sysctl(ctx)
    if not ruta or ruta == "/etc/sysctl.conf":          # ese ya lo revisa _sysctl_anulan
        return "", {}
    lineas, ultimo = [], {}
    for n, linea in enumerate(ctx.leer(ruta).splitlines(), 1):
        m = LINEA_SYSCTL.match(linea)
        k = m.group(1).replace("/", ".") if m else ""
        if k in valores and ctx.sysctl(k):
            bueno = m.group(2) in (valores[k], *tolerar.get(k, ()))
            ultimo[k] = bueno                              # gana la última línea de cada parámetro
            if not bueno:
                lineas.append((n, k))
    return ruta, {n: k for n, k in lineas if not ultimo[k]}


def _ufw_editable(ctx: Contexto, ruta: str) -> bool:
    """Solo se toca el archivo propio de ufw, y solo si se puede reescribir sin alterar nada más."""
    return ruta == UFW_SYSCTL and "\ufffd" not in ctx.leer(ruta)


def _ufw_aviso(ctx: Contexto, ruta: str, lineas: dict) -> str:
    donde = f"{ruta} ({'línea' if len(lineas) == 1 else 'líneas'} {', '.join(map(str, sorted(lineas)))}: {', '.join(sorted(set(lineas.values())))})"
    arreglo = "al aplicar, Sentinel ajusta solo eso, con copia" if _ufw_editable(ctx, ruta) else "comenta ahí ese ajuste (Sentinel no edita ese archivo)"
    return f"ufw lo cambia al arrancar o recargar: {donde}; {arreglo}"


def _ufw_cambios(ctx: Contexto, valores: dict, conservar: dict, marca: str = "endurecimiento") -> list:
    ruta, lineas = _ufw_contradice(ctx, valores, conservar)
    if not lineas or not _ufw_editable(ctx, ruta):
        return []
    with open(ctx.ruta(ruta), encoding="utf-8", newline="") as f:
        partes = f.read().splitlines(keepends=True)
    for n, k in lineas.items():
        cuerpo = partes[n - 1].rstrip("\r\n")
        fin = partes[n - 1][len(cuerpo):] or "\n"
        actual = ctx.sysctl(k)
        nuevo = actual if actual in conservar.get(k, ()) else valores[k]
        partes[n - 1] = f"# Sentinel · {marca}: antes «{cuerpo}»{fin}{cuerpo[:LINEA_SYSCTL.match(cuerpo).start(2)]}{nuevo}{fin}"
    return [Cambio(ruta, "".join(partes), os.stat(ctx.ruta(ruta)).st_mode & 0o777)]


def _ufw_reponer(texto: str, marca: str = "endurecimiento") -> str:
    """Deshace solo las líneas que ajustó Sentinel con esa marca: lo que se haya cambiado después en el archivo se conserva."""
    aviso = re.compile(rf"# Sentinel · {re.escape(marca)}: antes «(.*)»$")
    clave = lambda linea: (m.group(1).replace("/", ".") if (m := LINEA_SYSCTL.match(linea)) else "")
    partes, fuera, i = texto.splitlines(keepends=True), [], 0
    while i < len(partes):
        m = aviso.match(partes[i].rstrip("\r\n"))
        if m and i + 1 < len(partes) and clave(partes[i + 1].rstrip("\r\n")) == clave(m.group(1)) != "":
            ajustada = partes[i + 1]
            fuera.append(m.group(1) + ajustada[len(ajustada.rstrip("\r\n")):])
            i += 2
        else:
            fuera.append(partes[i])
            i += 1
    return "".join(fuera)


def _sysctl_anulan(ctx: Contexto, aceptables: dict, propio: str) -> str:
    """Qué archivo, leído después del de Sentinel (`propio`), deja mal alguno de estos parámetros. «» si ninguno: entonces aplicar la medida basta.

    `aceptables`: {clave: valores que valen} de los parámetros que ahora no están como se quiere."""
    ultima: dict = {}
    for ruta in _sysctl_archivos(ctx):
        for n, linea in enumerate(ctx.leer(ruta).splitlines(), 1):
            m = LINEA_SYSCTL.match(linea)
            if m and m.group(1).replace("/", ".") in aceptables:
                ultima[m.group(1).replace("/", ".")] = (m.group(2), ruta, n)
    sitios: dict = {}
    for clave, (valor, ruta, n) in ultima.items():
        if valor not in aceptables[clave] and (ruta == "/etc/sysctl.conf" or os.path.basename(ruta) > propio):
            sitios.setdefault(ruta, []).append(n)
    if not sitios:
        return ""
    donde = "; ".join(f"{r} ({'línea' if len(ls) == 1 else 'líneas'} {', '.join(map(str, sorted(ls)))})" for r, ls in sorted(sitios.items()))
    return f" · Lo anula {donde}: comenta ahí ese ajuste (Sentinel no edita archivos del sistema)"


def _sysctl_estado(valores: dict, archivo: str, tolerar: dict | None = None):
    tolerar = tolerar or {}

    def estado(ctx: Contexto):
        mal, aceptables = [], {}
        for k, v in valores.items():
            actual = ctx.sysctl(k)
            if not actual:
                continue                                  # el kernel no lo tiene: no aplica
            if actual != v and actual not in tolerar.get(k, ()):
                mal.append(f"{k}={actual} (recomendado {v})")
                aceptables[k] = (v, *tolerar.get(k, ()))
        if not any(ctx.sysctl(k) for k in valores):
            return NO_APLICA, "este kernel no tiene esos parámetros"
        ruta_ufw, lineas_ufw = _ufw_contradice(ctx, valores, tolerar)
        if not mal and not lineas_ufw:
            return APLICADA, "ya está así"
        detalle = "; ".join(mal[:4]) + (" …" if len(mal) > 4 else "") + _sysctl_anulan(ctx, aceptables, archivo) if mal else "ahora está bien, pero no se mantendrá"
        return PENDIENTE, detalle + (" · " + _ufw_aviso(ctx, ruta_ufw, lineas_ufw) if lineas_ufw else "")
    return estado


def _sysctl_cambios(archivo: str, valores: dict, cabecera: str, conservar: dict | None = None):
    """`conservar`: valores actuales que protegen más que el recomendado; se escriben tal cual para no aflojar lo que el usuario ya tiene."""
    conservar = conservar or {}

    def cambios(ctx: Contexto):
        lineas = []
        for k, v in valores.items():
            actual = ctx.sysctl(k)
            if actual:
                lineas.append(f"{k} = {actual if actual in conservar.get(k, ()) else v}\n")
        txt = f"# Sentinel · endurecimiento: {cabecera}\n# Para quitarlo: sudo sentinel endurecer revertir\n" + "".join(lineas)
        return [Cambio(f"/etc/sysctl.d/{archivo}", txt)] + _ufw_cambios(ctx, valores, conservar)
    return cambios


SYSCTL_RED = {"net.ipv4.tcp_syncookies": "1", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0", "net.ipv6.conf.all.accept_redirects": "0",
              "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.all.accept_source_route": "0", "net.ipv4.conf.default.accept_source_route": "0",
              "net.ipv4.conf.all.log_martians": "1", "net.ipv4.icmp_echo_ignore_broadcasts": "1", "net.ipv4.icmp_ignore_bogus_error_responses": "1",
              "net.ipv4.conf.all.rp_filter": "2", "net.ipv4.conf.default.rp_filter": "2"}      # 2 = modo flexible: no rompe VPN (Tailscale/WireGuard) ni equipos con dos redes
# 1 = modo estricto: filtra más que el 2, así que vale y no se afloja
ESTRICTOS_RED = {"net.ipv4.conf.all.rp_filter": ("1",), "net.ipv4.conf.default.rp_filter": ("1",)}
SYSCTL_KERNEL = {"kernel.randomize_va_space": "2", "kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1", "fs.protected_hardlinks": "1", "fs.protected_symlinks": "1",
                 "fs.protected_fifos": "2", "fs.protected_regular": "2", "fs.suid_dumpable": "0", "kernel.unprivileged_bpf_disabled": "1", "net.core.bpf_jit_harden": "2"}
TOLERAR_KERNEL = {"kernel.kptr_restrict": ("1",), "kernel.unprivileged_bpf_disabled": ("1", "2")}


# ---------------------------------------------------------------------------- módulos del kernel poco usados
MODULOS = ["cramfs", "freevxfs", "jffs2", "hfs", "hfsplus", "dccp", "sctp", "rds", "tipc"]


def _modulos_estado(ctx: Contexto):
    txt = "".join(ctx.leer(f) for f in ["/etc/modprobe.d/sentinel-endurecer.conf"])
    falta = [m for m in MODULOS if not re.search(rf"^install\s+{m}\s+/bin/(true|false)", txt, re.M)]
    return (PENDIENTE, f"{len(falta)} de {len(MODULOS)} sin bloquear") if falta else (APLICADA, "ya están bloqueados")


def _modulos_cambios(ctx: Contexto):
    cuerpo = "".join(f"install {m} /bin/true\nblacklist {m}\n" for m in MODULOS)
    return [Cambio("/etc/modprobe.d/sentinel-endurecer.conf", "# Sentinel · endurecimiento: módulos que casi nadie usa y que han tenido fallos graves\n# Para quitarlo: sudo sentinel endurecer revertir\n" + cuerpo)]


# ---------------------------------------------------------------------------- volcados de memoria
def _core_estado(ctx: Contexto):
    sin_suid = ctx.sysctl("fs.suid_dumpable") in ("0", "")
    ok = "hard core 0" in ctx.leer("/etc/security/limits.d/99-sentinel-endurecer.conf") and sin_suid
    if ok:
        return APLICADA, "ya están desactivados"
    anula = "" if sin_suid else _sysctl_anulan(ctx, {"fs.suid_dumpable": ("0",)}, "99-sentinel-coredump.conf")
    return PENDIENTE, "los programas pueden volcar su memoria a disco (puede incluir contraseñas)" + anula


def _core_cambios(ctx: Contexto):
    return [Cambio("/etc/security/limits.d/99-sentinel-endurecer.conf", "# Sentinel · endurecimiento: sin volcados de memoria\n* hard core 0\n"),
            Cambio("/etc/sysctl.d/99-sentinel-coredump.conf", "# Sentinel · endurecimiento\nfs.suid_dumpable = 0\n")]


# ---------------------------------------------------------------------------- actualizaciones automáticas de seguridad
def _auto_estado(ctx: Contexto):
    if not ctx.existe("/usr/bin/unattended-upgrade") and not ctx.existe("/usr/share/unattended-upgrades"):
        return BLOQUEADA, "falta instalar «unattended-upgrades» (sudo apt install unattended-upgrades); Sentinel no instala programas por su cuenta"
    t = ctx.leer("/etc/apt/apt.conf.d/20auto-upgrades") + ctx.leer("/etc/apt/apt.conf.d/52sentinel-autoupdates")
    ok = re.search(r'APT::Periodic::Update-Package-Lists\s+"1"', t) and re.search(r'APT::Periodic::Unattended-Upgrade\s+"1"', t)
    return (APLICADA, "ya se instalan solas") if ok else (PENDIENTE, "las actualizaciones de seguridad esperan a que las instales a mano")


def _auto_cambios(ctx: Contexto):
    return [Cambio("/etc/apt/apt.conf.d/52sentinel-autoupdates", '// Sentinel · endurecimiento: parches de seguridad automáticos\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n')]


# ---------------------------------------------------------------------------- SSH (solo si hay servidor SSH; nunca te deja fuera)
def _sshd_hay(ctx: Contexto) -> bool:
    """¿Hay un servidor SSH instalado? (puede quedar un sshd_config suelto de uno desinstalado: eso no cuenta)"""
    return ctx.existe("/etc/ssh/sshd_config") and (ctx.existe("/usr/sbin/sshd") or ctx.existe("/sbin/sshd"))


LLAVE = re.compile(r"(?:^|\s)(?:sk-)?(?:ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-[\w-]+)(?:@openssh\.com)?\s+AAAA[0-9A-Za-z+/]{20,}")
SIN_ENTRADA = ("nologin", "false", "sync", "shutdown", "halt")


def _ssh_cuentas(ctx: Contexto) -> list:
    """[(nombre, carpeta)] de las personas que podrían entrar, sin contar a root."""
    cuentas, hay_passwd = [], False
    for linea in ctx.leer("/etc/passwd").splitlines():
        c = linea.split(":")
        if len(c) == 7 and c[2].isdigit():
            hay_passwd = True
            if c[2] != "0" and c[6].rsplit("/", 1)[-1] not in SIN_ENTRADA and c[5] not in ("", "/", "/nonexistent"):
                cuentas.append((c[0], c[5]))
    base = "" if ctx.raiz == "/" else ctx.raiz.rstrip("/")
    carpetas = [h for h in glob.glob(ctx.ruta("/Users/*")) if os.path.basename(h) != "Shared"] + ([] if hay_passwd else glob.glob(ctx.ruta("/home/*")))      # macOS no las anota en /etc/passwd
    return cuentas + [(os.path.basename(h), h[len(base):]) for h in carpetas]


def _ssh_tiene_llave(ctx: Contexto, carpetas: list) -> bool:
    """¿Alguna tiene una llave de verdad en authorized_keys? (un archivo con solo comentarios no deja entrar)

    Si no se encontró ninguna y alguna no se puede abrir, no se puede afirmar nada: SinPermiso."""
    sin_permiso = None
    for carpeta in carpetas:
        try:
            texto = ctx.leer_protegido(carpeta + "/.ssh/authorized_keys")
        except SinPermiso as e:
            sin_permiso = e
            continue
        if any(LLAVE.search(ln) for ln in texto.splitlines() if not ln.lstrip().startswith("#")):
            return True
    if sin_permiso:
        raise sin_permiso
    return False


def _ssh_con_clave(ctx: Contexto, nombres: list) -> bool:
    """¿Alguna de esas cuentas tiene contraseña utilizable? En macOS no hay /etc/shadow: se da por hecho que las personas la tienen."""
    if not ctx.existe("/etc/shadow"):
        return bool(nombres) and ctx.existe("/Users")
    campos = (ln.split(":") for ln in ctx.leer_protegido("/etc/shadow").splitlines())
    return any(len(c) > 1 and c[0] in nombres and c[1].startswith("$") for c in campos)


def _ssh_admitidas(ctx: Contexto, cuentas: list) -> list:
    """De esas cuentas, las que sshd deja pasar según AllowUsers, DenyUsers, AllowGroups y DenyGroups (esas listas suman todas sus líneas)."""
    reglas: dict = {"allowusers": [], "denyusers": [], "allowgroups": [], "denygroups": []}
    for clave, args, _, _ in _ssh_lineas(ctx, "/etc/ssh/sshd_config"):
        if clave in reglas:
            reglas[clave] += [a.split("@")[0] for a in args]          # «usuario@equipo»: solo se puede comprobar el usuario
    if not any(reglas.values()):
        return cuentas
    grupos: dict = {}
    if reglas["allowgroups"] or reglas["denygroups"]:
        por_id = {}
        for linea in ctx.leer("/etc/group").splitlines():
            c = linea.split(":")
            if len(c) == 4:
                por_id[c[2]] = c[0]
                for miembro in c[3].split(","):
                    grupos.setdefault(miembro, set()).add(c[0])
        for linea in ctx.leer("/etc/passwd").splitlines():
            c = linea.split(":")
            if len(c) == 7 and c[3] in por_id:
                grupos.setdefault(c[0], set()).add(por_id[c[3]])
    esta = lambda nombres, patrones: any(fnmatch.fnmatchcase(n, p) for n in nombres for p in patrones)

    def admitida(nombre: str) -> bool:
        suyos = grupos.get(nombre, ())
        return not (esta([nombre], reglas["denyusers"]) or (reglas["allowusers"] and not esta([nombre], reglas["allowusers"]))
                    or esta(suyos, reglas["denygroups"]) or (reglas["allowgroups"] and not esta(suyos, reglas["allowgroups"])))
    return [c for c in cuentas if admitida(c[0])]


def _ssh_root_es_la_unica_entrada(ctx: Contexto, root: str, claves: str) -> bool:
    """Hoy se puede entrar como root y nadie más puede: prohibirlo dejaría sin acceso. `root` y `claves`: PermitRootLogin y PasswordAuthentication vigentes."""
    root = root or "prohibit-password"
    if root in ("no", "forced-commands-only"):
        return False
    if not _ssh_admitidas(ctx, [("root", "/root")]):
        return False
    cuentas = _ssh_admitidas(ctx, _ssh_cuentas(ctx))
    if _ssh_tiene_llave(ctx, [c for _, c in cuentas]) or (claves != "no" and _ssh_con_clave(ctx, [n for n, _ in cuentas])):
        return False
    return _ssh_tiene_llave(ctx, ["/root", "/var/root"]) or (root == "yes" and claves != "no" and _ssh_con_clave(ctx, ["root"]))


SSH_INCLUDE_MAX = 16      # el mismo tope de «Include» anidados que sshd
SSH_ALIAS = {"challengeresponseauthentication": "kbdinteractiveauthentication"}      # el nombre antiguo es el mismo ajuste (desde OpenSSH 8.7)


def _ssh_archivos(ctx: Contexto, patron: str) -> list[str]:
    """Los archivos que abre un «Include», en el orden en que los lee sshd (una ruta relativa parte de /etc/ssh)."""
    if not patron.startswith("/"):
        patron = "/etc/ssh/" + patron
    base = "" if ctx.raiz == "/" else ctx.raiz.rstrip("/")
    return [f[len(base):] for f in sorted(glob.glob(ctx.ruta(patron)))]


def _ssh_lineas(ctx: Contexto, ruta: str, nivel: int = 0):
    """Opciones generales tal como las lee sshd: (clave, argumentos, archivo, línea).

    Como gana el primer valor, cada «Include» se abre justo donde está escrito. Lo que va dentro de un bloque «Match» no cuenta: solo vale en algunos casos."""
    en_match = False
    for n, linea in enumerate(ctx.leer_protegido(ruta).splitlines(), 1):
        m = re.match(r"\s*([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)", linea)          # un comentario empieza por «#» y no coincide
        if not m:
            continue
        clave = m.group(1).lower()
        args = [a.strip('"') for a in re.findall(r'"[^"]*"|\S+', re.sub(r"\s#.*", "", m.group(2)))]
        if not args:
            continue
        if clave == "match":
            en_match = args[0].lower() != "all"
        elif en_match:
            continue
        elif clave != "include":
            yield clave, args, ruta, n
        elif nivel < SSH_INCLUDE_MAX:
            for patron in args:
                for f in _ssh_archivos(ctx, patron):
                    yield from _ssh_lineas(ctx, f, nivel + 1)


def _ssh_vigentes(ctx: Contexto, *claves: str) -> dict:
    """{clave en minúsculas: (valor, archivo, línea)} que usa sshd: la primera aparición de cada opción pedida.

    Deja de leer en cuanto las tiene todas: un archivo protegido que venga después no cambia el resultado."""
    faltan = {SSH_ALIAS.get(c.lower(), c.lower()) for c in claves}
    vigentes: dict = {}
    for clave, args, ruta, n in _ssh_lineas(ctx, "/etc/ssh/sshd_config"):
        clave = SSH_ALIAS.get(clave, clave)
        if clave in faltan:
            vigentes[clave] = (args[0].lower(), ruta, n)
            faltan.discard(clave)
            if not faltan:
                break
    return vigentes


def _ssh_valor(vigentes: dict, clave: str) -> str:
    return vigentes.get(SSH_ALIAS.get(clave.lower(), clave.lower()), ("",))[0]


def _ssh_defecto(clave: str) -> str:
    """El valor que usa sshd cuando el ajuste no está escrito en ningún archivo (el compilado, no el que trae de fábrica el archivo de cada distribución).

    UsePAM: en OpenSSH común vale «no» (Debian y Ubuntu lo escriben «yes» en su archivo), pero la versión de Apple lo trae encendido.
    KbdInteractiveAuthentication vale «yes» aunque el archivo de Ubuntu lo ponga en «no»: ese «no» solo cuenta si está escrito."""
    return {"passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "usepam": "yes" if plataforma.ES_MAC else "no",
            "permitrootlogin": "prohibit-password"}.get(clave.lower(), "")


def _sshd_t(ctx: Contexto):
    """Lo que sshd aplica de verdad (`sshd -T`, solo como root): {opción en minúsculas: primer valor}, o None si no se pudo.

    Se prueba primero sin `-C` (así no se mezclan bloques «Match»); si esa versión lo exige, con un usuario y un origen de ejemplo."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    if ctx.raiz != "/" and ctx.ejecutar is core.run:          # una raíz de prueba no es el sistema: sshd leería el de verdad
        return None
    for binario in ("sshd", "/usr/sbin/sshd"):
        for extra in ([], ["-C", "user=root,host=localhost,addr=127.0.0.1"]):
            rc, out = ctx.run([binario, "-T", *extra], 15)
            if rc != 0:
                continue
            datos: dict = {}
            for linea in out.splitlines():
                partes = linea.split(None, 1)
                if len(partes) == 2:
                    datos.setdefault(SSH_ALIAS.get(partes[0].lower(), partes[0].lower()), partes[1].split()[0].strip('"').lower())
            if "permitrootlogin" in datos or "passwordauthentication" in datos:
                return datos
    return None


def ssh_efectiva(ctx: Contexto | None = None, *claves: str) -> tuple[dict, str]:
    """({opción en minúsculas: valor}, origen) con la configuración que aplica sshd: `sshd -T` si hay root; si no, los archivos
    (con «Include» y sin «Match») y los valores por defecto de sshd. El origen es «sshd -T» o «archivos». Puede lanzar SinPermiso."""
    ctx = ctx or Contexto()
    nombres = [SSH_ALIAS.get(c.lower(), c.lower()) for c in claves]
    t = _sshd_t(ctx)
    if t is not None:
        return {c: t.get(c) or _ssh_defecto(c) for c in nombres}, "sshd -T"
    return _ssh_con_defectos(_ssh_vigentes(ctx, *nombres), nombres), "archivos"


def _ssh_con_defectos(vigentes: dict, claves) -> dict:
    return {c: _ssh_valor(vigentes, c) or _ssh_defecto(c) for c in claves}


SSH_CLAVES_CONTRASENA = ("PasswordAuthentication", "KbdInteractiveAuthentication", "UsePAM")


def ssh_acepta_contrasenas(valores: dict) -> bool:
    """¿Se puede entrar con contraseña? Sí con PasswordAuthentication, y también por PAM (teclado interactivo) aunque aquella esté en «no»."""
    return valores["passwordauthentication"] == "yes" or (valores["kbdinteractiveauthentication"] == "yes" and valores["usepam"] == "yes")


def _ssh_anulan(ctx: Contexto, vigentes: dict, malas: list, propio: str) -> str:
    """Si el archivo de Sentinel ya está puesto y aun así algo sigue mal: quién lo impide."""
    if not ctx.existe(propio):
        return ""
    otros = [f"{k} «{vigentes[k.lower()][0]}» en {vigentes[k.lower()][1]}, línea {vigentes[k.lower()][2]}" for k in malas if k.lower() in vigentes and vigentes[k.lower()][1] != propio]
    if otros:
        return " · Lo anula " + "; ".join(otros) + ", que sshd lee antes que el archivo de Sentinel: comenta ahí ese ajuste (Sentinel no edita archivos del sistema)"
    return f" · sshd no está leyendo {propio}: añade «Include /etc/ssh/sshd_config.d/*.conf» al principio de /etc/ssh/sshd_config"


def _ssh_basico_estado(ctx: Contexto):
    if not _sshd_hay(ctx):
        return NO_APLICA, "no hay servidor SSH instalado"
    pedido = (("PermitRootLogin", "no"), ("X11Forwarding", "no"), ("PermitEmptyPasswords", "no"))
    v_ssh = _ssh_vigentes(ctx, *(k for k, _ in pedido), *SSH_CLAVES_CONTRASENA)
    falta = [k for k, v in pedido if _ssh_valor(v_ssh, k) != v]
    if not falta:
        return APLICADA, "SSH ya endurecido"
    if "PermitRootLogin" in falta and _ssh_root_es_la_unica_entrada(ctx, _ssh_valor(v_ssh, "PermitRootLogin"), "yes" if ssh_acepta_contrasenas(_ssh_con_defectos(v_ssh, [c.lower() for c in SSH_CLAVES_CONTRASENA])) else "no"):
        return BLOQUEADA, "NO se aplica: hoy solo se puede entrar por SSH como root y esta medida lo prohíbe. Crea antes otra cuenta con su llave (o contraseña) y comprueba que entra"
    return PENDIENTE, "falta definir: " + ", ".join(falta) + _ssh_anulan(ctx, v_ssh, falta, "/etc/ssh/sshd_config.d/90-sentinel-endurecer.conf")


def _ssh_basico_cambios(ctx: Contexto):
    return [Cambio("/etc/ssh/sshd_config.d/90-sentinel-endurecer.conf", "# Sentinel · endurecimiento de SSH (se puede borrar este archivo para deshacerlo)\nPermitRootLogin no\nX11Forwarding no\nPermitEmptyPasswords no\nMaxAuthTries 4\nLoginGraceTime 30\n")]


def _sshd_comprobar(ctx: Contexto):
    rc, out = ctx.run(["sshd", "-t"], 15)
    return (True, "sshd acepta la configuración") if rc == 0 else (False, "sshd rechaza la configuración: " + out.strip()[:160])


def _ssh_llaves_estado(ctx: Contexto):
    if not _sshd_hay(ctx):
        return NO_APLICA, "no hay servidor SSH instalado"
    v_ssh = _ssh_vigentes(ctx, "PermitRootLogin", *SSH_CLAVES_CONTRASENA)
    if not ssh_acepta_contrasenas(_ssh_con_defectos(v_ssh, [c.lower() for c in SSH_CLAVES_CONTRASENA])):
        return APLICADA, "SSH ya exige llave"
    entra_root = _ssh_valor(v_ssh, "PermitRootLogin") not in ("no", "forced-commands-only")      # la llave de root no sirve si root no puede entrar
    entra_root = entra_root and bool(_ssh_admitidas(ctx, [("root", "/root")]))
    if not _ssh_tiene_llave(ctx, [c for _, c in _ssh_admitidas(ctx, _ssh_cuentas(ctx))] + (["/root", "/var/root"] if entra_root else [])):
        return BLOQUEADA, "NO se aplica: nadie que pueda entrar tiene una llave SSH autorizada y te quedarías sin poder entrar. Crea una con «ssh-copy-id» primero"
    anula = _ssh_anulan(ctx, v_ssh, ["PasswordAuthentication", "KbdInteractiveAuthentication"], "/etc/ssh/sshd_config.d/91-sentinel-solo-llaves.conf")
    return PENDIENTE, "SSH todavía acepta contraseñas (las prueban a la fuerza todo el día)" + anula


def _ssh_llaves_cambios(ctx: Contexto):
    return [Cambio("/etc/ssh/sshd_config.d/91-sentinel-solo-llaves.conf", "# Sentinel · SSH solo con llave (se puede borrar este archivo para deshacerlo)\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\n")]      # el último es el nombre antiguo del anterior: OpenSSH previo a 8.7 lo lee como ajuste propio


def _ssh_recargar(ctx: Contexto) -> list:
    """La unidad se llama «ssh» en Debian y Ubuntu y «sshd» en Fedora, Arch y openSUSE."""
    hay = lambda n: any(ctx.existe(f"{d}/{n}.service") for d in ("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"))
    return [["systemctl", "reload", "sshd" if hay("sshd") and not hay("ssh") else "ssh"]]


# ---------------------------------------------------------------------------- reglas de auditoría
AUDIT_REGLAS = """# Sentinel · endurecimiento: reglas de auditoría básicas (CIS)
-w /etc/passwd -p wa -k identidad
-w /etc/shadow -p wa -k identidad
-w /etc/group -p wa -k identidad
-w /etc/gshadow -p wa -k identidad
-w /etc/sudoers -p wa -k privilegios
-w /etc/sudoers.d/ -p wa -k privilegios
-w /etc/ssh/sshd_config -p wa -k ssh
-w /etc/ssh/sshd_config.d/ -p wa -k ssh
-w /var/log/sudo.log -p wa -k privilegios
-w /sbin/insmod -p x -k modulos
-w /sbin/rmmod -p x -k modulos
-w /sbin/modprobe -p x -k modulos
-a always,exit -F arch=b64 -S init_module,delete_module,finit_module -k modulos
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k hora
"""


def _audit_estado(ctx: Contexto):
    if not ctx.existe("/sbin/auditd") and not ctx.existe("/usr/sbin/auditd"):
        return BLOQUEADA, "falta instalar «auditd» (sudo apt install auditd); Sentinel no instala programas por su cuenta"
    reglas = ctx.leer_protegido("/etc/audit/rules.d/90-sentinel-endurecer.rules")          # /etc/audit solo lo abre un administrador
    return (APLICADA, "ya están") if "-k identidad" in reglas else (PENDIENTE, "auditd no vigila cambios en cuentas, sudo ni SSH")


def _audit_cambios(ctx: Contexto):
    return [Cambio("/etc/audit/rules.d/90-sentinel-endurecer.rules", AUDIT_REGLAS, 0o640)]


MEDIDAS = [
    Medida("kernel-red", "Red: ignorar redirecciones y rutas falsas", "Ajusta 12 parámetros de la red del sistema: no aceptar redirecciones ICMP ni rutas de origen, activar las «syncookies» y anotar paquetes imposibles.",
           "Evita que alguien en tu red te desvíe el tráfico (man-in-the-middle) o te tumbe con una inundación de conexiones.", "ninguno", "basico",
           _sysctl_estado(SYSCTL_RED, "99-sentinel-red.conf", ESTRICTOS_RED),_sysctl_cambios("99-sentinel-red.conf", SYSCTL_RED, "red", ESTRICTOS_RED), lambda ctx: [["sysctl", "--system"]],
           nota="Si el filtro de ruta inversa está apagado, se pone en modo flexible (2) para no romper VPN como Tailscale; si ya está en estricto (1), se respeta. Si ufw contradice alguno en /etc/ufw/sysctl.conf, se ajustan solo esas líneas."),
    Medida("kernel-proteccion", "Kernel: ocultar direcciones internas y proteger archivos temporales", "Esconde direcciones de memoria del kernel, restringe `dmesg`, protege enlaces y archivos en carpetas compartidas y desactiva BPF para usuarios sin privilegios.",
           "Dificulta que un programa malicioso ya dentro de tu cuenta escale a administrador.", "ninguno", "basico",
           _sysctl_estado(SYSCTL_KERNEL, "99-sentinel-kernel.conf", TOLERAR_KERNEL),_sysctl_cambios("99-sentinel-kernel.conf", SYSCTL_KERNEL, "kernel"), lambda ctx: [["sysctl", "--system"]]),
    Medida("modulos-raros", "Bloquear módulos del kernel que casi nadie usa", "Impide cargar 9 módulos antiguos o raros (cramfs, jffs2, dccp, sctp…).",
           "Han tenido fallos graves de seguridad y un atacante los carga a propósito para aprovecharlos.", "ninguno", "basico",
           _modulos_estado, _modulos_cambios),
    Medida("ssh-basico", "SSH: sin root, sin X11 y con menos intentos", "Crea un archivo propio de SSH que prohíbe entrar como root y contraseñas vacías, y limita los intentos.",
           "Reduce lo que un atacante puede probar contra tu SSH.", "bajo", "basico", _ssh_basico_estado, _ssh_basico_cambios,
           _ssh_recargar, _sshd_comprobar, "Se comprueba con `sshd -t` antes de recargar; si falla se deshace solo."),
    Medida("actualizaciones-auto", "Instalar solas las actualizaciones de seguridad", "Activa los parches de seguridad automáticos (unattended-upgrades).",
           "La mayoría de los equipos comprometidos lo fueron por un fallo ya corregido que nadie instaló.", "bajo", "recomendado", _auto_estado, _auto_cambios,
           nota="Pueden reiniciar servicios al actualizar; no reinician el equipo."),
    Medida("sin-volcados", "No guardar la memoria de los programas que fallan", "Desactiva los volcados de memoria (core dumps).",
           "Un volcado puede contener contraseñas o llaves en texto plano.", "bajo", "recomendado", _core_estado, _core_cambios, lambda ctx: [["sysctl", "--system"]],
           nota="Si programas y depuras, dejarás de tener volcados para analizar."),
    Medida("auditoria-basica", "Auditoría: vigilar cuentas, sudo y SSH", "Agrega reglas a auditd para registrar cambios en usuarios, sudo, SSH y carga de módulos.",
           "Permite saber quién cambió qué si algo sale mal.", "bajo", "recomendado", _audit_estado, _audit_cambios, lambda ctx: [["augenrules", "--load"]]),
    Medida("ssh-solo-llaves", "SSH: entrar solo con llave, sin contraseña", "Desactiva el ingreso por contraseña en SSH, también el que pasa por PAM (teclado interactivo).",
           "Las contraseñas se prueban a la fuerza todo el día; una llave no.", "medio", "estricto", _ssh_llaves_estado, _ssh_llaves_cambios,
           _ssh_recargar, _sshd_comprobar, "Solo se aplica si ya hay una llave autorizada; así no te quedas sin acceso."),
]


# ---------------------------------------------------------------------------- motor
@dataclass
class Item:
    medida: Medida
    codigo: str
    detalle: str
    cambios: list = field(default_factory=list)


def indice_perfil(p: str) -> int:
    return PERFILES.index(p)


def medidas() -> list:
    """Las medidas de este sistema (en macOS son otras; el motor es el mismo)."""
    if plataforma.ES_MAC:
        from . import endurecer_mac          # importa este módulo: por eso va aquí
        return endurecer_mac.MEDIDAS
    return MEDIDAS


def plan(perfil: str = "recomendado", solo: list[str] | None = None, ctx: Contexto | None = None) -> list[Item]:
    if perfil not in PERFILES:
        raise ValueError(f"perfil desconocido: {perfil}")
    ctx = ctx or Contexto()
    out = []
    for m in medidas():
        if solo and m.id not in solo:
            continue
        if not solo and indice_perfil(m.perfil) > indice_perfil(perfil):
            continue
        try:
            codigo, detalle = m.estado(ctx)
        except SinPermiso:
            codigo, detalle = _estado_anotado(m.id)
        out.append(Item(m, codigo, detalle, m.cambios(ctx) if codigo == PENDIENTE else []))
    return out


def anotar_estado(ctx: Contexto | None = None) -> None:
    """Corre como administrador (vigilante, aplicar y revertir): deja anotado el estado de cada medida para que el panel, que corre con tu usuario, no tenga que adivinar.

    Solo consulta, en Linux y en macOS: no cambia ningún ajuste."""
    ctx = ctx or Contexto()
    vistas = {}
    for m in medidas():
        try:
            vistas[m.id] = list(m.estado(ctx))
        except SinPermiso:
            continue
    core.atomic_write_json(anotado_path(), {"at": core.now(), "version": core.VERSION, "medidas": vistas}, 0o640, share=True)


def _estado_anotado(medida_id: str) -> tuple[str, str]:
    a = core.read_json(anotado_path()) or {}
    visto = a.get("medidas", {}).get(medida_id)
    if visto and a.get("version") == core.VERSION and 0 <= core.now() - a.get("at", 0) <= ANOTADO_VALE:
        return visto[0], f"{visto[1]} (comprobado por el vigilante)"
    return SIN_COMPROBAR, "solo un administrador puede leerlo y el vigilante no lo ha comprobado hace poco; míralo con «sudo sentinel endurecer plan»"


def _guardar_json(path: str, obj) -> None:
    core.atomic_write_json(path, obj, 0o600)


def _marcar_cambio_propio(rutas: list[str]) -> None:
    """Avisa al vigilante de archivos de que estos cambios los hizo Sentinel (para que no los reporte como un ataque)."""
    rutas = sorted(set(rutas) | {os.path.realpath(r) for r in rutas})      # en macOS /etc es un enlace a /private/etc, que es lo que se vigila
    try:
        core.atomic_write_json(os.path.join(core.state_dir(), "self_changes.json"), {"at": core.now(), "paths": rutas}, 0o640, share=True)
    except OSError:
        pass


def aplicar(items: list[Item], ctx: Contexto | None = None, alerter=None) -> dict:
    """Aplica las medidas pendientes con copia de seguridad. Devuelve {«aplicadas»: [...], «revertidas»: [...], «omitidas»: [...], «carpeta»: ...}."""
    ctx = ctx or Contexto()
    pend = [i for i in items if i.codigo == PENDIENTE]
    res = {"aplicadas": [], "revertidas": [], "omitidas": [(i.medida.id, i.detalle) for i in items if i.codigo != PENDIENTE and i.codigo != APLICADA], "sin_efecto": [], "carpeta": ""}
    if not pend:
        return res
    ts = time.strftime("%Y%m%d-%H%M%S")
    carpeta = os.path.join(base_dir(), ts)
    core.ensure_dir(os.path.join(carpeta, "copias"), 0o700)
    res["carpeta"] = carpeta
    manifiesto = {"fecha": core.iso(), "medidas": []}
    rutas_todas = []
    for it in pend:
        m = it.medida
        codigo, detalle = m.estado(ctx)             # una medida anterior de la tanda puede haber vuelto esta peligrosa
        if codigo == BLOQUEADA:
            res["omitidas"].append((m.id, detalle))
            continue
        cambios = it.cambios
        if any(c.ruta in rutas_todas for c in cambios):    # otra medida de esta tanda ya escribió ese archivo: se parte de como quedó, para no deshacer lo suyo
            cambios = m.cambios(ctx)
        previo = []
        for c in cambios:
            destino = ctx.ruta(c.ruta)
            existia = os.path.exists(destino)
            copia = ""
            if existia:
                copia = os.path.join(carpeta, "copias", re.sub(r"[^\w.-]", "_", c.ruta))
                shutil.copy2(destino, copia)
            previo.append({"ruta": c.ruta, "existia": existia, "copia": copia})
        entrada = {"id": m.id, "archivos": previo}
        cargados = _sysctl_puestos(ctx, cambios)          # lo que el kernel tiene ahora: borrar el archivo no lo devuelve solo
        if cargados:
            entrada["sysctl"] = cargados
        if m.deshacer:
            entrada["deshacer"] = m.deshacer(ctx)        # antes de cambiar nada: depende de cómo está ahora
        manifiesto["medidas"].append(entrada)
        _guardar_json(os.path.join(carpeta, "manifiesto.json"), manifiesto)          # el manifiesto se guarda ANTES de tocar nada
        for c in cambios:
            _escribir_cambio(ctx, c)
            rutas_todas.append(c.ruta)
        _marcar_cambio_propio(rutas_todas)
        for cmd in (m.despues(ctx) if m.despues else []):
            ctx.run(cmd, 60)
        ok, msg = (m.comprobar(ctx) if m.comprobar else (True, ""))
        if ok and m.deshacer and m.estado(ctx)[0] != APLICADA:
            ok, msg = False, "el sistema no aceptó el cambio"
        if not ok:
            _restaurar_medida(manifiesto["medidas"][-1], ctx)
            for cmd in (entrada["deshacer"] if m.deshacer else (m.despues(ctx) if m.despues else [])):
                ctx.run(cmd, 60)
            res["revertidas"].append((m.id, msg))
            manifiesto["medidas"].pop()
            _guardar_json(os.path.join(carpeta, "manifiesto.json"), manifiesto)
            continue
        res["aplicadas"].append(m.id)
        codigo, detalle = m.estado(ctx)          # escribir el archivo no basta: se mira si de verdad quedó así
        if codigo == PENDIENTE:
            res["sin_efecto"].append((m.id, detalle))
        if alerter:
            texto = f"Endurecimiento escrito, pero sigue pendiente: {m.titulo} ({detalle})" if codigo == PENDIENTE else f"Endurecimiento aplicado: {m.titulo}"
            alerter.emit("info", "endurecer", "sin_efecto" if codigo == PENDIENTE else "aplicada", texto, key=f"hard:{m.id}:{ts}", medida=m.id)
    _marcar_cambio_propio(rutas_todas)
    _anotar_sin_fallar(ctx)
    if not res["aplicadas"]:
        shutil.rmtree(carpeta, ignore_errors=True)
        res["carpeta"] = ""
    return res


def _anotar_sin_fallar(ctx: Contexto) -> None:
    """Tras cambiar algo se anota en el momento; si no se puede escribir, el vigilante lo hará más tarde."""
    try:
        anotar_estado(ctx)
    except OSError:
        pass


def _escribir_cambio(ctx: Contexto, c: Cambio) -> None:
    destino = ctx.ruta(c.ruta)
    core.ensure_dir(os.path.dirname(destino), 0o755)
    tmp = destino + ".sentinel-tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(c.contenido)
    os.chmod(tmp, c.modo)
    os.replace(tmp, destino)


def _reponer_ufw(ctx: Contexto, marca: str = "endurecimiento") -> bool:
    """Quita del archivo de ufw los ajustes puestos con esa marca. True si cambió algo."""
    destino = ctx.ruta(UFW_SYSCTL)
    try:
        with open(destino, encoding="utf-8", newline="") as f:
            texto = f.read()
    except (OSError, UnicodeDecodeError):
        return False
    repuesto = _ufw_reponer(texto, marca)
    if repuesto == texto:
        return False
    _escribir_cambio(ctx, Cambio(UFW_SYSCTL, repuesto, os.stat(destino).st_mode & 0o777))
    return True


def _restaurar_medida(entrada: dict, ctx: Contexto) -> None:
    for a in entrada["archivos"]:
        destino = ctx.ruta(a["ruta"])
        if a["ruta"] == UFW_SYSCTL:             # es de ufw y puede haber cambiado después: no se pisa con la copia
            _reponer_ufw(ctx)
        elif a["existia"] and a["copia"] and os.path.exists(a["copia"]):
            shutil.copy2(a["copia"], destino)
        else:
            try:
                os.remove(destino)
            except OSError:
                pass


def _sysctl_puestos(ctx: Contexto, cambios: list) -> dict:
    """{parámetro: [valor actual, valor que va a poner Sentinel]} de los que cambian."""
    out = {}
    for c in cambios:
        if c.ruta.startswith("/etc/sysctl.d/"):
            for linea in c.contenido.splitlines():
                m = LINEA_SYSCTL.match(linea)
                if m and ctx.sysctl(m.group(1)) not in ("", m.group(2)):
                    out[m.group(1)] = [ctx.sysctl(m.group(1)), m.group(2)]
    return out


def _sysctl_reponer(ctx: Contexto, medidas_hechas: list) -> list[str]:
    """Devuelve al kernel los valores de antes de los parámetros que ya no pide ningún archivo. Retorna los que no se dejan cambiar hasta reiniciar."""
    pedidos = {m.group(1).replace("/", ".") for ruta in _sysctl_archivos(ctx) for linea in ctx.leer(ruta).splitlines() if (m := LINEA_SYSCTL.match(linea))}
    quedan = []
    for entrada in reversed(medidas_hechas):
        for clave, (antes, puesto) in entrada.get("sysctl", {}).items():
            if clave in pedidos or ctx.sysctl(clave) != puesto:        # otro archivo ya decidió, o alguien lo cambió después
                continue
            ctx.run(["sysctl", "-w", f"{clave}={antes}"], 15)
            if ctx.sysctl(clave) != antes:
                quedan.append(clave)
    return quedan


def historial() -> list[str]:
    return sorted(d for d in os.listdir(base_dir()) if os.path.isfile(os.path.join(base_dir(), d, "manifiesto.json"))) if os.path.isdir(base_dir()) else []


def revertir(carpeta: str | None = None, ctx: Contexto | None = None, alerter=None) -> dict:
    """Deshace una tanda de endurecimiento (por defecto la última): restaura las copias o borra los archivos que creamos."""
    ctx = ctx or Contexto()
    hist = historial()
    nombre = carpeta or (hist[-1] if hist else "")
    if not nombre or nombre not in hist:
        return {"revertidas": [], "error": "No hay nada que revertir." if not hist else f"No existe la tanda «{carpeta}». Disponibles: {', '.join(hist)}"}
    man = core.read_json(os.path.join(base_dir(), nombre, "manifiesto.json"))
    ids, rutas = [], []
    for ent in man["medidas"]:
        _restaurar_medida(ent, ctx)
        ids.append(ent["id"]); rutas += [a["ruta"] for a in ent["archivos"]]
    _marcar_cambio_propio(rutas)
    por_id = {m.id: m for m in medidas()}
    visto = set()
    for ent in reversed(man["medidas"]):                 # las que son comandos: lo guardado al aplicar
        for cmd in ent.get("deshacer", []):
            ctx.run(cmd, 60)
    fallos = []
    for i in ids:
        m = por_id.get(i)
        for cmd in (m.despues(ctx) if m and m.despues and not m.deshacer else []):
            if tuple(cmd) not in visto:
                visto.add(tuple(cmd))
                if ctx.run(cmd, 60)[0] != 0 and cmd[:2] == ["systemctl", "reload"] and ctx.run(["systemctl", "is-active", cmd[2]], 15)[0] == 0:
                    fallos.append(" ".join(cmd))
    hasta_reiniciar = _sysctl_reponer(ctx, man["medidas"])
    # un interruptor puede negarse a volver atrás (macOS reciente no deja apagar Gatekeeper por comando): se mira, no se supone
    siguen = [(m.id, m.titulo) for m in (por_id.get(e["id"]) for e in man["medidas"] if e.get("deshacer")) if m and m.estado(ctx)[0] == APLICADA]
    ids = [i for i in ids if i not in {x for x, _ in siguen}]
    os.rename(os.path.join(base_dir(), nombre, "manifiesto.json"), os.path.join(base_dir(), nombre, "manifiesto.revertido.json"))
    _anotar_sin_fallar(ctx)
    if alerter:
        alerter.emit("info", "endurecer", "revertida", f"Endurecimiento revertido ({nombre}): {', '.join(ids)}", key=f"hard:rev:{nombre}")
    return {"revertidas": ids, "sin_deshacer": siguen, "hasta_reiniciar": hasta_reiniciar, "fallos": fallos, "error": ""}
