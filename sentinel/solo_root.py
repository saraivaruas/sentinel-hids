"""Quién puede escribir en el programa de Sentinel. Su código lo ejecuta root, así que solo root debe poder cambiarlo.

Se mira la carpeta del programa (/opt/sentinel), todo lo que tiene dentro y cada carpeta de arriba hasta «/». Las de arriba importan aunque el
programa esté bien: quien puede escribir en /opt puede renombrar /opt/sentinel y poner otra en su lugar. Es un problema lo que no es de root, lo que
tiene escritura para el grupo o para otros (022) y lo que tiene permisos extendidos (ACL): en Linux se ven con «getfacl -s» y en macOS con «ls -le».
Un enlace de dentro no tiene permisos propios, pero si lleva fuera del programa (o pasa por fuera), quien escribe allí cambia lo que ejecuta root: eso
también es un problema, y no se repara solo (se mira y se reinstala).

`reparar` toca SOLO la carpeta del programa, como el bloque «programa solo de root» de packaging/debian/postinst: borra las cachés de Python
(__pycache__; Python las vuelve a crear como root), deja todo de root sin escritura para el grupo ni para otros y quita las ACL. Nunca sigue un
enlace: recorre la carpeta por descriptores abiertos sin seguir enlaces, así que cambiar /opt/sentinel por otra cosa a mitad de camino no la desvía.
Las carpetas de arriba no se tocan nunca: pueden ser de otros programas, así que solo se dice con qué comando arreglarlas."""
from __future__ import annotations

import grp
import os
import pwd
import re
import shlex
import stat

from . import core, plataforma

ACL = "tiene permisos extendidos (ACL)"
ACL_ESCRIBE = "tiene permisos extendidos (ACL) que dejan escribir a otros"
MAX_DETALLE = 10
MAX_ENLACES = 40            # como Linux: con más enlaces seguidos, el sistema se rinde (ELOOP)
_LINEA_LS = re.compile(r"^([-dlbcpsw])[-rwxsStT]{9}[@+.]?\s")      # una línea de «ls -l»: tipo y permisos
_ACL_PERMITE = re.compile(r"^\s+\d+:\s+(\S+)\s+(?:inherited\s+)?allow\s+(\S+)")     # « 0: group:everyone allow add_file,…» de «ls -le» en macOS
# lo que en una ACL de macOS deja cambiar un archivo o lo que hay en una carpeta (no se ve en los permisos normales, a diferencia de Linux)
_ESCRIBIR_MAC = {"write", "append", "writeattr", "writeextattr", "writesecurity", "chown", "delete", "add_file", "add_subdirectory", "delete_child"}


def _usuario(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return f"el usuario {uid}"


def _grupo(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except (KeyError, OverflowError):
        return f"el grupo {gid}"


def carpetas_de_arriba(destino: str, tope: str = "/") -> list[str]:
    """Cada carpeta de arriba de `destino`, de la más cercana a «/» (o hasta `tope`, para las pruebas). Se sigue el camino escrito y también el
    real (si alguna carpeta del camino es un enlace, importan las dos cadenas). Una misma carpeta escrita de dos formas (en macOS /var es un enlace a
    /private/var) va una sola vez."""
    topes = {os.path.abspath(tope), os.path.realpath(tope)}
    out, vistas = [], set()
    for base in (os.path.abspath(destino), os.path.realpath(destino)):
        d = base
        while d not in topes:
            padre = os.path.dirname(d)
            if padre == d:
                break
            try:
                st = os.lstat(padre)
                clave = (st.st_dev, st.st_ino)
            except OSError:
                clave = padre
            if padre not in out and clave not in vistas:
                out.append(padre); vistas.add(clave)
            d = padre
    return out


def _sin_escapes(s: str) -> str:
    """getfacl escribe los caracteres raros de un nombre como \\ooo (octal, por byte)."""
    if "\\" not in s:
        return s
    b = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m.group(1), 8)]), s.encode("utf-8", "surrogateescape"))
    return b.decode("utf-8", "surrogateescape")          # como los nombres que da os, para que coincidan


def _acl_getfacl(salida: str) -> list[str]:
    return [_sin_escapes(ln[len("# file: "):]) for ln in salida.splitlines() if ln.startswith("# file: ")]


def _acl_ls(salida: str, base: str | None) -> dict:
    """Rutas con ACL según «ls -le» de macOS: cada entrada de la ACL va en una línea « 0: …» debajo de su archivo. `base` es la carpeta de
    «ls -leRA» (allí los nombres son relativos a cada sección, que empieza con «/ruta:»); None para «ls -led», donde cada línea trae la ruta.
    Devuelve {ruta: ¿alguna entrada deja escribir a alguien que no es root?}. Solo cuentan las entradas que permiten algo a otro que root: las que
    solo niegan (Apple las pone en carpetas del sistema, como «group:everyone deny delete») no dan ningún permiso."""
    out, actual, ultima = {}, base, None
    for ln in salida.splitlines():
        if base is not None and ln.startswith("/") and ln.endswith(":"):
            actual, ultima = ln[:-1], None
            continue
        m = _LINEA_LS.match(ln)
        if m:
            partes = ln.split(None, 8)
            ultima = None if m.group(1) == "l" or len(partes) < 9 else (partes[8] if base is None else os.path.join(actual, partes[8]))
            continue
        a = _ACL_PERMITE.match(ln) if ultima else None
        if a and a.group(1) != "user:root":
            out[ultima] = out.get(ultima, False) or bool(_ESCRIBIR_MAC & set(a.group(2).split(",")))
    return out


def _con_acl(run, es_mac: bool, programa: str | None, arriba: list[str]) -> tuple[dict, dict, str]:
    """({ruta del programa con ACL: ¿deja escribir a otros?}, lo mismo de las carpetas de arriba, motivo si no se pudieron revisar).
    `programa` None: solo las de arriba. En Linux una ACL que deja escribir ya se ve en los permisos del grupo (la máscara): allí basta con eso."""
    sueltas = ([programa] if programa else []) + arriba
    if es_mac:
        rc1, prog = run(["ls", "-leRA", programa], 120) if programa else (0, "")
        rc2, salida = run(["ls", "-led", *sueltas], 60) if sueltas else (0, "")
        if rc1 == 127 or rc2 == 127:
            return {}, {}, "no se pudo ejecutar ls"
        con = _acl_ls(salida, None)
        de_prog = _acl_ls(prog, programa)
        if programa in con:
            de_prog[programa] = con.pop(programa)
        return de_prog, con, ""
    rc, prog = run(["getfacl", "-R", "-s", "-p", "-P", programa], 120) if programa else (0, "")
    if rc == 127:
        return {}, {}, "falta getfacl (viene en el paquete acl)"
    rc, salida = run(["getfacl", "-s", "-p", *arriba], 60) if arriba else (0, "")
    if rc == 127:
        return {}, {}, "falta getfacl (viene en el paquete acl)"
    return dict.fromkeys(_acl_getfacl(prog), False), dict.fromkeys(_acl_getfacl(salida), False), ""


def _dentro(p: str, base: str) -> bool:
    return p == base or p.startswith(base.rstrip(os.sep) + os.sep)


def _ancestros(p: str) -> set:
    out = set()
    while os.path.dirname(p) != p:
        p = os.path.dirname(p); out.add(p)
    return out


def _a_donde_lleva(enlace: str, prog: str, arriba: set) -> str | None:
    """¿El enlace `enlace` (escrito con la ruta real de su carpeta) sale del programa? `prog` es la ruta real del programa y `arriba` sus carpetas de
    arriba (reales). None si no sale; si sale, el motivo.

    Se sigue como lo hace el sistema, nombre por nombre y enlace por enlace (lo mismo que os.path.realpath), y se anota cada carpeta en la que se busca
    un nombre. No basta con el destino final: un enlace que pasa por /home/x/y y vuelve al programa también lo decide quien escribe en /home/x. Las
    carpetas del programa y las de arriba ya se revisan aparte. Un enlace roto se juzga igual, por a dónde apunta: si lleva fuera, quien pueda crear
    allí lo que falta decide qué ejecuta root. Uno que da vueltas sin salir (más de MAX_ENLACES seguidos) no lleva a ninguna parte."""
    try:
        objetivo = os.readlink(enlace)
    except OSError:
        return None
    ruta, resto, saltos, por = os.path.dirname(enlace), [], 0, None
    while True:
        if objetivo.startswith("/"):
            ruta = "/"
        resto.extend(reversed(objetivo.split("/")))          # lo que falta recorrer, con el nombre siguiente al final
        while resto:
            nombre = resto.pop()
            if nombre in ("", "."):
                continue
            if nombre == "..":
                ruta = os.path.dirname(ruta)
                continue
            nueva = os.path.join(ruta, nombre)
            if por is None and not (_dentro(ruta, prog) or ruta in arriba):
                por = nueva                                  # quien escribe en `ruta` decide qué hay en `nueva`
            try:
                es_enlace = stat.S_ISLNK(os.lstat(nueva).st_mode)
                objetivo = os.readlink(nueva) if es_enlace else ""
            except OSError:
                es_enlace = False                            # no existe (o no se puede mirar): se sigue por el nombre, como realpath
            if es_enlace:
                break
            ruta = nueva
        else:
            if not _dentro(ruta, prog):
                return f"lleva fuera del programa, a {ruta}" + ("" if os.path.lexists(ruta) else ", que hoy no existe")
            return f"pasa por fuera del programa, por {por}, antes de volver a él" if por else None
        saltos += 1
        if saltos > MAX_ENLACES:
            return f"pasa por fuera del programa, por {por}" if por else None


def _enlaces_fuera(enlaces: list[str], destino: str) -> list[dict]:
    """Los enlaces de dentro del programa que salen de él, como problemas: [{«ruta», «motivos»}]."""
    prog = os.path.realpath(destino)
    arriba = _ancestros(prog)
    out = []
    for p in enlaces:
        real = os.path.join(prog, os.path.relpath(p, destino))    # el recorrido no entra en enlaces: lo de en medio son carpetas de verdad
        motivo = _a_donde_lleva(real, prog, arriba)
        if motivo:
            out.append({"ruta": p, "motivos": [motivo]})
    return out


def _problema(ruta: str, st, uid_root: int, gid_root: int | None) -> dict:
    """Lo que está mal en `st`. `gid_root` None: el grupo no se mira (en las carpetas de arriba solo importa si puede escribir)."""
    p = {"ruta": ruta, "motivos": [], "dueno": st.st_uid != uid_root, "grupo": gid_root is not None and st.st_gid != gid_root, "escritura": bool(st.st_mode & 0o022), "acl": False,
         "acl_escribe": False}
    if p["dueno"]:
        p["motivos"].append(f"su dueño es {_usuario(st.st_uid)}, no root")
    if p["grupo"]:
        p["motivos"].append(f"su grupo es {_grupo(st.st_gid)}, no el de root")
    if st.st_mode & 0o020:
        p["motivos"].append("el grupo puede escribir")
    if st.st_mode & 0o002:
        p["motivos"].append("cualquier usuario puede escribir")
    return p


def revisar(destino: str, run=None, es_mac: bool | None = None, uid_root: int = 0, gid_root: int = 0, tope: str = "/") -> dict:
    """Solo lee. Devuelve {«destino», «existe», «enlace» (a dónde apunta si el programa es un enlace), «programa» y «arriba» (los problemas:
    [{«ruta», «motivos», «dueno», «grupo», «escritura», «acl», «acl_escribe»}]), «enlaces» (los enlaces de dentro que salen del programa: [{«ruta»,
    «motivos»}]), «carpetas_arriba», «caches» (las cachés de Python y lo que tienen) y «acl» (por qué no se revisaron las ACL, o "")."""
    run = run or core.run
    es_mac = plataforma.ES_MAC if es_mac is None else es_mac
    destino = os.path.abspath(destino)
    r = {"destino": destino, "existe": os.path.lexists(destino), "enlace": None, "programa": [], "arriba": [], "carpetas_arriba": carpetas_de_arriba(destino, tope),
         "caches": [], "enlaces": [], "acl": ""}
    if not r["existe"]:
        return r
    if os.path.islink(destino):
        r["enlace"] = os.readlink(destino)
    elementos, enlaces = {}, []
    if not r["enlace"] and os.path.isdir(destino):
        try:
            elementos[destino] = os.lstat(destino)
        except OSError:
            pass
        for actual, dirs, files in core.recorrer(destino):
            en_cache = "__pycache__" in os.path.relpath(actual, destino).split(os.sep)
            for n in dirs + files:
                p = os.path.join(actual, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    enlaces.append(p)                        # un enlace no da permisos: lo que importa es su carpeta y a dónde lleva
                    continue
                elementos[p] = st
                if en_cache or (n == "__pycache__" and stat.S_ISDIR(st.st_mode)):
                    r["caches"].append(p)
    arriba = {}
    for d in r["carpetas_arriba"]:
        try:
            st = os.lstat(d)
        except OSError:
            continue
        if not stat.S_ISLNK(st.st_mode):                     # un enlace del camino: cuenta la carpeta que lo tiene y la real, que también están en la lista
            arriba[d] = st
    acl_prog, acl_arriba, r["acl"] = _con_acl(run, es_mac, destino if elementos else None, list(arriba))
    for lista, items, acl, gid in ((r["programa"], elementos, acl_prog, gid_root), (r["arriba"], arriba, acl_arriba, None)):
        for p, st in items.items():
            pr = _problema(p, st, uid_root, gid)
            if p in acl:
                pr["acl"], pr["acl_escribe"] = True, acl[p]
                pr["motivos"].append(ACL_ESCRIBE if acl[p] else ACL)
            if pr["motivos"]:
                lista.append(pr)
    r["programa"].sort(key=lambda x: x["ruta"])
    r["enlaces"] = sorted(_enlaces_fuera(enlaces, destino), key=lambda x: x["ruta"])
    return r


def grave(problemas: list[dict]) -> bool:
    """¿Alguien más que root puede escribir (o cambiar los permisos, por ser el dueño)? Un grupo ajeno sin escritura no lo es, ni una ACL que no deja
    escribir. En Linux una ACL que da escritura ya se ve en los permisos (su máscara son los del grupo); en macOS no, y se mira cada entrada."""
    return any(p["dueno"] or p["escritura"] or p["acl_escribe"] for p in problemas)


def detalle(problemas: list[dict]) -> list[str]:
    out = [f"{p['ruta']}: {', '.join(p['motivos'])}" for p in problemas[:MAX_DETALLE]]
    if len(problemas) > MAX_DETALLE:
        out.append(f"… y {len(problemas) - MAX_DETALLE} más")
    return out


def comandos_arriba(arriba: list[dict], es_mac: bool) -> str:
    """Los comandos para arreglar a mano las carpetas de arriba (Sentinel no las cambia solo)."""
    q = lambda xs: " ".join(shlex.quote(x) for x in xs)
    dueno = [p["ruta"] for p in arriba if p["dueno"]]
    escritura = [p["ruta"] for p in arriba if p["escritura"]]
    acl = [p["ruta"] for p in arriba if p["acl"]]
    cmds = []
    if dueno:
        cmds.append(f"sudo chown {'root:wheel' if es_mac else 'root:root'} {q(dueno)}")
    if escritura:
        cmds.append(f"sudo chmod go-w {q(escritura)}")
    if acl:
        cmds.append(f"sudo chmod -N {q(acl)}" if es_mac else f"sudo setfacl -b {q(acl)}")
    return " && ".join(cmds)


# ---------- reparar (solo la carpeta del programa)
def _fijar(fd: int, uid: int, gid: int) -> int:
    st = os.fstat(fd)
    n = 0
    if (st.st_uid, st.st_gid) != (uid, gid):
        os.fchown(fd, uid, gid); n = 1
    modo = stat.S_IMODE(os.fstat(fd).st_mode)               # chown puede quitar el setuid: se vuelve a leer
    if modo & 0o022:
        os.fchmod(fd, modo & ~0o022); n = 1
    return n


def _borrar(nombre: str, dir_fd: int) -> None:
    """Borra la carpeta `nombre` (dentro de `dir_fd`) con todo lo que tiene, sin seguir enlaces."""
    for _ruta, dirs, files, fd in os.fwalk(nombre, topdown=False, dir_fd=dir_fd, follow_symlinks=False):
        for f in files:
            os.unlink(f, dir_fd=fd)
        for d in dirs:
            if stat.S_ISLNK(os.stat(d, dir_fd=fd, follow_symlinks=False).st_mode):
                os.unlink(d, dir_fd=fd)
            else:
                os.rmdir(d, dir_fd=fd)
    os.rmdir(nombre, dir_fd=dir_fd)


def reparar(destino: str, run=None, es_mac: bool | None = None, uid: int = 0, gid: int = 0) -> tuple[bool, str]:
    """Deja `destino` solo de root, como el postinst: cachés de Python fuera, dueño root, sin escritura para el grupo ni para otros y sin ACL.

    Se recorre de arriba abajo por descriptores: cada carpeta queda de root antes de mirar lo que tiene dentro, así que desde ahí nadie más puede
    cambiar sus entradas mientras se reparan. Devuelve (¿todo bien?, qué se hizo)."""
    run = run or core.run
    es_mac = plataforma.ES_MAC if es_mac is None else es_mac
    if not hasattr(os, "fwalk"):
        return False, "este Python no puede recorrer carpetas sin seguir enlaces: arréglalo a mano"
    st0 = os.lstat(destino)
    if not stat.S_ISDIR(st0.st_mode):
        return False, "ya no es una carpeta (¿un enlace?): no se toca"
    cambiados, caches, raros, errores = 0, 0, [], []
    try:
        for ruta, dirs, files, dfd in os.fwalk(destino, follow_symlinks=False, onerror=errores.append):
            if ruta == destino and not os.path.samestat(st0, os.fstat(dfd)):
                return False, "la carpeta cambió mientras se reparaba: no se toca"
            cambiados += _fijar(dfd, uid, gid)
            for d in [d for d in dirs if d == "__pycache__"]:
                st = os.stat(d, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) and st.st_dev == st0.st_dev:      # como «find -xdev»: no se pasa a otro disco
                    _borrar(d, dfd); dirs.remove(d); caches += 1
            for n in dirs + files:
                try:
                    st = os.stat(n, dir_fd=dfd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    continue                                 # se arregla al entrar en ella
                if (st.st_uid, st.st_gid) != (uid, gid):
                    os.chown(n, uid, gid, dir_fd=dfd, follow_symlinks=False); cambiados += 1
                if stat.S_ISLNK(st.st_mode):
                    continue                                 # los permisos de un enlace no cuentan (y no se siguen)
                if not stat.S_ISREG(st.st_mode):
                    raros.append(os.path.join(ruta, n))
                modo = stat.S_IMODE(os.stat(n, dir_fd=dfd, follow_symlinks=False).st_mode)
                if modo & 0o022:
                    os.chmod(n, modo & ~0o022, dir_fd=dfd); cambiados += 1     # su carpeta ya es solo de root: nadie pudo cambiarlo por un enlace
    except RecursionError:
        return False, "hay carpetas anidadas demasiado profundas: arréglalo a mano"
    partes = [f"{cambiados} cambio(s) de dueño o permisos", f"{caches} carpeta(s) de cachés de Python borrada(s)"]
    ok = not errores
    rc, out = run(["chmod", "-R", "-N", destino] if es_mac else ["setfacl", "-R", "-P", "-b", destino], 300)
    if rc == 0:
        partes.append("permisos extendidos (ACL) quitados")
    elif rc == 127 and not es_mac:
        partes.append("no se quitaron los permisos extendidos (ACL): falta setfacl (viene en el paquete acl)")
    else:
        ok = False; partes.append(f"no se pudieron quitar los permisos extendidos (ACL): {out.strip()[-120:]}")
    if raros:
        partes.append("ni archivos ni carpetas (revísalos): " + ", ".join(raros[:5]))
    if errores:
        partes.append("no se pudo entrar en: " + ", ".join(str(getattr(e, "filename", "") or e) for e in errores[:5]))
    return ok, "; ".join(partes)
