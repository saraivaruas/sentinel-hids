"""`sentinel doctor`: revisa la instalación de Sentinel (de qué forma se instaló, restos de otras formas, quién puede escribir en el programa, clave de
firma, actualizaciones y monitor).

Solo lee. Cada comprobación da «ok», «aviso» o «fallo», con una frase llana y, si hay arreglo, cómo hacerlo. Las rutas y los comandos se pueden
inyectar (`Ctx`) para probarlo con carpetas temporales, sin tocar el equipo real."""
from __future__ import annotations

import contextlib
import glob
import os
import re
import shlex
import shutil
import tempfile
import time
from dataclasses import dataclass

from . import core, manifiesto, openpgp, plataforma, servicio, sigcheck, solo_root, update

OK, AVISO, FALLO = "ok", "aviso", "fallo"
DIAS_AVISO_CLAVE = sigcheck.DIAS_AVISO_CLAVE            # un único valor compartido con la actualización automática
LATIDO_MAX = 120
SUFIJOS_SOBRANTES = (".nuevo", ".viejo", ".fallida", ".anterior")
LLAVERO_APT = "sentinel-archive-keyring.gpg"         # el único llavero de /etc/apt/keyrings que pone al día el postinst (y que se repara)
GUIA_REINSTALAR = sigcheck.GUIA_REINSTALAR


@dataclass
class Ctx:
    destino: str = ""
    enlace_local: str = "/usr/local/bin/sentinel"
    etc_systemd: str = "/etc/systemd/system"
    lib_systemd: str = "/lib/systemd/system"
    apt_lista: str = "/etc/apt/sources.list.d/sentinel.list"
    apt_keyrings: str = "/etc/apt/keyrings"
    llavero_paquete: str = "/usr/share/keyrings/sentinel-archive-keyring.gpg"
    clave: str = ""
    run: object = None
    es_mac: object = None
    es_root: object = None
    uid_root: int = 0                      # el dueño que debe tener el llavero de APT para tocarlo (root), y el del programa
    gid_root: int = 0                      # el grupo que debe tener el programa (root; wheel en macOS, que también es el 0)
    raiz: str = "/"                        # hasta dónde se miran las carpetas de arriba del programa (las pruebas usan una carpeta temporal)
    ahora: object = None

    def __post_init__(self):
        self.destino = self.destino or update.DESTINO
        self.clave = self.clave or sigcheck.key_path()
        self.run = self.run or core.run
        self.es_mac = plataforma.ES_MAC if self.es_mac is None else self.es_mac
        self.es_root = core.is_root() if self.es_root is None else self.es_root
        self.ahora = self.ahora if self.ahora is not None else core.now()

    def programa(self) -> str:
        return os.path.join(self.destino, "bin", "sentinel")


def _item(id_: str, titulo: str, estado: str, texto: str, arreglo: str | None = None, detalle: list | None = None, reparar: dict | None = None) -> dict:
    """`reparar` (si se puede arreglar con «doctor --reparar»): {"tipo": ..., "rutas": [...], "anuncio": «frase de lo que se hará»}."""
    return {"id": id_, "titulo": titulo, "estado": estado, "texto": texto, "arreglo": arreglo, "detalle": detalle or [], "reparar": reparar, "reparable": bool(reparar)}


def _dueno_dpkg(ctx: Ctx) -> bool:
    return (not ctx.es_mac) and ctx.run(["dpkg-query", "-S", ctx.programa()], 10)[0] == 0


def _anotado(ctx: Ctx) -> str | None:
    try:
        with open(os.path.join(ctx.destino, "origen"), encoding="utf-8") as f:
            o = f.read(64).strip()
    except OSError:
        return None
    return o if o in update.ORIGENES else None


def _actualizacion_en_curso(ctx: Ctx) -> bool:
    if not ctx.es_mac and servicio.estado("sentinel-update", ctx.run) in ("active", "activating"):
        return True
    return ctx.run(["pgrep", "-f", "sentinel update"], 5)[0] == 0


def _latido(ctx: Ctx) -> tuple[str, int | None, str | None]:
    """(estado del servicio del monitor, segundos desde su último latido o None, versión que dijo en ese latido)."""
    est = servicio.estado("sentinel-monitor", ctx.run)
    hb = core.read_json(os.path.join(core.state_dir(), "heartbeat.json"))
    if not (isinstance(hb, dict) and isinstance(hb.get("epoch"), (int, float))):
        return est, None, None
    return est, int(ctx.ahora - hb["epoch"]), hb.get("version")


def _instalacion_sana(ctx: Ctx) -> str:
    """"" si el monitor funciona con esta versión y la última vuelta atrás no falló; si no, el motivo. Mientras no lo esté,
    una carpeta sobrante (.anterior, .viejo…) puede ser la única copia buena para recuperar el equipo: no se borra sola."""
    ult = update.ultimo() or {}
    if ult.get("vuelta_atras") == "fallida" or (ult.get("etapa") == "vuelta_atras" and not ult.get("ok")):
        return "la última actualización no pudo volver a la versión anterior"
    est, edad, version = _latido(ctx)
    if est != "active" or edad is None or edad >= LATIDO_MAX:
        return "el monitor no está funcionando"
    if version != core.VERSION:
        return f"el monitor funciona con la versión {version or 'desconocida'} y la instalada es la {core.VERSION}"
    return ""


# ---------- a) versión y origen
def _origen(ctx: Ctx, dpkg: bool) -> dict:
    o, anotado = update.origen(ctx.run, ctx.destino), _anotado(ctx)
    base = f"Sentinel {core.VERSION}, instalado desde: {update.origen_texto(o)}."
    if anotado and not ctx.es_mac:
        if anotado != "deb" and anotado != "snap" and dpkg:
            return _item("origen", "Versión y origen", AVISO, base + f" Pero el paquete .deb es dueño de {ctx.destino}: es una instalación mezclada (el archivo «origen» dice «{anotado}»).",
                         "Deja un solo formato: instala de nuevo el .deb de la última publicación (sudo apt install ./sentinel_<versión>_all.deb) y se corrige solo, "
                         f"o quita el paquete (sudo apt remove sentinel) y reinstala con el instalador. Publicaciones: {GUIA_REINSTALAR}")
        if anotado == "deb" and not dpkg:
            return _item("origen", "Versión y origen", AVISO, base + f" Pero dpkg no reconoce {ctx.destino} como suyo: el archivo «origen» dice «deb» y no es cierto.",
                         "Reinstala de la forma que prefieras (el .deb o el instalador del .tar.gz) desde la última publicación: " + GUIA_REINSTALAR)
    if anotado is None and o != "snap":
        return _item("origen", "Versión y origen", OK, base + " (Esta instalación es anterior a la anotación del origen: se dedujo de lo que se ve; se anotará en la próxima actualización.)")
    return _item("origen", "Versión y origen", OK, base)


# ---------- b) instalaciones mezcladas
def _mezcla_enlace(ctx: Ctx) -> dict | None:
    e = ctx.enlace_local
    if not os.path.lexists(e):
        return None
    if os.path.islink(e) and os.readlink(e) == ctx.programa():
        return _item("mezcla_enlace", "Instalaciones mezcladas", AVISO,
                     f"Está instalado el paquete .deb y además queda {e}, un enlace que dejó el instalador del .tar.gz. Es un resto sin uso: el paquete ya trae /usr/bin/sentinel.",
                     "Se puede quitar con: sudo sentinel doctor --reparar", reparar={"tipo": "enlace", "rutas": [e], "anuncio": f"Quitar el enlace sobrante {e}"})
    return _item("mezcla_enlace", "Instalaciones mezcladas", AVISO,
                 f"Está instalado el paquete .deb y además hay algo en {e} que no es el enlace del instalador del .tar.gz, así que no se toca solo.",
                 f"Míralo y, si no lo necesitas, bórralo a mano: ls -l {e}")


def _unidades_que_tapan(ctx: Ctx) -> list[str]:
    out = []
    for f in sorted(glob.glob(os.path.join(ctx.etc_systemd, "sentinel-*.service")) + glob.glob(os.path.join(ctx.etc_systemd, "sentinel-*.timer"))):
        if os.path.islink(f) or not os.path.isfile(f) or not os.path.exists(os.path.join(ctx.lib_systemd, os.path.basename(f))):
            continue
        try:
            with open(f, encoding="utf-8", errors="replace") as h:
                if "Sentinel" in h.read(200_000):
                    out.append(f)
        except OSError:
            continue
    return out


def _mezcla_unidades(ctx: Ctx) -> dict | None:
    u = _unidades_que_tapan(ctx)
    if not u:
        return None
    return _item("mezcla_unidades", "Instalaciones mezcladas", AVISO,
                 f"Hay {len(u)} copia(s) de los servicios de Sentinel en {ctx.etc_systemd} que tapan las del paquete .deb (las dejó el instalador del .tar.gz): "
                 "el sistema usa esas copias viejas y no las del paquete.", "Se pueden quitar con: sudo sentinel doctor --reparar",
                 detalle=[os.path.basename(x) for x in u], reparar={"tipo": "unidades", "rutas": u, "anuncio": f"Quitar {len(u)} copia(s) vieja(s) de los servicios de {ctx.etc_systemd}"})


def _snap_presente(ctx: Ctx) -> bool:
    return bool(os.environ.get("SNAP")) or ctx.run(["snap", "list", "sentinel"], 10)[0] == 0


def _mezcla_snap(ctx: Ctx, dpkg: bool) -> dict | None:
    anotado = _anotado(ctx)
    otra = dpkg or anotado in ("deb", "tarball", "git")
    if not (otra and _snap_presente(ctx)):
        return None
    return _item("mezcla_snap", "Instalaciones mezcladas", AVISO, "Sentinel está instalado como Snap y también de otra forma (paquete .deb o instalador del .tar.gz): dos copias compiten por el mismo equipo.",
                 "Quédate con una sola. Para quitar el Snap: sudo snap remove sentinel. Para quitar la otra: sudo apt remove sentinel (si es el .deb) o sudo /opt/sentinel/uninstall.sh (si es el instalador del .tar.gz).")


def _mezcla_carpetas(ctx: Ctx) -> dict | None:
    c = [ctx.destino + s for s in SUFIJOS_SOBRANTES if os.path.lexists(ctx.destino + s)]
    if not c:
        return None
    en_curso = _actualizacion_en_curso(ctx)
    texto = "Sobran carpetas de una instalación o actualización que no terminó o que dejó su copia: " + ", ".join(c) + "."
    if en_curso:
        return _item("carpetas", "Carpetas sobrantes", AVISO, texto + " Ahora mismo hay una actualización en marcha, así que no se tocan.", "Espera a que termine y vuelve a revisar con: sentinel doctor", detalle=c)
    mal = _instalacion_sana(ctx)
    if mal:
        return _item("carpetas", "Carpetas sobrantes", AVISO, texto + f" No se borran solas porque {mal}: alguna puede ser la copia que hace falta para recuperar el equipo.",
                     "Cuando el monitor funcione con esta versión, vuelve a revisar con: sentinel doctor", detalle=c)
    return _item("carpetas", "Carpetas sobrantes", AVISO, texto, "Se pueden borrar con: sudo sentinel doctor --reparar", detalle=c,
                 reparar={"tipo": "carpetas", "rutas": c, "anuncio": "Borrar las carpetas sobrantes: " + ", ".join(c)})


# ---------- c) programa solo de root
TITULO_PROGRAMA = "Programa solo de root"


def _programa(ctx: Ctx) -> list[dict]:
    """Quién puede escribir en el programa (que ejecuta root), en lo que tiene dentro y en las carpetas de arriba. Solo se repara el programa."""
    r = solo_root.revisar(ctx.destino, ctx.run, ctx.es_mac, ctx.uid_root, ctx.gid_root, ctx.raiz)
    if not r["existe"]:
        return []
    d, p, a, out = r["destino"], r["programa"], r["arriba"], []
    sin_acl = f" (No se revisaron los permisos extendidos, ACL: {r['acl']}.)" if r["acl"] else ""
    if r["enlace"]:
        out.append(_item("programa", TITULO_PROGRAMA, FALLO, f"{d} no es una carpeta sino un enlace a {r['enlace']}: quien pueda cambiar ese enlace o lo que hay al otro lado decide qué ejecuta root.",
                         f"Míralo con: ls -ld {d}. Si no lo pusiste tú, reinstala desde la última publicación: {GUIA_REINSTALAR}"))
    elif p:
        grave = solo_root.grave(p)
        estado = FALLO if grave else AVISO
        if grave:
            texto = f"En el programa de Sentinel ({d}), que ejecuta root, hay {len(p)} elemento(s) que no son solo de root: quien pueda escribir en ellos puede hacer que root ejecute lo que quiera."
        else:
            texto = (f"En el programa de Sentinel ({d}) hay {len(p)} elemento(s) de otro grupo o con permisos extendidos (ACL). Hoy no dan escritura a nadie más, "
                     "pero no deberían estar: lo que se cree dentro puede heredar esos permisos.")
        texto += sin_acl
        if _actualizacion_en_curso(ctx):
            out.append(_item("programa", TITULO_PROGRAMA, estado, texto + " Ahora mismo hay una actualización en marcha, así que no se toca.", "Espera a que termine y vuelve a revisar con: sentinel doctor",
                             detalle=solo_root.detalle(p)))
        else:
            arreglo = "Se puede reparar con: sudo sentinel doctor --reparar (borra las cachés de Python y deja todo de root, sin escritura para el grupo ni para otros y sin permisos extendidos)."
            if grave:
                arreglo += f" Como otro usuario pudo cambiar el programa, si no estás seguro de que nadie lo tocó, reinstálalo después desde la última publicación: {GUIA_REINSTALAR}"
            marcar = sorted({x["ruta"] for x in p} | set(r["caches"]))
            out.append(_item("programa", TITULO_PROGRAMA, estado, texto, arreglo, detalle=solo_root.detalle(p),
                             reparar={"tipo": "programa", "rutas": [d], "marcar": marcar, "solo_metadatos": True,
                                      "anuncio": f"Dejar {d} solo de root: borrar las cachés de Python, dueño root, sin escritura para el grupo ni para otros y sin permisos extendidos (ACL)"}))
    else:
        arriba_ok = f" y en las carpetas de arriba ({', '.join(r['carpetas_arriba'])})" if not a and r["carpetas_arriba"] else ""
        out.append(_item("programa", TITULO_PROGRAMA, OK, f"Solo root puede escribir en el programa de Sentinel ({d}), en todo lo que tiene dentro{arriba_ok}." + sin_acl))
    if r["enlaces"]:
        e = r["enlaces"]
        out.append(_item("programa_enlaces", TITULO_PROGRAMA, FALLO,
                         f"En el programa de Sentinel ({d}), que ejecuta root, hay {len(e)} enlace(s) que salen de él: quien pueda escribir donde llevan puede "
                         "cambiar lo que ejecuta root, aunque el programa sea solo de root.",
                         f"No se arregla solo («sudo sentinel doctor --reparar» no borra enlaces). Míralo con: ls -l {shlex.quote(e[0]['ruta'])}. Si no lo pusiste tú, "
                         f"reinstala desde la última publicación: {GUIA_REINSTALAR}", detalle=solo_root.detalle(e)))
    if a:
        rutas = ", ".join(x["ruta"] for x in a)
        if solo_root.grave(a):
            estado, texto = FALLO, (f"Alguien más que root puede escribir en {rutas}, por encima del programa: quien escribe ahí puede renombrar {d} y poner otro programa "
                                    "en su lugar, aunque este esté bien.")
        else:
            estado, texto = AVISO, f"Por encima del programa, {rutas} tiene(n) permisos extendidos (ACL): lo que se cree dentro puede heredarlos y quedar escribible para otros usuarios."
        out.append(_item("programa_arriba", TITULO_PROGRAMA, estado, texto + (sin_acl if r["enlace"] else ""),
                         "No se cambian solas porque pueden ser de otros programas. Revísalas y, si nada más depende de esos permisos, arréglalas a mano: "
                         + solo_root.comandos_arriba(a, ctx.es_mac), detalle=solo_root.detalle(a)))
    return out


# ---------- d) clave de firma
def _fecha(t: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(t))


def _clave(ctx: Ctx) -> dict:
    ruta = ctx.clave
    if not os.path.lexists(ruta):
        return _item("clave", "Clave de firma", FALLO, f"Falta la clave de firma de las publicaciones ({ruta}): este equipo no puede comprobar ni recibir actualizaciones.",
                     f"Reinstala desde la última publicación ({GUIA_REINSTALAR}): con el .deb, el .pkg o el instalador del .tar.gz.")
    try:
        with open(ruta, "rb") as f:
            claves = openpgp.claves(f.read(1_000_000))
    except OSError as e:
        return _item("clave", "Clave de firma", AVISO, f"No se pudo leer la clave de firma ({ruta}): {e.strerror or e}.", "Ejecuta la revisión con sudo para poder leerla: sudo sentinel doctor")
    except Exception:
        claves = []
    if not claves:
        return _item("clave", "Clave de firma", FALLO, f"El archivo {ruta} no contiene ninguna clave que Sentinel entienda.", f"Reinstala desde la última publicación: {GUIA_REINSTALAR}")
    det, vigentes = [], []
    for k in claves:
        corta = k["huella"].hex().upper()[-16:]
        if k["revocada"]:
            estado = "revocada"
        elif k["caduca"] and k["caduca"] <= ctx.ahora:
            estado = "caducada el " + _fecha(k["caduca"])
        else:
            estado = "vigente, " + ("no caduca" if not k["caduca"] else "caduca el " + _fecha(k["caduca"]))
            vigentes.append(k)
        det.append(f"clave {corta}: {estado}")
    if not vigentes:
        return _item("clave", "Clave de firma", FALLO, "Todas las claves de firma están caducadas o revocadas: no se pueden recibir actualizaciones firmadas.",
                     f"Reinstala desde la última publicación, que trae la clave nueva: {GUIA_REINSTALAR}", detalle=det)
    if all(k["caduca"] for k in vigentes):
        ultima = max(k["caduca"] for k in vigentes)
        dias = int((ultima - ctx.ahora) // 86400)
        if dias < DIAS_AVISO_CLAVE:
            return _item("clave", "Clave de firma", AVISO, f"La clave de firma que más dura caduca en {dias} días ({_fecha(ultima)}). Después no se podrán recibir actualizaciones.",
                         f"Actualiza Sentinel cuando salga la versión con la clave nueva, o reinstala desde {GUIA_REINSTALAR}", detalle=det)
    return _item("clave", "Clave de firma", OK, f"Clave de firma presente y vigente ({len(vigentes)} de {len(claves)}).", detalle=det)


def _destino_signed_by(ctx: Ctx) -> str | None:
    try:
        with open(ctx.apt_lista, encoding="utf-8", errors="replace") as f:
            t = f.read(100_000)
    except OSError:
        return None
    for m in re.finditer(r"(?i)signed-by\s*[=:]\s*\[?([^\s\],]+)", t):
        if m.group(1).startswith(ctx.apt_keyrings.rstrip("/") + "/"):
            return m.group(1)
    return None


def _llavero_apt(ctx: Ctx) -> dict | None:
    apt = _destino_signed_by(ctx)
    if not apt:
        return None
    try:
        with open(ctx.llavero_paquete, "rb") as f:
            nuevo = f.read(2_000_000)
    except OSError:
        return None                                  # el paquete no trae llavero: no hay con qué comparar
    titulo = "Llavero de APT"
    try:
        with open(apt, "rb") as f:
            actual = f.read(2_000_000)
    except OSError:
        return _item("clave_apt", titulo, AVISO, f"El repositorio APT de Sentinel pide el llavero {apt} y no se puede leer o no existe.", "Sigue las instrucciones de apt/LEEME.txt para copiarlo de nuevo.")
    if actual == nuevo:
        return _item("clave_apt", titulo, OK, f"El llavero de APT ({apt}) es el mismo que trae el paquete.")
    st = os.lstat(apt)
    if os.path.basename(apt) != LLAVERO_APT:
        return _item("clave_apt", titulo, AVISO, f"El llavero de APT ({apt}) es distinto del que trae el paquete y no es el que pone al día el paquete ({LLAVERO_APT}), así que no se toca solo: "
                     "podría ser también el de otro repositorio.", f"Si es solo de Sentinel, cópialo a mano: sudo install -m 644 {ctx.llavero_paquete} {apt}")
    if os.path.islink(apt) or not os.path.isfile(apt) or st.st_uid != ctx.uid_root:
        return _item("clave_apt", titulo, AVISO, f"El llavero de APT ({apt}) no es el del paquete y no es un archivo normal de root, así que no se toca solo.",
                     f"Cópialo a mano: sudo install -m 644 {ctx.llavero_paquete} {apt}")
    return _item("clave_apt", titulo, AVISO, f"El llavero de APT ({apt}) es distinto del que trae el paquete: APT podría no reconocer las claves nuevas.", "Se puede poner al día con: sudo sentinel doctor --reparar",
                 reparar={"tipo": "llavero", "rutas": [apt], "origen": ctx.llavero_paquete, "anuncio": f"Poner al día el llavero de APT {apt} con el del paquete"})


# ---------- e) actualizaciones
def _si_no(v: bool) -> str:
    return "sí" if v else "no"


def _actualizaciones(ctx: Ctx, cfg, origen: str) -> list[dict]:
    out = []
    check, auto = cfg.getboolean("update", "check", fallback=True), cfg.getboolean("update", "auto", fallback=True)
    txt = f"Buscar versiones nuevas ([update] check): {_si_no(check)}. Instalarlas solas ([update] auto): {_si_no(auto)}."
    if ctx.es_mac and auto:
        txt += " En macOS todavía no se instalan solas: usa «sudo sentinel update --instalar»."
    if origen == "snap":
        txt += " Con Snap las actualiza la tienda."
    out.append(_item("act_config", "Actualizaciones", OK, txt))
    if not ctx.es_mac and origen != "snap" and check and auto:
        est = servicio.estado("sentinel-update.timer", ctx.run)
        if est == "active":
            out.append(_item("act_timer", "Actualizaciones", OK, "El temporizador de actualizaciones (sentinel-update.timer) está activo."))
        else:
            out.append(_item("act_timer", "Actualizaciones", AVISO, f"El temporizador de actualizaciones (sentinel-update.timer) no está activo ({est or 'sin estado'}): no se actualizará solo.",
                             "Enciéndelo con: sudo systemctl enable --now sentinel-update.timer"))
    if check:
        cache = core.read_json(update.cache_path())
        err = cache.get("error") if isinstance(cache, dict) else None
        if err:
            out.append(_item("act_consulta", "Actualizaciones", AVISO, f"La última consulta de versiones nuevas falló: {update.error_text(err)}.", "Si el equipo tiene internet, prueba otra vez con: sentinel update"))
        else:
            out.append(_item("act_consulta", "Actualizaciones", OK, "La última consulta de versiones nuevas no tuvo errores."))
    ult = update.ultimo()
    if not ult:
        out.append(_item("act_ultimo", "Actualizaciones", OK, "Todavía no hubo ningún intento de instalar una versión nueva."))
    elif ult.get("ok"):
        out.append(_item("act_ultimo", "Actualizaciones", OK, "Último intento: " + update.describir(ult)))
    elif ult.get("vuelta_atras") == "fallida" or ult.get("etapa") == "vuelta_atras":
        out.append(_item("act_ultimo", "Actualizaciones", FALLO, "Último intento: " + update.describir(ult) + " No se pudo volver a la versión anterior.",
                         "Revisa el monitor: sudo systemctl status sentinel-monitor (o sudo sentinel status), y reinstala la última publicación si hace falta."))
    else:
        out.append(_item("act_ultimo", "Actualizaciones", AVISO, "Último intento: " + update.describir(ult), "Puedes reintentar con: sudo sentinel update --instalar"))
    return out


# ---------- f) monitor
def _monitor(ctx: Ctx) -> dict:
    est, edad, _ = _latido(ctx)
    if est != "active":
        return _item("monitor", "Monitor", FALLO, f"El monitor de Sentinel no está activo ({est or 'sin estado'}): nada vigila este equipo.", "Enciéndelo con: sudo sentinel iniciar")
    if edad is None:
        return _item("monitor", "Monitor", FALLO, "El monitor está activo pero no ha dejado ningún latido.", "Mira qué pasa con: sudo sentinel status, y reinícialo con: sudo sentinel iniciar")
    if edad >= LATIDO_MAX:
        return _item("monitor", "Monitor", FALLO, f"El monitor figura activo pero su último latido fue hace {edad} s (debería ser de menos de {LATIDO_MAX} s): puede estar trabado.",
                     "Reinícialo con: sudo sentinel detener y luego sudo sentinel iniciar")
    return _item("monitor", "Monitor", OK, f"El monitor está activo y su último latido fue hace {edad} s.")


# ---------- todo junto
def revisar(cfg=None, ctx: Ctx | None = None) -> dict:
    """Corre todas las comprobaciones (solo lectura). Devuelve {«version», «origen», «root», «checks», «resumen», «salida»}."""
    cfg = cfg or core.load_config()
    ctx = ctx or Ctx()
    dpkg = _dueno_dpkg(ctx)
    o = update.origen(ctx.run, ctx.destino)
    checks = [_origen(ctx, dpkg)]
    mezcla = []
    if not ctx.es_mac:
        if dpkg:
            mezcla += [_mezcla_enlace(ctx), _mezcla_unidades(ctx)]
        mezcla.append(_mezcla_snap(ctx, dpkg))
    mezcla.append(_mezcla_carpetas(ctx))
    mezcla = [m for m in mezcla if m]
    checks += mezcla or [_item("mezcla", "Instalaciones mezcladas", OK, "No hay instalaciones mezcladas ni carpetas sobrantes.")]
    checks += _programa(ctx)
    checks.append(_clave(ctx))
    if not ctx.es_mac:
        ca = _llavero_apt(ctx)
        if ca:
            checks.append(ca)
    checks += _actualizaciones(ctx, cfg, o)
    checks.append(_monitor(ctx))
    n = {e: sum(1 for c in checks if c["estado"] == e) for e in (OK, AVISO, FALLO)}
    resumen = dict(n, reparables=sum(1 for c in checks if c["reparable"]))
    return {"version": core.VERSION, "origen": o, "root": bool(ctx.es_root), "checks": checks, "resumen": resumen, "salida": 0 if not (n[AVISO] or n[FALLO]) else 1}


def resumen_texto(r: dict) -> str:
    s = r["resumen"]
    t = f"Resumen: {s['ok']} bien, {s['aviso']} aviso(s), {s['fallo']} fallo(s)."
    if s["reparables"]:
        t += f" {s['reparables']} problema(s) se pueden reparar con: sudo sentinel doctor --reparar"
    return t


AVISO_SIN_ROOT = ("Estás sin permisos de administrador: solo se revisó lo que este usuario puede leer, así que alguna comprobación puede haber quedado incompleta. "
                  "Para una revisión completa ejecuta: sudo sentinel doctor")


# ---------- reparar (solo lo marcado como reparable; cada acción vuelve a comprobar lo suyo justo antes de tocar)
def _rep_enlace(ctx: Ctx, rutas: list, item: dict) -> tuple[bool, str]:
    e = ctx.enlace_local
    if rutas != [e]:
        return False, "ruta inesperada, no se toca"
    if not (os.path.islink(e) and os.readlink(e) == ctx.programa()):
        return False, "ya no es el enlace del instalador del .tar.gz: no se toca"
    os.remove(e)
    return True, "enlace quitado"


def _rep_unidades(ctx: Ctx, rutas: list, item: dict) -> tuple[bool, str]:
    quitadas, saltadas = 0, []
    for f in rutas:
        nombre = os.path.basename(f)
        if os.path.dirname(f) != ctx.etc_systemd or not re.fullmatch(r"sentinel-[\w.-]+\.(service|timer)", nombre) or f not in _unidades_que_tapan(ctx):
            saltadas.append(nombre); continue
        os.remove(f); quitadas += 1
    if quitadas and not ctx.es_mac:
        rc, out = ctx.run(["systemctl", "daemon-reload"], 60)
        if rc != 0:
            return False, f"se quitaron {quitadas} copia(s), pero «systemctl daemon-reload» falló: {out.strip()[-120:]}. Ejecútalo a mano: sudo systemctl daemon-reload"
    return (not saltadas), f"{quitadas} copia(s) quitada(s)" + (f"; no se tocaron (ya no cumplen): {', '.join(saltadas)}" if saltadas else "") + ("; systemd recargado" if quitadas and not ctx.es_mac else "")


def _rep_carpetas(ctx: Ctx, rutas: list, item: dict) -> tuple[bool, str]:
    if _actualizacion_en_curso(ctx):
        return False, "hay una actualización en marcha: no se borra nada ahora"
    mal = _instalacion_sana(ctx)
    if mal:
        return False, f"{mal}: no se borra nada (alguna carpeta puede hacer falta para recuperar el equipo)"
    hechas, fallos = [], []
    for c in rutas:
        if not any(c == ctx.destino + s for s in SUFIJOS_SOBRANTES):
            fallos.append(f"{c} (ruta inesperada)"); continue
        try:
            if os.path.islink(c) or os.path.isfile(c):
                os.remove(c)
            elif os.path.isdir(c):
                shutil.rmtree(c)
            hechas.append(os.path.basename(c))
        except OSError as e:
            fallos.append(f"{c} ({e.strerror or e})")
    return (not fallos), (f"borradas: {', '.join(hechas)}" if hechas else "no se borró nada") + (f"; no se pudo: {'; '.join(fallos)}" if fallos else "")


def _rep_llavero(ctx: Ctx, rutas: list, item: dict) -> tuple[bool, str]:
    """Con los mismos cuidados del postinst del .deb: solo un archivo normal (no un enlace) de root, y se escribe a un lado y se cambia de golpe."""
    apt = rutas[0] if len(rutas) == 1 else ""
    if os.path.dirname(apt) != ctx.apt_keyrings or os.path.basename(apt) != LLAVERO_APT or item.get("origen") != ctx.llavero_paquete:
        return False, "ruta inesperada, no se toca"
    try:
        st = os.lstat(apt)
    except OSError:
        return False, "ya no existe: no se crea (solo se pone al día uno que ya estaba)"
    if os.path.islink(apt) or not os.path.isfile(apt) or st.st_uid != ctx.uid_root:
        return False, "ya no es un archivo normal de root: no se toca"
    with open(ctx.llavero_paquete, "rb") as f:
        nuevo = f.read(2_000_000)
    if not nuevo:
        return False, "el llavero del paquete está vacío: no se copia"
    fd, tmp = tempfile.mkstemp(prefix=".sentinel-llavero-", dir=ctx.apt_keyrings)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(nuevo); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, apt)
    except OSError as e:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        return False, f"no se pudo escribir: {e.strerror or e}"
    return True, "llavero puesto al día"


def _rep_programa(ctx: Ctx, rutas: list, item: dict) -> tuple[bool, str]:
    """Como el bloque «programa solo de root» del postinst, sin seguir enlaces. Solo la carpeta del programa: nunca las de arriba."""
    if rutas != [os.path.abspath(ctx.destino)]:
        return False, "ruta inesperada, no se toca"
    if _actualizacion_en_curso(ctx):
        return False, "hay una actualización en marcha: no se toca nada ahora"
    if os.path.islink(ctx.destino) or not os.path.isdir(ctx.destino):
        return False, "ya no es una carpeta (¿un enlace?): no se toca"
    return solo_root.reparar(ctx.destino, ctx.run, ctx.es_mac, ctx.uid_root, ctx.gid_root)


REPARACIONES = {"enlace": _rep_enlace, "unidades": _rep_unidades, "carpetas": _rep_carpetas, "llavero": _rep_llavero, "programa": _rep_programa}


def reparar(checks: list, ctx: Ctx | None = None, avisar=print) -> list[dict]:
    """Hace SOLO lo marcado como reparable en `checks` (la salida de `revisar`). Anuncia cada acción con `avisar` y devuelve [{«id», «anuncio», «ok», «resultado»}]."""
    ctx = ctx or Ctx()
    out = []
    for c in checks:
        r = c.get("reparar")
        fn = REPARACIONES.get((r or {}).get("tipo"))
        if not fn:
            continue
        avisar("→ " + r["anuncio"])
        try:
            ok, msg = fn(ctx, list(r.get("rutas") or []), r)
        except OSError as e:
            ok, msg = False, f"no se pudo: {e.strerror or e}"
        avisar(("   hecho: " if ok else "   NO se pudo: ") + msg)
        out.append({"id": c["id"], "anuncio": r["anuncio"], "ok": ok, "resultado": msg})
    return out


def rutas_a_tocar(checks: list) -> list[str]:
    """Las rutas que tocarán las reparaciones (para anotarlas como cambios propios antes de empezar). Si una reparación dice qué cambiará una por
    una («marcar»), son esas y no la carpeta entera."""
    return sorted({x for c in checks if c.get("reparar") for x in (c["reparar"].get("marcar") or c["reparar"].get("rutas", []))})


def rutas_a_aceptar(checks: list, archivos: dict) -> tuple[list[str], list[str]]:
    """Qué aceptar en la referencia de integridad (`archivos`) después de reparar: (rutas con todo lo que tienen dentro, rutas exactas).

    En el programa solo cambian el dueño y los permisos, y se borran las cachés. No se acepta la carpeta entera: si alguien aprovechó los permisos
    para cambiar el código, eso quedaría aceptado sin aviso. Se acepta lo borrado, cada carpeta sola (sin lo de dentro) y cada archivo cuyo
    contenido sigue siendo el de la referencia; uno que cambió se sigue avisando."""
    amplias, exactas = set(), set()
    for c in checks:
        r = c.get("reparar")
        if not r:
            continue
        if r.get("solo_metadatos"):
            for p in r.get("marcar") or []:
                e = archivos.get(p)
                if not isinstance(e, dict):
                    continue
                if not os.path.lexists(p) or e.get("type") == "d" or (e.get("type") == "f" and manifiesto._igual_que_en_la_referencia(p, e)):
                    exactas.add(p)
        else:
            amplias |= {p for p in r.get("rutas", []) if p in archivos or any(k.startswith(p.rstrip("/") + "/") for k in archivos)}
    return sorted(amplias), sorted(exactas)
