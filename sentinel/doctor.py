"""`sentinel doctor`: revisa la instalación de Sentinel (de qué forma se instaló, restos de otras formas, clave de firma, actualizaciones y monitor).

Solo lee. Cada comprobación da «ok», «aviso» o «fallo», con una frase llana y, si hay arreglo, cómo hacerlo. Las rutas y los comandos se pueden
inyectar (`Ctx`) para probarlo con carpetas temporales, sin tocar el equipo real."""
from __future__ import annotations

import glob
import os
import re
import time
from dataclasses import dataclass

from . import core, openpgp, plataforma, servicio, sigcheck, update

OK, AVISO, FALLO = "ok", "aviso", "fallo"
DIAS_AVISO_CLAVE = 180
LATIDO_MAX = 120
SUFIJOS_SOBRANTES = (".nuevo", ".viejo", ".fallida", ".anterior")
LLAVERO_APT = "sentinel-archive-keyring.gpg"         # el único llavero de /etc/apt/keyrings que pone al día el postinst (y que se repara)
GUIA_REINSTALAR = "https://github.com/saraivaruas/sentinel-hids/releases"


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
    uid_root: int = 0                      # el dueño que debe tener el llavero de APT para tocarlo (root)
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


# ---------- c) clave de firma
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


# ---------- d) actualizaciones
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


# ---------- e) monitor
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
