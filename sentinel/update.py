"""Actualizaciones: detecta si hay una versión nueva publicada en GitHub y la instala de forma verificada.

Seguridad: solo se descarga desde las publicaciones (Releases) del repositorio configurado, por HTTPS; la huella SHA-256 del archivo debe coincidir
con la de SHA256SUMS; el paquete debe llamarse «sentinel» y traer exactamente la versión anunciada; y nunca se instala una versión menor o igual
a la actual. Instalar necesita administrador. Para no consultar nada: [update] check = no."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request

from . import core, plataforma

TTL = 6 * 3600
DESTINO = "/opt/sentinel"
ARRANQUE_SEGUNDOS = 180     # cuánto se espera a que el monitor arranque con la versión nueva antes de volver a la anterior
MAX_BYTES = 30 * 1024 * 1024
HOSTS_OK = ("github.com", "githubusercontent.com")


ORIGENES = {"deb": "paquete .deb", "tarball": "instalador del .tar.gz", "git": "código de git", "mac": "Mac", "snap": "Snap"}


def origen(run=None, destino: str | None = None) -> str:
    """De qué forma se instaló Sentinel: «deb», «tarball», «git», «mac» o «snap».

    Lo dice el archivo `origen` que deja cada instalador. Si no está (instalaciones anteriores) o dice algo desconocido, se deduce de lo que se ve."""
    destino = destino or DESTINO
    try:
        with open(os.path.join(destino, "origen"), encoding="utf-8") as f:
            o = f.read(64).strip()
        if o in ORIGENES:
            return o
    except OSError:
        pass
    if os.environ.get("SNAP"):
        return "snap"
    rc, _ = (run or core.run)(["dpkg-query", "-S", os.path.join(destino, "bin", "sentinel")], 10)
    if rc == 0:
        return "deb"
    return "mac" if plataforma.ES_MAC else "tarball"


def origen_texto(o: str) -> str:
    return ORIGENES.get(o, o)


def vtuple(v: str) -> tuple:
    n = [int(x) for x in re.findall(r"\d+", (v or "").split("-")[0])][:3]
    return tuple(n + [0] * (3 - len(n)))


def repo_of(cfg) -> str:
    r = cfg.get("update", "repo", fallback="saraivaruas/sentinel-hids")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", r):
        raise ValueError("repositorio inválido")
    return r


def parse_release(js: dict, repo: str) -> dict | None:
    """Del JSON de la API de GitHub a lo que necesitamos. None si es borrador o prerelease."""
    if not js or js.get("draft") or js.get("prerelease") or not js.get("tag_name"):
        return None
    prefix = f"https://github.com/{repo}/releases/download/"
    assets = {a["name"]: a["browser_download_url"] for a in js.get("assets", []) if str(a.get("browser_download_url", "")).startswith(prefix)}
    return {"version": js["tag_name"].lstrip("v"), "tag": js["tag_name"], "notes": (js.get("body") or "")[:2500], "url": js.get("html_url", ""), "published": js.get("published_at", ""), "assets": assets}


def _get(url: str, timeout: float = 8, limit: int = 2_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel-hids-update", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        host = (r.geturl().split("/")[2] if "//" in r.geturl() else "")
        if not any(host == h or host.endswith("." + h) for h in HOSTS_OK):
            raise ValueError("redirección a un servidor no permitido")
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("archivo demasiado grande")
    return data


def cache_path() -> str:
    return os.path.join(core.state_dir(), "update_check.json")


def check(cfg=None, force: bool = False, current: str | None = None) -> dict:
    cfg = cfg or core.load_config()
    current = current or core.VERSION
    base = {"current": current, "latest": current, "available": False, "checked_at": 0, "error": None, "enabled": cfg.getboolean("update", "check", fallback=True)}
    if not base["enabled"]:
        return base
    c = core.read_json(cache_path())
    if c and not force and core.now() - c.get("checked_at", 0) < TTL and c.get("current") == current:
        return c
    try:
        repo = repo_of(cfg)
        rel = parse_release(json.loads(_get(f"https://api.github.com/repos/{repo}/releases/latest")), repo)
    except Exception as e:   # sin internet o GitHub caído: no es un error grave, se reintenta más tarde
        code = "sin_publicaciones" if isinstance(e, urllib.error.HTTPError) and e.code == 404 else "sin_conexion" if isinstance(e, (urllib.error.URLError, OSError)) else type(e).__name__
        out = dict(c or base, error=code, checked_at=core.now(), current=current)
        out["available"] = bool(out.get("available")) and vtuple(out.get("latest", current)) > vtuple(current)
        core.atomic_write_json(cache_path(), out, 0o644) if core.is_root() else None
        return out
    out = dict(base, checked_at=core.now())
    if rel:
        out.update(latest=rel["version"], available=vtuple(rel["version"]) > vtuple(current), notes=rel["notes"], release_url=rel["url"], published=rel["published"], assets=sorted(rel["assets"]), asset_urls=rel["assets"])
    try:
        core.atomic_write_json(cache_path(), out, 0o644)
    except OSError:
        pass
    return out


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def expected_hash(sums_text: str, name: str) -> str | None:
    for ln in sums_text.splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            return parts[0]
    return None


SIN_CLAVE = ("Este equipo no tiene la clave de firma de Sentinel (release-key.asc), así que no puede comprobar quién publicó la actualización. "
             "No se instaló nada. Para tenerla, reinstala desde la última versión publicada (https://github.com/saraivaruas/sentinel-hids/releases): "
             "con el .deb o el .pkg, o con el instalador que trae el archivo .tar.gz. "
             "Si de verdad quieres actualizar sin firma, pon «require_signature = no» en la sección [update] de sentinel.conf (no se recomienda).")


def _instalar(cfg, log, est: dict, run=None, dormir=time.sleep, reloj=time.time) -> tuple[bool, str]:
    """El trabajo de `install`. Va anotando en `est` en qué etapa está, para que quien llama deje el registro del intento."""
    run = run or core.run
    o = origen(run)
    if o == "snap":
        return True, "Sentinel está instalado como Snap: lo actualiza la tienda de Snap por su cuenta, no esta orden. No se cambió nada."
    if not core.is_root():
        return False, "Instalar una actualización necesita permisos de administrador (usa sudo o el botón del panel)."
    info = check(cfg, force=True)
    if info.get("error") and not info.get("asset_urls"):
        return False, f"No se pudo consultar GitHub: {error_text(info['error'])}."
    if not info.get("available"):
        return True, f"Ya tienes la última versión ({info['current']})."
    ver, urls = info["latest"], info.get("asset_urls", {})
    est.update(desde=info["current"], hacia=ver, etapa="descarga")
    prefix = f"https://github.com/{repo_of(cfg)}/releases/download/"
    deb_name, sums_name, tgz_name = f"sentinel_{ver}_all.deb", "SHA256SUMS", f"sentinel-{ver}.tar.gz"
    # se actualiza con el mismo formato con que se instaló: mezclarlos deja dos dueños para /opt/sentinel
    use_deb = o == "deb"
    if use_deb and not (shutil.which("dpkg-deb") and shutil.which("apt-get")):
        est["etapa"] = "paquete"
        return False, "Sentinel se instaló con el paquete .deb, pero este equipo ya no tiene dpkg o apt-get para instalar uno nuevo. No se instaló nada."
    if use_deb and deb_name not in urls:
        est["etapa"] = "paquete"
        return False, (f"Sentinel se instaló con el paquete .deb y la publicación {ver} no trae el paquete {deb_name}. No se instaló nada: "
                       "Sentinel no cambia de formato por su cuenta. Cuando la publicación traiga el .deb se podrá actualizar.")
    name = deb_name if use_deb else tgz_name
    if name not in urls or sums_name not in urls or not all(urls[n].startswith(prefix) for n in (name, sums_name)):
        return False, f"La publicación {ver} no trae los archivos esperados ({name} y {sums_name})."
    tmp = tempfile.mkdtemp(prefix="sentinel-update-")
    os.chmod(tmp, 0o700)
    try:
        path, why = _descargar_verificado(cfg, urls, prefix, name, ver, tmp, est, log, use_deb)
        if not path:
            return False, why
        est["etapa"] = "paquete"
        import subprocess
        if use_deb:
            xdir = os.path.join(tmp, "deb-x")
            rc, out = core.run(["dpkg-deb", "-x", path, xdir], 120)
            if rc != 0:
                return False, "No se pudo abrir el paquete descargado para probarlo (" + out.strip()[-200:] + "). No se instaló nada."
            nuevo = os.path.join(xdir, "opt", "sentinel")
        else:
            import tarfile
            with tarfile.open(path) as t:
                t.extractall(tmp, filter="data") if hasattr(tarfile, "data_filter") else t.extractall(tmp)
            d = next(os.path.join(tmp, x) for x in os.listdir(tmp) if x.startswith("sentinel-") and os.path.isdir(os.path.join(tmp, x)))
            # --sin-dependencias: una actualización automática nunca instala paquetes del sistema
            instalador = [os.path.join(d, "install-mac.sh")] if o == "mac" else [os.path.join(d, "install.sh"), "--sin-limpiar", "--sin-dependencias"]
            if o == "mac" and not os.path.isfile(instalador[0]):
                return False, f"La publicación {ver} todavía no trae el instalador de macOS. No se instaló nada."
            nuevo = d
        from . import sigcheck
        if sigcheck.policy(cfg) != "no":
            est["etapa"] = "clave_nueva"
            ok, why = revisar_claves_del_paquete(os.path.join(nuevo, "release-key.asc" if use_deb else os.path.join("packaging", "release-key.asc")), ver)
            if not ok:
                return False, why
            log("Claves de firma del paquete revisadas ✔")
        est["etapa"] = "comprobacion"
        log("Probando el código nuevo con el Python de este equipo…")
        ok, why = comprobar_codigo(nuevo, ver)
        if not ok:
            return False, why
        log("Código nuevo probado ✔")
        est["etapa"] = "instalacion"
        # el camino de vuelta se prepara ANTES de tocar nada, y si no se puede, se instala igual pero dejándolo dicho
        camino, sin_camino = preparar_vuelta(cfg, est["desde"], use_deb, prefix, tmp, log, run)
        if not camino:
            log("Aviso: sin camino de vuelta: " + sin_camino)
        activo = _monitor_activo(run)
        inicio = reloj()
        if use_deb:
            log("Instalando el paquete…")
            env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
            r = subprocess.run(["apt-get", "install", "-y", "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold", path], capture_output=True, text=True, env=env, timeout=600, check=False)
        else:
            r = subprocess.run(instalador, capture_output=True, text=True, timeout=900, check=False)
        if r.returncode != 0:
            return False, "La instalación falló:\n" + (r.stdout + r.stderr)[-600:]
        nota = ""
        if activo:
            est["etapa"] = "arranque"
            _renovar_permiso()
            log("Esperando a que el monitor arranque con la versión nueva…")
            ok, why = esperar_arranque(ver, inicio, run, dormir, reloj)
            if not ok:
                return _arranque_fallido(est, camino, sin_camino, ver, why, run, dormir, reloj, log)
            log("El monitor arrancó con la versión nueva ✔")
        else:
            nota = " No se comprobó el arranque del monitor (" + ("no hay systemd en este equipo" if activo is None else "no estaba en marcha antes de actualizar") + ")."
        if sin_camino:
            nota += " Esta vez no hubo camino de vuelta: " + sin_camino + "."
        if use_deb:
            guardar_paquete(path, ver)
        if camino and camino["tipo"] == "carpeta":
            shutil.rmtree(camino["copia"], ignore_errors=True)
        core.atomic_write_json(cache_path(), dict(info, current=ver, available=False), 0o644)
        est["etapa"] = "listo"
        return True, f"Sentinel actualizado a la versión {ver}." + nota
    except Exception as e:
        return False, f"No se pudo actualizar: {type(e).__name__}: {e}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _leer_clave(ruta: str) -> bytes:
    with open(ruta, "rb") as f:
        datos = f.read(1_000_001)
    if len(datos) > 1_000_000:
        raise OSError("el archivo de claves es demasiado grande")
    return datos


def revisar_claves_del_paquete(ruta_nueva: str, ver: str) -> tuple[bool, str]:
    """Antes de instalar: ¿las claves de firma que trae el paquete las puede aceptar este equipo? Solo si las claves nuevas vienen certificadas por la
    que ya está instalada (`openpgp.continuidad`). Así una publicación alterada no puede cambiar la clave en que confía el equipo."""
    from . import openpgp, sigcheck
    try:
        if not os.path.isfile(ruta_nueva):
            motivo = "el paquete no trae su archivo de claves de firma (release-key.asc) y, al instalarlo, borraría la que este equipo tiene"
        else:
            ok, motivo = openpgp.continuidad(_leer_clave(sigcheck.key_path()), _leer_clave(ruta_nueva))
            if ok:
                return True, ""
    except OSError as e:
        motivo = f"no se pudo leer el archivo de claves ({e.strerror or e})"
    return False, f"La versión {ver} trae claves de firma que este equipo no puede aceptar: {motivo}. No se instaló nada."


def _descargar_verificado(cfg, urls: dict, prefix: str, name: str, ver: str, tmp: str, est: dict, log, es_deb: bool) -> tuple[str | None, str]:
    """Baja `name` y su SHA256SUMS y los verifica: firma (si se exige), huella y, en el .deb, nombre y versión del paquete. Devuelve (ruta, "") o (None, motivo)."""
    sums_name = "SHA256SUMS"
    log(f"Descargando {name}…")
    path = os.path.join(tmp, name)
    with open(path, "wb") as f:
        f.write(_get(urls[name], 60, MAX_BYTES))
    sums_raw = _get(urls[sums_name])
    sums = sums_raw.decode("utf-8", "replace")
    from . import sigcheck
    # «auto» y «yes» exigen firma. Sin la clave pública no hay con qué comprobarla, y la huella SHA-256 de la misma publicación no sirve de
    # autenticación (quien escriba en GitHub controla ambas): se rechaza. Solo «no», decisión explícita del usuario, se conforma con la huella.
    need = sigcheck.policy(cfg) != "no"
    est["etapa"] = "clave"
    if need and not os.path.exists(sigcheck.key_path()):
        return None, SIN_CLAVE
    est["etapa"] = "firma"
    if need:
        sig_url = urls.get(sums_name + ".asc")
        if not sig_url or not sig_url.startswith(prefix):
            return None, "Esta publicación no trae la firma (SHA256SUMS.asc) y este equipo exige firma. No se instaló nada."
        ok, why = sigcheck.verify(sums_raw, _get(sig_url), None)
        if not ok:
            return None, f"La firma de la publicación no es válida: {why}. No se instaló nada."
        log("Firma verificada ✔")
    else:
        log("Aviso: [update] require_signature = no: no se exige firma; solo se verifica la huella SHA-256, que controla quien publica en GitHub.")
    est["etapa"] = "huella"
    want, got = expected_hash(sums, name), _sha256(path)
    if not want or want != got:
        return None, "La huella SHA-256 NO coincide: el archivo descargado no es el publicado. No se instaló nada."
    log("Huella verificada ✔")
    est["etapa"] = "paquete"
    if es_deb:
        rc, out = core.run(["dpkg-deb", "--field", path, "Package", "Version"], 20)
        f = dict(ln.split(": ", 1) for ln in out.splitlines() if ": " in ln)
        if f.get("Package") != "sentinel" or f.get("Version") != ver:
            return None, "El paquete descargado no es Sentinel " + ver + ". No se instaló nada."
    return path, ""


PRUEBA_SEGUNDOS = 60
# Lo que ejecuta la prueba: importa lo mismo que arranca el monitor y dice la versión. Va con -I (ignora PYTHONPATH y la carpeta actual) y -B (no deja .pyc).
PRUEBA_CODIGO = ("import sys; print('python %d.%d' % sys.version_info[:2], flush=True); sys.path.insert(0, sys.argv[1]); "
                 "import sentinel.core, sentinel.monitor, sentinel.cli, sentinel.update; print(sentinel.core.VERSION)")


def python_del_monitor(run=None, destino: str | None = None) -> str:
    """El intérprete con que corre el monitor ahora: en Linux el de la unidad de systemd, en macOS el que anotó el instalador en /opt/sentinel/python.
    Si no se puede saber (un contenedor sin systemd), el que está ejecutando esta actualización."""
    run = run or core.run
    destino = destino or DESTINO
    try:
        if plataforma.ES_MAC:
            with open(os.path.join(destino, "python"), encoding="utf-8") as f:
                py = f.read().strip()
        else:
            m = re.search(r"path=(\S+)", run(["systemctl", "show", "-p", "ExecStart", "--value", "sentinel-monitor.service"], 5)[1])
            py = m.group(1) if m else ""
    except OSError:
        py = ""
    return py if py and os.path.isabs(py) and os.access(py, os.X_OK) else sys.executable


def comprobar_codigo(raiz: str, version: str, python: str | None = None, run=None) -> tuple[bool, str]:
    """Antes de instalar: ¿el código nuevo arranca con el Python de este equipo? Lo importa en un proceso aparte (tope de 60 s) desde la carpeta
    donde se extrajo y exige que diga la versión anunciada. Devuelve (ok, mensaje)."""
    run = run or core.run
    python = python or python_del_monitor(run)
    rc, out = run([python, "-I", "-B", "-c", PRUEBA_CODIGO, raiz], PRUEBA_SEGUNDOS)
    lineas = [ln.strip() for ln in out.splitlines() if ln.strip()]
    py = next((ln.split()[1] for ln in lineas if ln.startswith("python ")), "")
    donde = f"con el Python {py} de este equipo" if py else "con el Python de este equipo"
    if rc == 0 and lineas and lineas[-1] == version:
        return True, ""
    if rc == 0:
        return False, f"El código descargado dice ser la versión {lineas[-1] if lineas else 'desconocida'} y no la {version} que anuncia la publicación. No se instaló nada."
    detalle = (lineas[-1] if lineas else "sin detalle")[:300]
    if rc == 127:
        detalle = "no terminó a tiempo o no se pudo ejecutar: " + detalle
    return False, f"La versión {version} no funciona {donde} ({detalle}). No se instaló nada y se sigue con la versión actual."


def carpeta_paquetes() -> str:
    return os.path.join(core.state_dir(), "paquetes")


def guardar_paquete(path: str, version: str) -> None:
    """Guarda el .deb recién instalado con éxito (solo el último): es el camino de vuelta de la próxima actualización. Si no se puede, no pasa nada."""
    try:
        d = carpeta_paquetes()
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        nombre = f"sentinel_{version}_all.deb"
        destino = os.path.join(d, nombre)
        parcial = destino + ".parte"
        shutil.copyfile(path, parcial)
        os.chmod(parcial, 0o600)
        os.replace(parcial, destino)
        for otro in os.listdir(d):
            if otro != nombre:
                with contextlib.suppress(OSError):
                    os.remove(os.path.join(d, otro))
    except OSError:
        pass


def paquete_guardado(version: str) -> str | None:
    p = os.path.join(carpeta_paquetes(), f"sentinel_{version}_all.deb")
    return p if os.path.isfile(p) else None


def preparar_vuelta(cfg, actual: str, es_deb: bool, prefix: str, tmp: str, log=print, run=None) -> tuple[dict | None, str]:
    """Deja listo cómo volver a la versión instalada si la nueva no arranca. Devuelve (camino, "") o (None, por qué no hay camino).

    .deb: la copia que guardó la actualización anterior o, si no hay, el .deb de la publicación v<actual> bajado y verificado igual que el nuevo.
    Tarball y macOS: una copia de /opt/sentinel en /opt/sentinel.anterior (en el mismo sistema de archivos, para poder renombrarla)."""
    run = run or core.run
    if es_deb:
        guardado = paquete_guardado(actual)
        if guardado:
            return {"tipo": "deb", "deb": guardado}, ""
        nombre, base = f"sentinel_{actual}_all.deb", f"{prefix}v{actual}/"
        urls = {n: base + n for n in (nombre, "SHA256SUMS", "SHA256SUMS.asc")}
        try:
            sub = os.path.join(tmp, "anterior")
            os.makedirs(sub, mode=0o700, exist_ok=True)
            path, why = _descargar_verificado(cfg, urls, prefix, nombre, actual, sub, {}, log, True)
        except Exception as e:
            path, why = None, f"{type(e).__name__}: {e}"
        if not path:
            return None, f"no hay copia de la versión {actual} y no se pudo bajar su publicación ({why.splitlines()[0][:160] if why else 'sin detalle'})"
        return {"tipo": "deb", "deb": path}, ""
    if not os.path.isdir(DESTINO):
        return None, f"no existe {DESTINO} para copiarlo"
    copia = DESTINO + ".anterior"
    shutil.rmtree(copia, ignore_errors=True)
    rc, out = run(["cp", "-a", DESTINO, copia], 900)
    if rc != 0:
        shutil.rmtree(copia, ignore_errors=True)
        return None, f"no se pudo copiar {DESTINO} a {copia} ({out.strip()[-120:]})"
    return {"tipo": "carpeta", "copia": copia}, ""


def _monitor_activo(run=None) -> bool | None:
    """¿Está en marcha el monitor antes de actualizar? None si en este equipo no hay systemd (un contenedor): no se puede comprobar."""
    run = run or core.run
    if not plataforma.ES_MAC and not os.path.isdir("/run/systemd/system"):
        return None
    from . import servicio
    return servicio.estado("sentinel-monitor", run) == "active"


def _renovar_permiso() -> None:
    """El permiso del PIN dura 5 minutos y una instalación más la espera del arranque pueden pasarse: si sigue vigente, se renueva
    con el mismo alcance que tenía (nunca se amplía)."""
    from . import pin
    with contextlib.suppress(Exception):
        if pin.required():
            pin.renovar_permiso()


def esperar_arranque(version: str, inicio: float, run=None, dormir=time.sleep, reloj=time.time, tope: float | None = None) -> tuple[bool, str]:
    """Espera (hasta `tope`, 180 s) a que el servicio del monitor esté activo Y su latido diga la versión esperada y sea posterior a `inicio`."""
    run = run or core.run
    from . import servicio
    limite = reloj() + (ARRANQUE_SEGUNDOS if tope is None else tope)
    while True:
        activo = servicio.estado("sentinel-monitor", run) == "active"
        hb = core.read_json(os.path.join(core.state_dir(), "heartbeat.json")) or {}
        latido = hb.get("version") == version and hb.get("epoch", 0) >= inicio
        if activo and latido:
            return True, ""
        if reloj() >= limite:
            if not activo:
                return False, "el servicio del monitor no está activo"
            return False, f"el monitor no dio su latido con la versión {version}" + (f" (el último fue de la {hb['version']})" if hb.get("version") and hb.get("version") != version else "")
        dormir(2)


def volver_atras(camino: dict, nueva: str, vieja: str, run=None, dormir=time.sleep, reloj=time.time, log=print) -> tuple[bool, str]:
    """Deja instalada otra vez la versión anterior y comprueba que el monitor arranca con ella. Devuelve (ok, motivo si falló)."""
    run = run or core.run
    inicio, notas = reloj(), ""
    if camino["tipo"] == "deb":
        rc, out = run(["env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "--no-install-recommends", "--allow-downgrades", "-o", "Dpkg::Options::=--force-confold", camino["deb"]], 600)
        if rc != 0:
            return False, "apt-get no pudo reinstalar la versión anterior: " + out.strip()[-200:]
    else:
        from . import servicio
        mac = plataforma.ES_MAC

        def parar():
            if mac:
                return servicio.detener(run, ["monitor"], dormir=dormir)
            return [] if run(["systemctl", "stop", "sentinel-monitor.service"], 60)[0] == 0 else ["systemctl stop falló"]

        def arrancar():
            if mac:
                return servicio.iniciar(run, ["monitor"])
            return [] if run(["systemctl", "start", "sentinel-monitor.service"], 60)[0] == 0 else ["systemctl start falló"]
        if parar():
            return False, "no se pudo detener el monitor para volver a la versión anterior"
        fallida = DESTINO + ".fallida"
        shutil.rmtree(fallida, ignore_errors=True)
        try:
            os.rename(DESTINO, fallida)
            os.rename(camino["copia"], DESTINO)
        except OSError as e:
            with contextlib.suppress(OSError):          # si el primer cambio sí se hizo y el segundo no, se deja todo como estaba
                if not os.path.exists(DESTINO) and os.path.exists(fallida):
                    os.rename(fallida, DESTINO)
            arrancar()
            return False, f"no se pudo cambiar la carpeta {DESTINO} por la copia anterior ({e})"
        err = arrancar()
        shutil.rmtree(fallida, ignore_errors=True)
        if err:
            return False, "volvió el código anterior, pero el monitor no se pudo iniciar: " + "; ".join(err)[:160]
        rc, out = run([os.path.join(DESTINO, "bin", "sentinel"), "baseline", "accept", DESTINO], 300)
        if rc != 0:
            notas = " (no se aceptó la carpeta en la referencia de integridad; hazlo con «sudo sentinel baseline accept /opt/sentinel»)"
    ok, why = esperar_arranque(vieja, inicio, run, dormir, reloj)
    return (True, notas) if ok else (False, f"la versión anterior ({vieja}) tampoco arrancó: {why}")


def _arranque_fallido(est: dict, camino, sin_camino: str, ver: str, why: str, run, dormir, reloj, log) -> tuple[bool, str]:
    """El monitor no arrancó con la versión nueva: vuelve a la anterior si hay camino y deja dicho en `est` cómo salió."""
    vieja = est["desde"]
    if not camino:
        est.update(etapa="vuelta_atras", vuelta_atras="fallida")
        return False, (f"La versión {ver} no arrancó ({why}) y no hay camino de vuelta ({sin_camino}). El monitor puede estar detenido: "
                       "revisa «sudo systemctl status sentinel-monitor» o reinstala la versión anterior a mano.")
    log(f"El monitor no arrancó con la {ver}; se vuelve a la {vieja}…")
    _renovar_permiso()
    ok, motivo = volver_atras(camino, ver, vieja, run, dormir, reloj, log)
    if ok:
        est.update(etapa="arranque", vuelta_atras="hecha")
        return False, f"La versión {ver} no arrancó ({why}); se volvió a la {vieja}.{motivo}"
    est.update(etapa="vuelta_atras", vuelta_atras="fallida")
    return False, f"La versión {ver} no arrancó ({why}) y no se pudo volver a la {vieja}: {motivo}. El monitor puede estar detenido: revisa «sudo systemctl status sentinel-monitor»."


ETAPAS = ("descarga", "clave", "firma", "huella", "paquete", "clave_nueva", "comprobacion", "instalacion", "arranque", "vuelta_atras", "listo")
ETAPA_TEXTO = {"descarga": "la descarga", "clave": "la clave de firma", "firma": "la comprobación de la firma", "huella": "la comprobación de la huella",
               "paquete": "la revisión del paquete", "clave_nueva": "la revisión de las claves de firma nuevas", "comprobacion": "la prueba del código nuevo", "instalacion": "la instalación",
               "arranque": "el arranque del monitor", "vuelta_atras": "la vuelta a la versión anterior"}


def ultimo_path() -> str:
    return os.path.join(core.state_dir(), "update_ultimo.json")


def ultimo() -> dict | None:
    """El registro del último intento de instalar una versión nueva (None si nunca hubo uno)."""
    r = core.read_json(ultimo_path())
    return r if isinstance(r, dict) and r.get("etapa") else None


def describir(r: dict | None) -> str:
    """El último intento en una frase, para `sentinel status` y el panel."""
    if not r:
        return ""
    fecha = time.strftime("%Y-%m-%d %H:%M", time.localtime(r.get("ts", 0)))
    ruta = f"de la {r.get('desde') or '?'} a la {r.get('hacia') or '?'}"
    auto = " (automática)" if r.get("automatica") else ""
    if r.get("ok"):
        return f"{fecha}{auto}: {ruta}, listo."
    return f"{fecha}{auto}: {ruta}, falló en {ETAPA_TEXTO.get(r.get('etapa'), r.get('etapa'))}: {r.get('motivo') or 'sin detalle'}"


def _registrar(cfg, est: dict, ok: bool, msg: str, automatica: bool) -> None:
    """Deja `update_ultimo.json`. Un fallo al escribirlo nunca estropea la actualización."""
    reg = {"ts": int(core.now()), "desde": est.get("desde"), "hacia": est.get("hacia"), "ok": bool(ok), "etapa": "listo" if ok else est.get("etapa") or "descarga",
           "motivo": (msg or "")[:600], "automatica": bool(automatica), "vuelta_atras": est.get("vuelta_atras")}
    previo = ultimo()
    try:
        core.atomic_write_json(ultimo_path(), reg, 0o644)
    except OSError:
        pass
    try:
        _avisar(cfg, reg, previo)
    except Exception:    # el aviso es un extra: nunca debe cambiar el resultado de la actualización
        pass


GRAVEDAD = {"descarga": "low", "clave": "medium", "firma": "high", "huella": "high", "paquete": "high", "clave_nueva": "high", "comprobacion": "high", "instalacion": "high", "arranque": "high"}


def _texto_aviso(reg: dict) -> str:
    etapa, hacia, motivo = reg["etapa"], reg.get("hacia") or "nueva", (reg.get("motivo") or "").strip()
    if reg.get("vuelta_atras") == "fallida" or etapa == "vuelta_atras":
        return (f"La actualización a la versión {hacia} falló y no se pudo volver a la anterior ({motivo}). El monitor de Sentinel puede haber quedado detenido: "
                "revisa «sudo systemctl status sentinel-monitor» (o «sudo sentinel status») ahora.")
    if reg.get("vuelta_atras") == "hecha":
        return f"La actualización a la versión {hacia} no funcionó y Sentinel volvió solo a la versión anterior ({reg.get('desde')}). {motivo}"
    if etapa in ("firma", "huella", "paquete", "clave_nueva"):
        return (f"La actualización automática a la versión {hacia} falló al comprobar lo descargado: {motivo} No se instaló nada. "
                "Puede ser una publicación alterada: revisa la publicación en GitHub antes de volver a intentarlo.")
    if etapa == "descarga":
        return f"La actualización automática a la versión {hacia} no pudo descargarse: {motivo} No se instaló nada; se reintentará sola más tarde."
    if etapa == "clave":
        return f"La actualización automática a la versión {hacia} no se hizo: este equipo no tiene la clave de firma. {motivo}"
    return f"La actualización automática a la versión {hacia} falló en {ETAPA_TEXTO.get(etapa, etapa)}: {motivo}"


def _avisar(cfg, reg: dict, previo: dict | None) -> None:
    """Avisa de un fallo, una sola vez por par (versión, etapa). Las actualizaciones manuales solo avisan si hubo vuelta atrás (el usuario ve el resto)."""
    if reg["ok"]:
        return                                   # el éxito deja limpio el registro: un fallo futuro de esa misma versión vuelve a avisar
    vuelta = reg.get("vuelta_atras") in ("hecha", "fallida") or reg["etapa"] == "vuelta_atras"
    if not vuelta:
        if not reg["automatica"]:
            return
        if previo and not previo.get("ok") and (previo.get("hacia"), previo.get("etapa")) == (reg.get("hacia"), reg["etapa"]):
            return
    sev = "critical" if reg.get("vuelta_atras") == "fallida" or reg["etapa"] == "vuelta_atras" else GRAVEDAD.get(reg["etapa"], "high")
    clave = f"update:{reg.get('hacia')}:{reg['etapa']}:{time.time_ns()}"       # la deduplicación es la del registro; la del avisador no debe taparla
    core.Alerter(cfg).emit(sev, "update", "fallo", _texto_aviso(reg), key=clave, desde=reg.get("desde"), hacia=reg.get("hacia"), etapa=reg["etapa"])


def install(cfg=None, log=print, automatica: bool = False, run=None, dormir=time.sleep, reloj=time.time) -> tuple[bool, str]:
    """Descarga, verifica e instala la versión nueva. Devuelve (éxito, mensaje).

    Cada intento que llega a haber una versión nueva deja su resultado en `update_ultimo.json`."""
    cfg = cfg or core.load_config()
    est: dict = {}
    ok, msg = _instalar(cfg, log, est, run, dormir, reloj)
    if est.get("hacia"):
        _registrar(cfg, est, ok, msg, automatica)
    return ok, msg


AVISO_CLAVE_CADA = 30 * 86400


def aviso_caducidad_clave(cfg, ahora=None) -> bool:
    """Avisa (como mucho una vez cada 30 días) si la clave de firma instalada en este equipo está por caducar, o ya caducó: sin una clave vigente
    Sentinel no puede comprobar ni instalar actualizaciones. Si la fecha de caducidad cambia (se renovó la clave), el plazo empieza de nuevo.
    Devuelve True si emitió el aviso."""
    from . import openpgp, sigcheck
    ahora = time.time() if ahora is None else ahora
    with open(sigcheck.key_path(), "rb") as f:
        claves = openpgp.claves(f.read(1_000_000))
    if not claves:
        return False
    vigentes = [k for k in claves if not k["revocada"] and (not k["caduca"] or k["caduca"] > ahora)]
    fecha = lambda t: time.strftime("%Y-%m-%d", time.localtime(t))  # noqa: E731
    if not vigentes:
        caduca = max((k["caduca"] for k in claves if not k["revocada"]), default=0)
        sev = "high"
        if caduca:
            msg = (f"La clave de firma de las publicaciones que tiene este equipo caducó el {fecha(caduca)}. Sentinel ya no puede comprobar ni instalar actualizaciones. "
                   f"Reinstala Sentinel desde la última versión publicada: {sigcheck.GUIA_REINSTALAR}")
        else:
            msg = ("Las claves de firma de las publicaciones que tiene este equipo están revocadas. Sentinel ya no puede comprobar ni instalar actualizaciones. "
                   f"Reinstala Sentinel desde la última versión publicada: {sigcheck.GUIA_REINSTALAR}")
    elif all(k["caduca"] for k in vigentes):
        caduca = max(k["caduca"] for k in vigentes)
        dias = int((caduca - ahora) // 86400)
        if dias >= sigcheck.DIAS_AVISO_CLAVE:
            return False
        sev = "high" if dias < 30 else "medium"
        msg = (f"La clave de firma de las publicaciones que tiene este equipo caduca el {fecha(caduca)} (en {dias} días). Después Sentinel no podrá comprobar ni instalar "
               "actualizaciones. Actualiza Sentinel cuando salga la versión con la clave renovada.")
    else:
        return False                                   # alguna clave vigente no caduca: no hay nada que avisar
    ruta = os.path.join(core.state_dir(), "clave_aviso.json")
    try:
        with open(ruta, encoding="utf-8") as f:
            previo = json.load(f)
        if previo.get("caduca") == caduca and 0 <= ahora - float(previo.get("ts", 0)) < AVISO_CLAVE_CADA:
            return False
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    core.Alerter(cfg).emit(sev, "update", "clave", msg, key=f"update:clave:{caduca}")
    core.atomic_write_json(ruta, {"ts": ahora, "caduca": caduca})
    return True


def automatica(cfg=None, log=print) -> tuple[bool, str]:
    """Lo que ejecuta el temporizador: instala sola la versión nueva, y solo si viene firmada con la clave de este equipo.

    Se apaga con [update] auto = no (o check = no). Dentro de un Snap no hace nada: la tienda ya actualiza."""
    cfg = cfg or core.load_config()
    if os.environ.get("SNAP") or not (cfg.getboolean("update", "check", fallback=True) and cfg.getboolean("update", "auto", fallback=True)):
        return True, "La actualización automática está apagada en este equipo."
    if plataforma.ES_MAC:
        return True, "En macOS todavía no hay actualización automática: usa el botón «Actualizar» del panel o «sudo sentinel update --instalar»."
    from . import pin, sigcheck
    try:
        aviso_caducidad_clave(cfg)
    except Exception:
        pass                                  # el aviso nunca debe cambiar lo que pasa con la actualización
    if not os.path.exists(sigcheck.key_path()):
        info = check(cfg, force=True)
        if info.get("available"):          # solo cuenta como intento si de verdad había algo que instalar
            _registrar(cfg, {"desde": info["current"], "hacia": info.get("latest"), "etapa": "clave"}, False, SIN_CLAVE, True)
        return False, SIN_CLAVE
    info = check(cfg, force=True)
    if not info.get("available"):
        return not info.get("error"), f"Sin versión nueva que instalar (tienes la {info['current']})."
    previo = ultimo()
    if previo and not previo.get("ok") and previo.get("hacia") == info.get("latest") and previo.get("vuelta_atras") in ("hecha", "fallida"):
        return True, (f"La versión {info['latest']} ya se probó en este equipo y no arrancó (Sentinel volvió a la anterior): no se reintenta sola. "
                       "Cuando haya una versión nueva se intentará de nuevo; también puedes instalarla a mano con «sudo sentinel update --instalar».")
    cfg.set("update", "require_signature", "yes")
    # la publicación firmada es la autorización para reiniciar el servicio al instalarla; el permiso se retira al terminar, salga como salga
    with pin.permiso_temporal() if pin.required() else contextlib.nullcontext():
        return install(cfg, log, automatica=True)


ERRORES = {"sin_publicaciones": "todavía no hay versiones publicadas", "sin_conexion": "no hay conexión con GitHub"}


def error_text(code: str | None) -> str:
    return ERRORES.get(code or "", code or "")
