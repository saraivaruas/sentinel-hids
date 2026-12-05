#!/usr/bin/env python3
"""Prueba real en macOS del monitor completo, como correrá instalado: con administrador, rutas reales y
valores por defecto. Provoca cambios y accesos fallidos y comprueba que salgan las alertas y ningún error.

SOLO para equipos desechables (la CI `mac-monitor`): escribe en /Library/LaunchDaemons y /etc/sentinel, y toca (y restaura al final) dos
archivos sueltos de /private/etc que son raíces por defecto: es lo que vigila kqueue.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVENTOS = "/var/log/sentinel/events.jsonl"
DEMONIO = "/Library/LaunchDaemons/com.ejemplo.intruso.plist"
ARCHIVO_ETC = "/etc/ssh/prueba-sentinel.conf"      # /etc/ssh está vigilada en macOS (/private/etc/ssh): FSEvents lo entrega como /private/etc/ssh/...
# archivos sueltos que son raíces por defecto (DEFAULTS_MAC) y que macOS trae en /private/etc; se usan los dos primeros que existan y se puedan escribir
CANDIDATOS_SUELTOS = ["/private/etc/zprofile", "/private/etc/zshrc", "/private/etc/bashrc", "/private/etc/profile"]
fallos: list[str] = []
restaurar: list = []                                 # lo que hay que deshacer al terminar (archivos sueltos tocados)


def comprobar(nombre: str, ok: bool) -> None:
    print(("OK    " if ok else "FALLO ") + nombre, flush=True)
    if not ok:
        fallos.append(nombre)


def eventos() -> list[dict]:
    try:
        with open(EVENTOS, encoding="utf-8") as f:
            return [json.loads(ln) for ln in f if ln.strip()]
    except OSError:
        return []


def esperar(condicion, segundos: int) -> bool:
    limite = time.time() + segundos
    while time.time() < limite:
        if condicion():
            return True
        time.sleep(1)
    return False


def hay(tipo: str = "", texto: str = "") -> bool:
    return any((not tipo or e["kind"] == tipo) and texto in e["msg"] for e in eventos())


def cuantos(texto: str) -> int:
    return sum(texto in e["msg"] for e in eventos())


def nuevo_aviso(texto: str, hacer, segundos: int = 15) -> bool:
    """Hace el cambio y espera un aviso NUEVO que nombre `texto` (uno anterior con el mismo nombre no cuenta)."""
    antes = cuantos(texto)
    hacer()
    return esperar(lambda: cuantos(texto) > antes, segundos)


def elegir_sueltos() -> list[str]:
    return [r for r in CANDIDATOS_SUELTOS if os.path.isfile(r) and not os.path.islink(r) and os.access(r, os.W_OK)][:2]


def modificar_en_sitio(ruta: str) -> None:
    """Agrega una línea de comentario al final (mismo inodo) y deja anotado cómo devolver el archivo a como estaba."""
    with open(ruta, "rb") as f:
        original = f.read()

    def deshacer() -> None:
        with open(ruta, "wb") as f:
            f.write(original)
    restaurar.append(deshacer)
    with open(ruta, "ab") as f:
        f.write(b"\n# prueba de Sentinel: modificacion en sitio\n")


def reemplazar_atomico(ruta: str) -> None:
    """Lo que hace un editor al guardar: escribe un temporal con el mismo dueño y permisos y lo mueve encima (otro inodo)."""
    with open(ruta, "rb") as f:
        original = f.read()
    tmp = ruta + ".sentinel-prueba"

    def poner(contenido: bytes) -> None:
        with open(tmp, "wb") as f:
            f.write(contenido)
        shutil.copystat(ruta, tmp)
        st = os.stat(ruta)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, ruta)
    restaurar.append(lambda: poner(original))
    poner(original + b"\n# prueba de Sentinel: reemplazo atomico\n")


def sentinel(*args: str) -> None:
    print(f"\n===== sentinel {' '.join(args)}", flush=True)
    r = subprocess.run([sys.executable, "-m", "sentinel", *args], cwd=RAIZ, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    print(r.stdout[-4000:])
    if r.stderr:
        print("--- errores ---\n" + r.stderr[-3000:])
    comprobar(f"sentinel {args[0]} no se cae", "Traceback" not in r.stderr)


def main() -> int:
    os.makedirs("/etc/sentinel", exist_ok=True)
    with open("/etc/sentinel/sentinel.conf", "w", encoding="utf-8") as f:
        f.write("[general]\ndesktop_user =\n[fim]\npoll_seconds = 5\n[hostcheck]\ninterval_seconds = 30\n[update]\ncheck = no\n[intel]\ngeo_mode = off\n")
    salida = open("/tmp/monitor.txt", "w", encoding="utf-8")
    monitor = subprocess.Popen([sys.executable, "-u", "-m", "sentinel", "monitor"], cwd=RAIZ, stdout=salida, stderr=subprocess.STDOUT)
    try:
        comprobar("el monitor arranca", esperar(lambda: hay("inicio"), 180))
        comprobar("vigila los archivos en vivo", hay("inicio", "en vivo de archivos: sí"))
        comprobar("lo hace con FSEvents (no con el sondeo)", hay("inicio", "en vivo de archivos: sí, FSEvents"))
        comprobar("los archivos sueltos se vigilan con kqueue (y no con toda su carpeta)", hay("inicio", "FSEvents y kqueue"))
        time.sleep(3)  # FSEvents ya está escuchando al avisar el inicio; solo se deja asentar el arranque

        with open(DEMONIO, "w", encoding="utf-8") as f:
            f.write("<plist/>\n")
        comprobar("avisa en pocos segundos de un programa de arranque nuevo en LaunchDaemons", esperar(lambda: hay(texto=DEMONIO), 15))

        with open(ARCHIVO_ETC, "w", encoding="utf-8") as f:
            f.write("# prueba de Sentinel\n")
        comprobar("avisa en pocos segundos de un archivo nuevo bajo /etc (que FSEvents entrega como /private/etc)", esperar(lambda: hay(texto="prueba-sentinel.conf"), 15))

        sueltos = elegir_sueltos()
        comprobar("hay dos archivos sueltos raíz que se pueden tocar en este equipo", len(sueltos) == 2)
        if len(sueltos) == 2:
            en_sitio, atomico = sueltos
            comprobar(f"avisa en pocos segundos de una línea agregada a {en_sitio} (archivo suelto, kqueue)",
                      nuevo_aviso(os.path.basename(en_sitio), lambda: modificar_en_sitio(en_sitio)))
            comprobar(f"avisa en pocos segundos de un reemplazo atómico sobre {atomico} (archivo suelto, kqueue)",
                      nuevo_aviso(os.path.basename(atomico), lambda: reemplazar_atomico(atomico)))

        for i in range(6):
            subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", f"noexiste{i}@127.0.0.1", "true"], capture_output=True, timeout=30)
            time.sleep(1)
        comprobar("avisa de la fuerza bruta por SSH", esperar(lambda: hay("fuerza_bruta"), 60))
        time.sleep(40)  # una revisión del equipo más

        sentinel("status")
        sentinel("hostcheck")
        sentinel("scan")
        sentinel("equipo")
        sentinel("requisitos")
        comprobar("el monitor sigue vivo", monitor.poll() is None)
    finally:
        monitor.send_signal(signal.SIGTERM)
        try:
            monitor.wait(30)
            comprobar("se detiene al pedírselo", True)
        except subprocess.TimeoutExpired:
            monitor.kill()
            comprobar("se detiene al pedírselo", False)
        for ruta in (DEMONIO, ARCHIVO_ETC):
            if os.path.exists(ruta):
                os.remove(ruta)
        for deshacer in reversed(restaurar):                 # los archivos sueltos vuelven a como estaban
            try:
                deshacer()
            except OSError as e:
                print(f"no se pudo restaurar un archivo suelto: {e}", flush=True)
    print("\n===== salida del monitor")
    print(open("/tmp/monitor.txt", encoding="utf-8").read()[-4000:])
    print("===== eventos")
    for e in eventos():
        print("evento:", e["sev"], f"{e['source']}/{e['kind']}", "|", e["msg"][:220])
    comprobar("ningún módulo informó un error", not any(e["source"] == "monitor" and e["kind"] == "error" for e in eventos()))
    print(f"{len(fallos)} comprobaciones fallidas: {fallos}" if fallos else "Todas las comprobaciones pasaron.")
    return 1 if fallos else 0


if __name__ == "__main__":
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("Esta prueba escribe en carpetas del sistema: solo se ejecuta en la CI (GITHUB_ACTIONS=true).")
    sys.exit(main())
