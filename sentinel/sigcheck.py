"""Verificación de la firma de las publicaciones: además de la huella SHA-256, `SHA256SUMS` puede venir firmado (SHA256SUMS.asc) con la clave del autor.

La clave pública que se acepta viene EN el paquete que ya tienes instalado (/opt/sentinel/release-key.asc), no de la descarga: así, aunque alguien
tomara la cuenta de GitHub, no podría publicar una actualización que se instale. Ese archivo (packaging/release-key.asc) va versionado en git; la
clave PRIVADA nunca: se queda en el equipo de quien publica. En Linux usa `gpg`, que ya trae Ubuntu/Debian/Fedora; en macOS
(que no lo trae) y donde falte, la comprueba el propio Sentinel (`openpgp.py`)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile

from . import core, openpgp, plataforma

DIAS_AVISO_CLAVE = 180      # cuántos días antes de que caduque la clave que más dura se avisa (doctor y la actualización automática)
GUIA_REINSTALAR = "https://github.com/saraivaruas/sentinel-hids/releases"
KEY_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(core.__file__))), "release-key.asc")


def key_path() -> str:
    return os.environ.get("SENTINEL_RELEASE_KEY", KEY_PATH)


def _gpg(home: str, *args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["gpg", "--batch", "--no-tty", "--homedir", home, *args], input=data, capture_output=True, timeout=30, check=False)


def fingerprints(key_file: str) -> set[str]:
    """Huellas de las claves PRINCIPALES que trae el archivo (solo lectura, sin instalarlas). Las subclaves no cuentan."""
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        r = _gpg(home, "--with-colons", "--import-options", "show-only", "--import", key_file)
    out, esperando = set(), False
    for ln in r.stdout.decode("utf-8", "replace").splitlines():
        if ln.startswith(("pub:", "sec:")):
            esperando = True                                      # el «fpr:» que sigue es el de la clave principal
        elif ln.startswith(("sub:", "ssb:")):
            esperando = False
        elif ln.startswith("fpr:") and esperando:
            out.add(ln.split(":")[9]); esperando = False
    return out


def verify(sums: bytes, sig: bytes, key_file: str | None = None) -> tuple[bool, str]:
    """(válida, motivo). Válida si al menos una firma de `sig` es correcta y la hizo una de las claves de `key_file` (puede traer varias) y ninguna
    firma de esas claves falla. Las firmas de claves ajenas al archivo se ignoran.

    En Linux con gpg se exige que acepten la firma gpg Y el verificador propio (`openpgp.py`, el que usa macOS): así los dos sistemas dan el mismo
    resultado, y si alguna vez discrepan se rechaza en vez de confiar en uno solo."""
    key_file = key_file or key_path()
    if not os.path.exists(key_file):
        return False, "este equipo no tiene la clave pública de las publicaciones"
    try:
        with open(key_file, "rb") as f:
            clave = f.read()
    except OSError:
        return False, "no se pudo leer la clave pública de las publicaciones"
    propio = openpgp.verificar(sums, sig, clave)
    if plataforma.ES_MAC or not shutil.which("gpg"):           # en macOS un gpg instalado por el usuario no se ejecuta como administrador
        return propio
    con_gpg = _verificar_con_gpg(sums, sig, key_file)
    if con_gpg[0] and propio[0]:
        return True, "firma verificada"
    if not con_gpg[0] and not propio[0]:
        return con_gpg
    quien, otro = ("gpg", "el verificador propio de Sentinel") if con_gpg[0] else ("el verificador propio de Sentinel", "gpg")
    return False, f"la firma no pasó las dos comprobaciones (la aceptó {quien} pero la rechazó {otro}: {(propio if con_gpg[0] else con_gpg)[1]})"


def _verificar_con_gpg(sums: bytes, sig: bytes, key_file: str) -> tuple[bool, str]:
    ok_fprs = fingerprints(key_file)
    if not ok_fprs:
        return False, "la clave pública instalada no es válida"
    with tempfile.TemporaryDirectory() as home:
        os.chmod(home, 0o700)
        imp = _gpg(home, "--import", key_file)                      # todas las claves del archivo (la vigente y, en una transición, la anterior)
        if imp.returncode != 0:
            return False, "no se pudo cargar la clave pública"
        sf = os.path.join(home, "SHA256SUMS"); sg = sf + ".asc"
        open(sf, "wb").write(sums); open(sg, "wb").write(sig)
        r = _gpg(home, "--status-fd", "1", "--verify", sg, sf)
        try:
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True, check=False, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
    return _veredicto(r.stdout.decode("utf-8", "replace"), ok_fprs)


def _veredicto(estado: str, ok_fprs: set[str]) -> tuple[bool, str]:
    """Interpreta lo que `gpg --status-fd` cuenta de cada firma del `.asc`.

    Vale si al menos una firma es válida (VALIDSIG) y de una huella del archivo de claves, y ninguna firma de esas claves falla. Las firmas de
    claves que no están en el archivo (NO_PUBKEY) no cuentan ni estorban: así una publicación puede llevar la firma de la clave vieja y la de la
    nueva, y un equipo que solo conoce una de ellas la acepta igual. Por eso NO se exige que gpg termine con código 0 (con una clave desconocida
    termina con error aunque la otra firma sea buena). Una firma de una clave que no está en el archivo, sola, no vale.

    Las claves de publicación no deben llevar subclave de firma: solo cuenta la firma de la clave principal (el último campo de VALIDSIG)."""
    ids = {h[-16:] for h in ok_fprs}                                   # gpg nombra algunas firmas solo por el identificador corto
    valida = False
    for ln in estado.splitlines():
        t = ln.split()
        if len(t) < 3 or t[0] != "[GNUPG:]":
            continue
        marca = t[1]
        if marca == "VALIDSIG":
            # solo cuenta la firma de DATOS (clase 00), hecha por la clave principal (no por una subclave), con EdDSA y SHA-256/384/512: lo mismo
            # que acepta el verificador propio
            if len(t) >= 12 and t[2] == t[11] and t[11] in ok_fprs and t[8] == "22" and t[9] in ("8", "9", "10") and t[10] == "00":
                valida = True
        elif marca in ("BADSIG", "EXPKEYSIG", "REVKEYSIG", "EXPSIG") and t[2][-16:] in ids:
            return False, "la firma de una clave de Sentinel NO es válida (alterada, caducada o revocada)"
        elif marca == "ERRSIG" and t[2][-16:] in ids:
            return False, "no se pudo comprobar la firma de una clave de Sentinel"
        elif marca == "ERRSIG" and len(t) >= 9 and t[8][-16:] in ids:
            return False, "no se pudo comprobar la firma de una clave de Sentinel"
    if valida:
        return True, "firma verificada"
    return False, "la firma NO es válida o no es de la clave de Sentinel"


def policy(cfg) -> str:
    """auto y yes = exigir siempre la firma (sin clave pública instalada no se instala nada); no = nunca (solo huella SHA-256, decisión explícita)."""
    return cfg.get("update", "require_signature", fallback="auto")
