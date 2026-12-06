#!/usr/bin/env python3
"""Comprueba la firma REAL de la última publicación con las dos vías que usa Sentinel, cada una por separado.

Uso:  python3 tests/firma/verificar_publicada.py CARPETA [--clave RUTA]

CARPETA trae SHA256SUMS y SHA256SUMS.asc de la publicación. La clave es packaging/release-key.asc del repositorio (o la de --clave).
  1. gpg, en una carpeta temporal con la clave importada.
  2. El verificador propio de Sentinel (openpgp.py, el que usa macOS), sin pasar por gpg.
Además, un SHA256SUMS con un byte cambiado tiene que ser RECHAZADO por las dos vías. Sale con 1 y dice qué falló si algo no cuadra."""
from __future__ import annotations

import argparse
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, RAIZ)
from sentinel import openpgp, sigcheck  # noqa: E402


def alterar(datos: bytes) -> bytes:
    """El mismo contenido con un byte cambiado."""
    return bytes([datos[0] ^ 0x01]) + datos[1:]


def comprobar(sums: bytes, firma: bytes, clave_ruta: str) -> list[str]:
    """Devuelve la lista de problemas (vacía si todo cuadra)."""
    with open(clave_ruta, "rb") as f:
        clave = f.read()
    vias = (("gpg", lambda s: sigcheck._verificar_con_gpg(s, firma, clave_ruta)),
            ("el verificador propio de Sentinel", lambda s: openpgp.verificar(s, firma, clave)))
    problemas = []
    for nombre, verificar in vias:
        ok, motivo = verificar(sums)
        print(f"  {'✔' if ok else '✖'} {nombre}: firma de la publicación {'aceptada' if ok else 'RECHAZADA (' + motivo + ')'}")
        if not ok:
            problemas.append(f"{nombre} rechaza la firma de la publicación: {motivo}")
        ok_alterado, _ = verificar(alterar(sums))
        print(f"  {'✖' if ok_alterado else '✔'} {nombre}: SHA256SUMS alterado {'ACEPTADO' if ok_alterado else 'rechazado'}")
        if ok_alterado:
            problemas.append(f"{nombre} aceptó un SHA256SUMS alterado")
    return problemas


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("carpeta", help="carpeta con SHA256SUMS y SHA256SUMS.asc")
    ap.add_argument("--clave", default=os.path.join(RAIZ, "packaging", "release-key.asc"), help="clave pública (por omisión packaging/release-key.asc)")
    a = ap.parse_args(argv)
    try:
        with open(os.path.join(a.carpeta, "SHA256SUMS"), "rb") as f:
            sums = f.read()
        with open(os.path.join(a.carpeta, "SHA256SUMS.asc"), "rb") as f:
            firma = f.read()
        open(a.clave, "rb").close()
    except OSError as e:
        print(f"No se pudo leer un archivo necesario: {e}", file=sys.stderr)
        return 2
    if not sums:
        print("SHA256SUMS está vacío", file=sys.stderr)
        return 2
    print(f"Firma de {a.carpeta} con la clave {a.clave}")
    problemas = comprobar(sums, firma, a.clave)
    if problemas:
        print("FALLO:\n  - " + "\n  - ".join(problemas), file=sys.stderr)
        return 1
    print("TODO BIEN: las dos vías aceptan la firma y rechazan el archivo alterado")
    return 0


if __name__ == "__main__":
    sys.exit(main())
