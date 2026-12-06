"""Ayudas de la prueba de actualización (tests/actualizar/probar.sh y el trabajo «actualizar» de la CI). Solo biblioteca estándar.

  elegir.py anterior <versión de HEAD>            lee por la entrada estándar el JSON de «gh release list --json tagName,isDraft,isPrerelease»
                                                  e imprime el tag de la publicación más nueva que no pase a HEAD: la que tienen hoy los
                                                  usuarios (vacío si no hay ninguna)
  elegir.py nueva <versión de HEAD> <anterior>    imprime la versión con la que hay que construir el .deb nuevo: la de HEAD si es mayor
                                                  que la anterior; si no, «<anterior>.1», para que sea de verdad una actualización
  elegir.py propios                               lee por la entrada estándar la salida de «sentinel scan --json» e imprime, una por línea,
                                                  las rutas con cambios de integridad que son de Sentinel (las de otros no cuentan)
"""
import json
import re
import sys

# Rutas de Sentinel: carpetas (con todo lo que hay debajo) y archivos (por prefijo). /lib y /usr/lib: con «usrmerge» son la misma carpeta.
CARPETAS = ("/opt/sentinel", "/usr/share/sentinel")
ARCHIVOS = ("/usr/bin/sentinel", "/usr/local/bin/sentinel", "/lib/systemd/system/sentinel-", "/usr/lib/systemd/system/sentinel-", "/etc/systemd/system/sentinel-")


def version_en_tupla(v):
    if not re.fullmatch(r"\d+(\.\d+)*", v or ""):
        raise ValueError("versión no válida: %r" % v)
    return tuple(int(x) for x in v.split("."))


def anterior(publicaciones, version_head):
    """El tag de la publicación de versión más alta que no pase a la de HEAD: la que tienen hoy los usuarios. Si HEAD aún no subió la versión
    (es la misma que la última publicada), es esa misma, y «nueva» la construye como «<anterior>.1». Borradores y prepublicaciones no cuentan."""
    tope = version_en_tupla(version_head)
    validas = [(version_en_tupla(tag[1:]), tag) for tag in (p.get("tagName") or "" for p in publicaciones
               if not p.get("isDraft") and not p.get("isPrerelease")) if re.fullmatch(r"v\d+(\.\d+)*", tag)]
    validas = [v for v in validas if v[0] <= tope]
    return max(validas)[1] if validas else ""


def nueva(version_head, version_anterior):
    if version_en_tupla(version_head) > version_en_tupla(version_anterior):
        return version_head
    return version_anterior + ".1"


def es_de_sentinel(ruta):
    return any(ruta == d or ruta.startswith(d + "/") for d in CARPETAS) or ruta.startswith(ARCHIVOS)


def propios(salida):
    """Las rutas de Sentinel con cambios de integridad en la salida de «sentinel scan --json» (puede llevar texto antes del JSON)."""
    i = salida.find("{")
    if i < 0:
        raise ValueError("la salida de sentinel scan --json no trae JSON")
    datos, _ = json.JSONDecoder().raw_decode(salida[i:])
    return sorted({h["path"] for h in datos.get("fim", []) if es_de_sentinel(h.get("path", ""))})


def main(argv):
    if len(argv) == 3 and argv[1] == "anterior":
        print(anterior(json.load(sys.stdin), argv[2]))
    elif len(argv) == 4 and argv[1] == "nueva":
        print(nueva(argv[2], argv[3]))
    elif len(argv) == 2 and argv[1] == "propios":
        for ruta in propios(sys.stdin.read()):
            print(ruta)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
