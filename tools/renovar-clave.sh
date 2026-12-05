#!/usr/bin/env bash
# Alarga la caducidad de una clave de publicación de Sentinel SIN cambiar de clave, y actualiza su parte pública en packaging/release-key.asc
# (solo el bloque de esa clave; las demás quedan tal cual y en el mismo orden). Los equipos aceptan sin más una clave que ya tienen con la caducidad renovada.
# Hazlo bastante antes de la fecha vieja (6 meses como mínimo): los equipos reciben la fecha nueva con la siguiente publicación (ver packaging/PUBLICAR.md).
# Necesita la clave privada en tu llavero (GNUPGHOME, por defecto ~/.gnupg); gpg te pedirá la frase.
# Uso: ./tools/renovar-clave.sh <huella> [duración, por defecto 3y]     (duración como en gpg: 3y, 18m, 2026-12-31…)
set -euo pipefail
HUELLA="$(printf '%s' "${1:?Uso: $0 <huella> [duración, por defecto 3y]}" | tr -d ' ' | tr 'a-f' 'A-F')"
DURACION="${2:-3y}"
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; ARCHIVO="$AQUI/packaging/release-key.asc"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
[ -s "$ARCHIVO" ] || { echo "No encuentro claves en $ARCHIVO." >&2; exit 1; }

# Trabaja con los bloques del archivo: «buscar» dice si la huella está; «reemplazar» cambia solo ese bloque por el archivo nuevo.
bloques() {
  python3 -I - "$AQUI" "$1" "$ARCHIVO" "$HUELLA" "${2:-}" <<'PY'
import os, re, sys
raiz, modo, archivo, huella, nuevo = sys.argv[1:6]
sys.path.insert(0, raiz)
from sentinel import openpgp
texto = open(archivo, encoding="utf-8").read()
partes = re.findall(r"-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----\n?", texto, re.S)
def huella_de(b):
    ks = openpgp.claves(b.encode())
    return ks[0]["huella"].hex().upper() if ks else ""
cuales = [i for i, b in enumerate(partes) if huella_de(b) == huella]
if not cuales:
    sys.exit(3)
if modo == "reemplazar":
    n = open(nuevo, encoding="utf-8").read()
    if not n.endswith("\n"):
        n += "\n"
    for i in cuales:
        partes[i] = n
    tmp = archivo + ".nuevo"
    open(tmp, "w", encoding="utf-8").write("".join(p if p.endswith("\n") else p + "\n" for p in partes))
    os.replace(tmp, archivo)
PY
}

bloques buscar || { echo "La clave $HUELLA no está en packaging/release-key.asc: no he cambiado nada." >&2; exit 1; }
gpg --quick-set-expire "$HUELLA" "$DURACION"
gpg --armor --export "$HUELLA" > "$T/nueva.asc"
[ -s "$T/nueva.asc" ] || { echo "No pude exportar la clave $HUELLA: no he cambiado packaging/release-key.asc." >&2; exit 1; }
bloques reemplazar "$T/nueva.asc"
CADUCA="$(gpg --list-keys --with-colons "$HUELLA" | awk -F: '$1 == "pub" {print $7; exit}')"
echo
if [ -n "$CADUCA" ]; then echo "Clave $HUELLA renovada. Nueva fecha de caducidad: $(date -d "@$CADUCA" +%Y-%m-%d 2>/dev/null || date -r "$CADUCA" +%Y-%m-%d)."
else echo "Clave $HUELLA renovada: ahora no caduca."; fi
echo
echo "Siguientes pasos:"
echo "  1. Haz commit de packaging/release-key.asc (clave pública: SÍ va a git)."
echo "  2. Publica una versión nueva BASTANTE antes de la fecha vieja de caducidad: los equipos reciben la fecha nueva con esa versión."
echo "     Los equipos que no actualicen antes de la fecha vieja no podrán volver a actualizarse solos y habrá que reinstalarlos."
