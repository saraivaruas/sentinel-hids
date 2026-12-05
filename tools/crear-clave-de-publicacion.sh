#!/usr/bin/env bash
# Crea una clave GPG de publicación de Sentinel y AÑADE su parte PÚBLICA a packaging/release-key.asc, sin borrar las que ya estén (así se cambia de clave:
# el archivo trae la vieja y la nueva mientras dura la transición; ver packaging/PUBLICAR.md, «Cambio de clave»).
# La clave privada se queda en tu llavero (GNUPGHOME, por defecto ~/.gnupg), protegida con la frase que elijas: no sale de tu equipo ni va a GitHub.
# El archivo release-key.asc (solo claves públicas) SÍ va a git: haz commit después de ejecutar esto.
# Si el archivo ya trae claves, la nueva se CERTIFICA con las vigentes cuya clave privada esté en tu llavero (gpg te pedirá la frase de la vieja): los equipos
# solo aceptan una clave nueva si viene certificada por una que ya tienen. Si no se pudo certificar con ninguna, el archivo no se toca y el script termina con error.
# La clave es solo de firma y SIN subclave (las claves de publicación no deben usar subclave de firma: el verificador de Mac solo admite la principal).
# Uso: ./tools/crear-clave-de-publicacion.sh "Tu Nombre" tu@correo
set -euo pipefail
NOMBRE="${1:?Uso: $0 \"Tu Nombre\" tu@correo}"; CORREO="${2:?Uso: $0 \"Tu Nombre\" tu@correo}"
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; ARCHIVO="$AQUI/packaging/release-key.asc"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
echo "GPG te pedirá una frase secreta: elígela tú y guárdala bien (sin ella no se puede firmar)."
gpg --status-fd 3 --quick-generate-key "$NOMBRE (publicaciones de Sentinel) <$CORREO>" ed25519 sign 3y 3>"$T/estado"
HUELLA="$(awk '$2 == "KEY_CREATED" {print $4; exit}' "$T/estado")"
[ -n "$HUELLA" ] || { echo "No pude leer la huella de la clave recién creada." >&2; exit 1; }
if [ -s "$ARCHIVO" ]; then
  CERTIFICADA=0
  for VIEJA in $(gpg --show-keys --with-colons "$ARCHIVO" 2>/dev/null | awk -F: '/^fpr:/ {print $10}'); do
    [ "$VIEJA" != "$HUELLA" ] || continue
    # solo las vigentes (ni caducadas ni revocadas) y de las que tengamos la clave privada
    ESTADO="$(gpg --list-secret-keys --with-colons "$VIEJA" 2>/dev/null | awk -F: '$1 == "sec" {print $2; exit}' || true)"
    case "$ESTADO" in ""|e|r|i|d) continue ;; esac
    echo "Certificando la clave nueva con la clave vigente $VIEJA (gpg te pedirá su frase)."
    if gpg --local-user "$VIEJA" --quick-sign-key "$HUELLA"; then CERTIFICADA=1; else echo "No se pudo certificar con $VIEJA." >&2; fi
  done
  if [ "$CERTIFICADA" -ne 1 ]; then
    echo >&2
    echo "No pude certificar la clave nueva con ninguna clave vigente de packaging/release-key.asc (falta su clave privada en este llavero, o la frase no era correcta)." >&2
    echo "Los equipos rechazarían una clave nueva que no esté certificada por una que ya tienen, así que NO he tocado packaging/release-key.asc." >&2
    echo "La clave nueva ($HUELLA) queda en tu llavero; no se borró nada. Para certificarla a mano, en el equipo que tenga la clave vieja:" >&2
    echo "  gpg --local-user <huella-vieja> --quick-sign-key $HUELLA" >&2
    echo "  gpg --armor --export $HUELLA >> packaging/release-key.asc" >&2
    exit 1
  fi
fi
gpg --armor --export "$HUELLA" > "$T/nueva.asc"      # la exportación incluye las certificaciones
if [ -f "$ARCHIVO" ] && gpg --show-keys --with-colons "$ARCHIVO" 2>/dev/null | grep -q "^fpr:::::::::$HUELLA:"; then
  echo "La clave $HUELLA ya estaba en packaging/release-key.asc."
else
  cat "$T/nueva.asc" >> "$ARCHIVO"        # se AÑADE: las claves que ya había (la vieja) se conservan
fi
echo
echo "Clave creada. Huella: $HUELLA   (caduca en 3 años: antes de eso hay que cambiarla de nuevo)"
echo "Claves públicas que trae ahora packaging/release-key.asc:"
gpg --show-keys --with-colons "$ARCHIVO" | awk -F: '/^fpr:/ {print "  " $10}' | head -20
echo
echo "Siguiente paso: haz commit de packaging/release-key.asc (clave pública: SÍ va a git). La clave privada no sale de tu llavero."
echo "Para firmar una publicación:  SENTINEL_SIGN_KEY=$HUELLA ./packaging/make-release.sh   y sube también dist/SHA256SUMS.asc a la release."
echo
echo "IMPORTANTE: guarda ahora una copia de la clave privada y el certificado de revocación FUERA de este equipo (un pendrive cifrado, un gestor de"
echo "contraseñas o papel en un lugar seguro). Si pierdes el disco o te roban el equipo, sin la copia no podrás volver a publicar actualizaciones"
echo "que los equipos instalados acepten, y sin el certificado no podrás revocar la clave. Este script no lo hace por ti. Con gpg:"
echo "  gpg --armor --export-secret-keys $HUELLA > copia-privada-sentinel.asc        # protegida por tu frase; guárdala fuera del equipo y bórrala de aquí"
echo "  gpg --gen-revoke --armor $HUELLA > revocacion-sentinel.asc                   # certificado de revocación; guárdalo aparte de la copia privada"
echo "  (gpg también dejó uno automático en \${GNUPGHOME:-~/.gnupg}/openpgp-revocs.d/$HUELLA.rev; cópialo igual fuera del equipo)"
echo "Comprueba que la copia funciona importándola en una carpeta de prueba:  GNUPGHOME=\$(mktemp -d) gpg --import copia-privada-sentinel.asc"
