#!/usr/bin/env bash
# Genera dist/: el paquete .deb, el tarball con instalador y SHA256SUMS.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; cd "$AQUI"
VER="$(python3 -c "import sys;sys.path.insert(0,'.');from sentinel import core;print(core.VERSION)")"
# El tarball sale de lo versionado en git (HEAD), no de la carpeta de trabajo: así no entran borradores, informes ni nada sin commit.
git diff --quiet HEAD -- || { echo "Hay cambios sin commit: el tarball sale de HEAD y no los llevaría. Haz commit primero."; exit 1; }
# --- claves: inicio (tests/test_make_release.py ejecuta este bloque) ---
# Los equipos solo aceptan una clave de firma nueva si viene certificada por la que ya tienen (la de la publicación anterior). Se comprueba ANTES de armar nada.
ANTERIOR="$(git tag --merged HEAD --list 'v*' --sort=-v:refname 2>/dev/null | grep -vx "v$VER" | head -n 1 || true)"
if [ -n "$ANTERIOR" ]; then
  CLAVE_ANTERIOR="$(mktemp)"
  if git show "$ANTERIOR:packaging/release-key.asc" > "$CLAVE_ANTERIOR" 2>/dev/null; then
    set +e
    python3 -I - "$AQUI" "$CLAVE_ANTERIOR" "packaging/release-key.asc" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[1])
from sentinel import openpgp
vieja, nueva = (open(r, "rb").read() for r in sys.argv[2:4])
ok, motivo = openpgp.continuidad(vieja, nueva)
if not ok:
    print("Motivo: " + motivo)
    sys.exit(1)
vigentes = [k for k in openpgp.claves(nueva) if not k["revocada"] and not (k["caduca"] and k["caduca"] <= time.time())]
if vigentes and all(k["caduca"] for k in vigentes):
    ultima = max(vigentes, key=lambda k: k["caduca"])
    if ultima["caduca"] - time.time() < 365 * 86400:
        print("AVISO: la clave de firma vigente que más dura caduca el %s (en menos de un año). Renuévala con: tools/renovar-clave.sh %s"
              % (time.strftime("%Y-%m-%d", time.localtime(ultima["caduca"])), ultima["huella"].hex().upper()), file=sys.stderr)
PY
    RESULTADO=$?
    set -e
    if [ "$RESULTADO" -ne 0 ]; then
      rm -f "$CLAVE_ANTERIOR"
      echo "Los equipos que tienen la versión $ANTERIOR RECHAZARÍAN la versión $VER: la clave de firma de packaging/release-key.asc no viene certificada por la anterior."
      echo "Certifica la clave nueva con la vigente y vuelve a exportar al archivo TODAS las claves que deben quedar en él (después, haz commit):"
      echo "  gpg --local-user <huella-vigente> --quick-sign-key <huella-nueva>"
      echo "  gpg --armor --export <huella-vigente> <huella-nueva> > packaging/release-key.asc     # nombra cada clave que deba seguir en el archivo"
      echo "(tools/crear-clave-de-publicacion.sh ya certifica sola la clave nueva cuando la crea.)"
      exit 1
    fi
  else
    echo "Aviso: la publicación $ANTERIOR no traía packaging/release-key.asc; no se compara la clave de firma."
  fi
  rm -f "$CLAVE_ANTERIOR"
fi
# --- claves: fin ---
(cd tests && python3 -W ignore -m unittest discover -s . >/dev/null 2>&1) || { echo "Las pruebas fallan: no se publica"; exit 1; }
"$AQUI/packaging/build-deb.sh" >/dev/null
rm -f "dist/sentinel-$VER.tar.gz"
# --- tarball: inicio (tests/test_make_release.py ejecuta este bloque) ---
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
git archive --format=tar --prefix="sentinel-$VER/" HEAD -- . ':(exclude)docs' | tar -x -C "$TMP"
# la clave pública de publicación (packaging/release-key.asc) está en git: entra sola y el instalador la deja en el equipo
tar -C "$TMP" -czf "dist/sentinel-$VER.tar.gz" "sentinel-$VER"
# --- tarball: fin ---
(cd dist && sha256sum "sentinel_${VER}_all.deb" "sentinel-$VER.tar.gz" > SHA256SUMS && cat SHA256SUMS)
# firma (opcional): SENTINEL_SIGN_KEY=<huella de tu clave GPG> ./packaging/make-release.sh  → dist/SHA256SUMS.asc
if [ -n "${SENTINEL_SIGN_KEY:-}" ]; then
  rm -f dist/SHA256SUMS.asc
  gpg --batch --yes --armor --detach-sign --local-user "$SENTINEL_SIGN_KEY" -o dist/SHA256SUMS.asc dist/SHA256SUMS && echo "Firmado: dist/SHA256SUMS.asc"
fi
