#!/usr/bin/env bash
# Genera dist/: el paquete .deb, el tarball con instalador y SHA256SUMS.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; cd "$AQUI"
VER="$(python3 -c "import sys;sys.path.insert(0,'.');from sentinel import core;print(core.VERSION)")"
# El tarball sale de lo versionado en git (HEAD), no de la carpeta de trabajo: así no entran borradores, informes ni nada sin commit.
git diff --quiet HEAD -- || { echo "Hay cambios sin commit: el tarball sale de HEAD y no los llevaría. Haz commit primero."; exit 1; }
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
