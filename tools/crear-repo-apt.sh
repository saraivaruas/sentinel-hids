#!/usr/bin/env bash
# Genera un repositorio APT firmado de Sentinel, listo para publicar (por ejemplo con GitHub Pages o cualquier servidor web estático).
# Uso:  ./tools/crear-repo-apt.sh [--salida <carpeta>] [--deb <archivo.deb>] <huella-GPG> [<otra-huella> ...]
#   --salida  carpeta de salida (por defecto: dist/apt).
#   --deb     el .deb que lleva el repositorio (por defecto, todos los dist/sentinel_*_all.deb; para publicar usa tools/publicar-apt.sh, que pasa solo el de la versión).
#   Con varias huellas, Release.gpg e InRelease llevan la firma de todas y el llavero exportado (sentinel-archive-keyring.*) trae todas las claves públicas.
#   apt acepta el repositorio si AL MENOS UNA de las firmas es de una clave de su llavero: así se cambia de clave sin dejar fuera a nadie.
#   Las claves privadas las pones tú (tools/crear-clave-de-publicacion.sh) y se quedan en tu llavero (GNUPGHOME): aquí solo se usan para firmar.
# Resultado:  <salida>/{dists/stable/{Release,InRelease,Release.gpg,main/binary-all/Packages*},pool/main/*.deb,sentinel-archive-keyring.gpg,sentinel-archive-keyring.asc,LEEME.txt}
set -euo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; OUT="$AQUI/dist/apt"; DEBS=(); HUELLAS=()
uso() { echo "Uso: $0 [--salida <carpeta>] [--deb <archivo.deb>] <huella-GPG> [<otra-huella> ...]" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --salida) [ $# -ge 2 ] || uso; OUT="$2"; shift 2;;
    --deb) [ $# -ge 2 ] || uso; DEBS+=("$2"); shift 2;;
    -h|--help) uso;;
    -*) echo "Opción desconocida: $1" >&2; uso;;
    *) HUELLAS+=("$1"); shift;;
  esac
done
[ "${#HUELLAS[@]}" -ge 1 ] || uso
URL="${SENTINEL_APT_URL:-https://saraivaruas.github.io/sentinel-hids/apt}"
command -v apt-ftparchive >/dev/null || { echo "Falta apt-ftparchive (paquete apt-utils)"; exit 1; }
if [ "${#DEBS[@]}" -eq 0 ]; then DEBS=("$AQUI"/dist/sentinel_*_all.deb); fi
for d in "${DEBS[@]}"; do [ -f "$d" ] || { echo "No existe el .deb $d: ejecuta primero packaging/build-deb.sh"; exit 1; }; done
FIRMAR=()
for h in "${HUELLAS[@]}"; do
  gpg --batch --list-secret-keys "$h" >/dev/null 2>&1 || { echo "No tengo la clave privada $h en este llavero: no se puede firmar con ella." >&2; exit 1; }
  FIRMAR+=(--local-user "$h")
done
rm -rf "$OUT"; mkdir -p "$OUT/pool/main" "$OUT/dists/stable/main/binary-all"
cp "${DEBS[@]}" "$OUT/pool/main/"
( cd "$OUT" && apt-ftparchive packages pool/main > dists/stable/main/binary-all/Packages && gzip -9kf dists/stable/main/binary-all/Packages )
( cd "$OUT" && apt-ftparchive -o APT::FTPArchive::Release::Origin=Sentinel -o APT::FTPArchive::Release::Label=Sentinel -o APT::FTPArchive::Release::Suite=stable \
    -o APT::FTPArchive::Release::Codename=stable -o APT::FTPArchive::Release::Architectures=all -o APT::FTPArchive::Release::Components=main \
    -o "APT::FTPArchive::Release::Description=Sentinel, detector de intrusiones para Linux" release dists/stable > dists/stable/Release )
gpg --batch --yes "${FIRMAR[@]}" --armor --detach-sign -o "$OUT/dists/stable/Release.gpg" "$OUT/dists/stable/Release"
gpg --batch --yes "${FIRMAR[@]}" --clearsign -o "$OUT/dists/stable/InRelease" "$OUT/dists/stable/Release"
gpg --armor --export "${HUELLAS[@]}" > "$OUT/sentinel-archive-keyring.asc"
gpg --export "${HUELLAS[@]}" > "$OUT/sentinel-archive-keyring.gpg"
LISTA=""
for h in "${HUELLAS[@]}"; do
  LISTA="$LISTA  $(gpg --with-colons --fingerprint "$h" | awk -F: '/^fpr:/ {print $10; exit}')"$'\n'
done
cat > "$OUT/LEEME.txt" <<EOT
Repositorio APT de Sentinel (firmado). Para instalar en Debian/Ubuntu:

  sudo install -d -m 0755 /etc/apt/keyrings
  curl -fsSL $URL/sentinel-archive-keyring.gpg | sudo tee /etc/apt/keyrings/sentinel-archive-keyring.gpg >/dev/null
  echo "deb [signed-by=/etc/apt/keyrings/sentinel-archive-keyring.gpg] $URL stable main" | sudo tee /etc/apt/sources.list.d/sentinel.list
  sudo apt update && sudo apt install sentinel

Huellas de las claves de firma:
$LISTA
EOT
echo "Repositorio listo en $OUT (firmado con ${#HUELLAS[@]} clave(s))"; echo "Publícalo en: $URL"
