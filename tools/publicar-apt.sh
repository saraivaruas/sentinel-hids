#!/usr/bin/env bash
# Publica el repositorio APT de Sentinel (rama gh-pages, carpeta apt/) FIRMADO EN TU EQUIPO: ninguna clave privada vive en GitHub.
# Uso:  ./tools/publicar-apt.sh [--version X.Y.Z] [--origen <remoto>] [--subir] <huella-GPG> [<otra-huella> ...]
#   - Arma el repositorio con el MISMO .deb de la versión que publicas (dist/sentinel_<versión>_all.deb, el de packaging/make-release.sh), no con todos los
#     de dist/: así hay un solo .deb por versión y el de APT es idéntico al de la Release.
#   - Lo firma con las huellas indicadas (varias, mientras dura un cambio de clave: apt acepta si al menos una firma es de una clave de su llavero).
#   - Deja el commit hecho en la rama local gh-pages (con tu identidad de git: user.name y user.email). Sin --subir NO sube nada y te dice cómo.
# La versión por defecto es la de sentinel/core.py. El remoto por defecto es «origin». Se usa una carpeta de trabajo temporal: tu copia no cambia de rama.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"; cd "$AQUI"
VER=""; ORIGEN="origin"; SUBIR=0; HUELLAS=()
uso() { echo "Uso: $0 [--version X.Y.Z] [--origen <remoto>] [--subir] <huella-GPG> [<otra-huella> ...]" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || uso; VER="$2"; shift 2;;
    --origen) [ $# -ge 2 ] || uso; ORIGEN="$2"; shift 2;;
    --subir) SUBIR=1; shift;;
    -h|--help) uso;;
    -*) echo "Opción desconocida: $1" >&2; uso;;
    *) HUELLAS+=("$1"); shift;;
  esac
done
[ "${#HUELLAS[@]}" -ge 1 ] || uso
[ -n "$VER" ] || VER="$(python3 -c "import sys;sys.path.insert(0,'$AQUI');from sentinel import core;print(core.VERSION)")"
DEB="${SENTINEL_DIST:-$AQUI/dist}/sentinel_${VER}_all.deb"
[ -f "$DEB" ] || { echo "No existe $DEB: ejecuta antes packaging/make-release.sh (es el mismo .deb que va en la Release)." >&2; exit 1; }
# la identidad es la que tengas configurada en git; aquí nunca se escribe una fija
NOMBRE="$(git config user.name || true)"; CORREO="$(git config user.email || true)"
[ -n "$NOMBRE" ] && [ -n "$CORREO" ] || { echo "Configura tu identidad de git antes (git config user.name y git config user.email): el commit de gh-pages irá a tu nombre." >&2; exit 1; }

T="$(mktemp -d)"; TRABAJO="$T/gh-pages"
limpiar() { git worktree remove --force "$TRABAJO" >/dev/null 2>&1 || true; git worktree prune >/dev/null 2>&1 || true; rm -rf "$T"; }
trap limpiar EXIT

echo "== 1/3 Armando y firmando el repositorio con el .deb de la versión $VER"
"$AQUI/tools/crear-repo-apt.sh" --salida "$T/apt" --deb "$DEB" "${HUELLAS[@]}"
if command -v gpgv >/dev/null; then
  gpgv --keyring "$T/apt/sentinel-archive-keyring.gpg" "$T/apt/dists/stable/InRelease" >/dev/null 2>&1 || { echo "El InRelease recién firmado no verifica con el llavero exportado: no se publica." >&2; exit 1; }
  echo "   InRelease verificado con el llavero exportado."
fi

echo "== 2/3 Preparando la rama gh-pages en una carpeta temporal"
# ¿Existe gh-pages en el remoto? «ls-remote --exit-code» termina con 2 si la rama no está; cualquier otro error es de red o de acceso, y entonces no se
# sigue: armar la rama desde cero solo acabaría en una subida rechazada y una rama local que estorba la próxima vez.
if git ls-remote --exit-code --heads "$ORIGEN" gh-pages >/dev/null 2>&1; then REMOTA=1
else
  rc=$?
  if [ "$rc" = 2 ]; then REMOTA=0
  else echo "No pude consultar $ORIGEN (¿sin conexión o sin acceso?): no se publicó nada. Revisa la conexión y vuelve a intentarlo." >&2; exit 1; fi
fi
if [ "$REMOTA" = 1 ]; then
  git fetch --quiet "$ORIGEN" gh-pages
  REMOTO="$(git rev-parse FETCH_HEAD)"
  if git rev-parse --verify --quiet refs/heads/gh-pages >/dev/null && ! git merge-base --is-ancestor refs/heads/gh-pages "$REMOTO"; then
    echo "La rama local gh-pages tiene commits que no están en $ORIGEN (¿una publicación anterior sin --subir?). Súbelos (git push $ORIGEN gh-pages) o bórrala (git branch -D gh-pages) y vuelve a intentarlo." >&2; exit 1
  fi
  git worktree add --quiet -B gh-pages "$TRABAJO" "$REMOTO"
else
  git worktree add --quiet --detach "$TRABAJO"
  git -C "$TRABAJO" checkout --quiet --orphan gh-pages
fi
# la rama solo contiene el repositorio APT y .nojekyll (GitHub Pages sin Jekyll): se reemplaza todo lo demás
find "$TRABAJO" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
cp -a "$T/apt" "$TRABAJO/apt"; touch "$TRABAJO/.nojekyll"
git -C "$TRABAJO" add -A
if git -C "$TRABAJO" diff --cached --quiet && [ "$REMOTA" = 1 ]; then echo "gh-pages ya tiene exactamente este repositorio: no hay nada que publicar."; exit 0; fi
git -C "$TRABAJO" commit --quiet -m "Repositorio APT $VER"
echo "   Commit hecho en la rama local gh-pages: $(git -C "$TRABAJO" log --oneline -1)"

echo "== 3/3 Subida"
if [ "$SUBIR" = 1 ]; then
  git push "$ORIGEN" gh-pages
  echo "Publicado en $ORIGEN (rama gh-pages)."
else
  echo "No se subió nada (falta --subir). Para publicarlo:  git push $ORIGEN gh-pages"
fi
