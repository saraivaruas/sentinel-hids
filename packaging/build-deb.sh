#!/usr/bin/env bash
# Construye dist/sentinel_<versión>_all.deb. El paquete declara sus dependencias: «apt install ./sentinel_*.deb» las baja e instala solas.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")/.." && pwd)"
VER="$(python3 -c "import sys;sys.path.insert(0,'$AQUI');from sentinel import core;print(core.VERSION)")"
OUT="${SENTINEL_DIST:-$AQUI/dist}"; T="$(mktemp -d)"; P="$T/pkg"
trap 'rm -rf "$T"' EXIT
mkdir -p "$OUT" "$P/DEBIAN" "$P/opt/sentinel" "$P/usr/bin" "$P/lib/systemd/system" "$P/usr/share/applications" "$P/usr/share/icons/hicolor/scalable/apps" "$P/etc/sentinel" "$P/etc/logrotate.d" "$P/usr/share/doc/sentinel" "$P/usr/share/polkit-1/actions"

cp -a "$AQUI/sentinel" "$AQUI/bin" "$AQUI/yara" "$AQUI/README.md" "$P/opt/sentinel/"
find "$P/opt/sentinel" -name __pycache__ -prune -exec rm -rf {} +
printf 'deb\n' > "$P/opt/sentinel/origen"       # de qué forma se instaló (lo lee «sentinel status» y la actualización)
ln -s /opt/sentinel/bin/sentinel "$P/usr/bin/sentinel"
# Sin la clave pública, el .deb borraría la del equipo y dejaría las actualizaciones sin firma: no se construye sin ella (salvo SENTINEL_SIN_CLAVE=1, para pruebas)
if [ -f "$AQUI/packaging/release-key.asc" ]; then cp "$AQUI/packaging/release-key.asc" "$P/opt/sentinel/release-key.asc"
elif [ -z "${SENTINEL_SIN_CLAVE:-}" ]; then
  echo "Falta packaging/release-key.asc (la clave pública de las publicaciones, que va en git): no se construye el .deb. Para uno de prueba sin ella: SENTINEL_SIN_CLAVE=1" >&2; exit 1
fi
# Llavero de APT (formato binario, con todas las claves de release-key.asc): el postinst lo copia a /etc/apt/keyrings si ya había uno de Sentinel,
# así quien usa el repositorio APT recibe las claves nuevas con una actualización normal, sin repetir las instrucciones de apt/LEEME.txt
if [ -f "$P/opt/sentinel/release-key.asc" ]; then
  mkdir -p "$P/usr/share/keyrings"
  python3 -I -c "import sys; sys.path.insert(0, sys.argv[1]); from sentinel import openpgp; sys.stdout.buffer.write(openpgp.desarmar(open(sys.argv[2], 'rb').read()))" \
    "$AQUI" "$P/opt/sentinel/release-key.asc" > "$P/usr/share/keyrings/sentinel-archive-keyring.gpg"
  [ -s "$P/usr/share/keyrings/sentinel-archive-keyring.gpg" ] || { echo "No se pudo armar el llavero de APT a partir de release-key.asc" >&2; exit 1; }
fi
cp "$AQUI/packaging/polkit/org.sentinel.policy" "$P/usr/share/polkit-1/actions/org.sentinel.policy"
cp "$AQUI"/systemd/*.service "$AQUI"/systemd/*.timer "$P/lib/systemd/system/"
install -m 644 "$AQUI/desktop/sentinel.desktop" "$P/usr/share/applications/sentinel.desktop"
mkdir -p "$P/etc/xdg/autostart"; install -m 644 "$AQUI/desktop/sentinel-tray.desktop" "$P/etc/xdg/autostart/sentinel-tray.desktop"
mkdir -p "$P/usr/share/metainfo"; install -m 644 "$AQUI/packaging/appstream/io.github.saraivaruas.sentinel.metainfo.xml" "$P/usr/share/metainfo/"
install -m 644 "$AQUI/sentinel/ui/icon.svg" "$P/usr/share/icons/hicolor/scalable/apps/sentinel.svg"
# La configuración NO va en el paquete como «conffile»: Sentinel la edita él mismo (allow, config, smtp) y dpkg la pisaba al actualizar.
# Se instala un ejemplo y el postinst crea /etc/sentinel/sentinel.conf solo si no existe.
mkdir -p "$P/usr/share/sentinel"
sed 's/^desktop_user = .*/desktop_user =/' "$AQUI/etc/sentinel.conf.example" > "$P/usr/share/sentinel/sentinel.conf.example"
cat > "$P/etc/logrotate.d/sentinel" <<'EOF'
/var/log/sentinel/events.jsonl {
    weekly
    maxsize 50M
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
/var/log/sentinel/decoy/honeypot.jsonl {
    su sentinel sentinel
    weekly
    maxsize 50M
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
EOF
cp "$AQUI/README.md" "$P/usr/share/doc/sentinel/README.md"
cp "$AQUI/LICENSE" "$P/usr/share/doc/sentinel/copyright"
install -m 755 "$AQUI/packaging/debian/postinst" "$AQUI/packaging/debian/prerm" "$AQUI/packaging/debian/postrm" "$P/DEBIAN/"
find "$P" -type d -exec chmod 755 {} +; find "$P" -type f ! -path "*/DEBIAN/*" ! -perm -u+x -exec chmod 644 {} +; find "$P/opt/sentinel" -type f -exec chmod go-w,a+r {} +; chmod 755 "$P/opt/sentinel/bin/sentinel"
# Manifiesto: la huella de cada archivo del paquete (con los modos ya finales). Al actualizar, «sentinel baseline paquete» acepta como nuevo solo lo que coincide con él
python3 -I -c "import sys; sys.path.insert(0, sys.argv[1]); from sentinel import manifiesto; manifiesto.escribir(manifiesto.armar(sys.argv[2], sys.argv[3]), sys.argv[4])" \
  "$AQUI" "$P" "$VER" "$P/usr/share/sentinel/paquete.json"
chmod 644 "$P/usr/share/sentinel/paquete.json"
SIZE=$(du -sk "$P" | cut -f1)
cat > "$P/DEBIAN/control" <<EOF
Package: sentinel
Version: $VER
Section: admin
Priority: optional
Architecture: all
Installed-Size: $SIZE
Maintainer: Jorge Luis Saraiva Ruas <28052181+saraivaruas@users.noreply.github.com>
Depends: python3 (>= 3.8), systemd, procps, iproute2, util-linux, coreutils
Recommends: inotify-tools, libnotify-bin, python3-gi, gir1.2-gtk-3.0, gir1.2-ayatanaappindicator3-0.1, policykit-1 | polkitd, logrotate, ufw | firewalld | iptables
Suggests: clamav, yara, crowdsec, crowdsec-firewall-bouncer-iptables, lynis, mailutils
Description: Sentinel: detector de intrusiones y cambios para Linux
 Vigila la integridad de archivos críticos, detecta puertas traseras web,
 fuerza bruta, escaneos de puertos y procesos sospechosos, tiene puertos
 señuelo y un panel gráfico local. Bloquea atacantes de forma temporal con
 CrowdSec, firewalld, ufw o iptables. Sin dependencias de Python externas.
EOF
fakeroot dpkg-deb --build --root-owner-group "$P" "$OUT/sentinel_${VER}_all.deb" >/dev/null
echo "$OUT/sentinel_${VER}_all.deb"
