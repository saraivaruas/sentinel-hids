# Publicar Sentinel (lo que hace cada tienda y qué haces tú)

Todo lo técnico está listo y se prueba solo en cada cambio (`.github/workflows/paquetes.yml`). Lo que sigue necesita **tus cuentas y tu firma**; yo no las creo ni las uso.

## 1. Publicar una versión y el repositorio APT (firmado en TU equipo)
**Las claves de Linux nunca viven en GitHub**: ni en secretos ni en la CI. Las dos firmas (la de `SHA256SUMS` y la del repositorio APT) se hacen en tu equipo, con tu llavero.

**Excepción, solo para el instalador de Mac:** Apple exige firmar y notarizar con sus certificados desde un Mac, y GitHub es el único Mac disponible. Por eso los certificados «Developer ID» y la llave de notarización viven como secretos del entorno protegido `firma-mac` (solo la rama `main` y con tu aprobación cada vez). Los originales están en tu equipo: certificados y solicitudes en `~/Documentos/sentinel-certificados/` y las claves privadas en `~/.sentinel-firma/` (cópialas fuera del equipo).

### El `.pkg` de Mac (firmado y notarizado)
El guion de publicación (`dist/publicar-X.Y.Z.sh`) lo hace al final: lanza `gh workflow run mac-firma.yml --ref main` y espera tu aprobación en GitHub («Review deployments» → marca `firma-mac` → «Approve and deploy»). El trabajo arma el `.pkg`, lo firma, lo envía a Apple, lo instala para probarlo y lo deja como archivo de la ejecución; el guion lo descarga y lo agrega a la publicación (unos 20 minutos). La CI nunca escribe en las publicaciones: lo sube tu equipo. El `.pkg` no está en `SHA256SUMS` (esa firma es tuya, de Linux): su garantía es la notarización de Apple, que macOS comprueba solo al abrirlo.

## 2. Snap Store (confinamiento *classic*)
1. Cuenta en https://snapcraft.io y `snapcraft register sentinel-hids` (si el nombre está tomado, cambia `name:` en `snap/snapcraft.yaml`).
2. Descarga el `.snap` del trabajo `snap` de la CI (artefacto) o compila con `snapcraft`.
3. `snapcraft upload --release=candidate sentinel-hids_*.snap`.
4. **Pide el confinamiento classic** en https://forum.snapcraft.io (categoría *store-requests*): explica que Sentinel necesita leer registros y archivos del sistema y, con permiso, cambiar el cortafuegos. Un revisor humano lo aprueba; hasta entonces no se puede publicar en `stable`.

## 3. Flathub (solo el panel, lectura)
El motor necesita ser root, algo que Flatpak no permite; por eso Flathub llevaría **solo el panel** que muestra el estado del motor instalado por APT o Snap.
1. Sigue https://docs.flathub.org/docs/for-app-authors/submission con `packaging/flatpak/io.github.saraivaruas.sentinel.yml` (abre un PR a `flathub/flathub`).
2. Prepárate para explicar `--share=network` (el panel es un servidor local) y los permisos de solo lectura a `/var/lib/sentinel`, `/var/log/sentinel` y `/etc`.
