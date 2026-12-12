# Publicar Sentinel (lo que hace cada tienda y qué haces tú)

Todo lo técnico está listo y se prueba solo en cada cambio (`.github/workflows/paquetes.yml`). Lo que sigue necesita **tus cuentas y tu firma**; yo no las creo ni las uso.

## 1. Publicar una versión y el repositorio APT (firmado en TU equipo)
**Las claves de Linux nunca viven en GitHub**: ni en secretos ni en la CI. Las dos firmas (la de `SHA256SUMS` y la del repositorio APT) se hacen en tu equipo, con tu llavero.

**Excepción, solo para el instalador de Mac:** Apple exige firmar y notarizar con sus certificados desde un Mac, y GitHub es el único Mac disponible. Por eso los certificados «Developer ID» y la llave de notarización viven como secretos del entorno protegido `firma-mac` (solo la rama `main` y con tu aprobación cada vez). Los originales están en tu equipo: certificados y solicitudes en `~/Documentos/sentinel-certificados/` y las claves privadas en `~/.sentinel-firma/` (cópialas fuera del equipo).

### El `.pkg` de Mac (firmado y notarizado)
Después de publicar la versión (paso anterior) lanza el trabajo de firma con la etiqueta de esa versión:

```bash
gh workflow run mac-firma.yml --ref main -f tag=v2.12.10
```

Entra a la ejecución en GitHub → «Review deployments» → marca `firma-mac` → «Approve and deploy». El trabajo arma el `.pkg` desde ese código, lo firma, lo envía a Apple, lo instala para probarlo y lo agrega a la publicación (tarda unos 20 minutos). Sin `-f tag=…` solo deja el `.pkg` como archivo descargable de la ejecución. El `.pkg` no está en `SHA256SUMS` (esa firma es tuya, de Linux): su garantía es la notarización de Apple, que macOS comprueba solo al abrirlo.

Una sola vez:
1. Crea la clave de firma: `./tools/crear-clave-de-publicacion.sh "Tu Nombre" tu@correo` (tú eliges la frase secreta). Añade la clave pública a `packaging/release-key.asc` **sin borrar las que ya estén**; haz commit de ese archivo (es público y va en git).
2. Guarda una copia de la clave privada y el certificado de revocación **fuera del equipo** (el script te explica cómo con `gpg`; no lo hace por ti).
3. En GitHub → Settings → Pages elige la rama `gh-pages`.

En cada versión:
1. Sube la versión en `sentinel/core.py`, haz commit y deja el árbol limpio (`make-release.sh` arma todo desde `HEAD`).
2. Construye y firma en local: `SENTINEL_SIGN_KEY=<huella> ./packaging/make-release.sh`. Deja en `dist/` el `.deb`, el tarball, `SHA256SUMS` y `SHA256SUMS.asc` (firma desprendida de `SHA256SUMS`).
3. Crea la Release en GitHub y sube a ella esos cuatro archivos.
4. Publica el repositorio APT: `./tools/publicar-apt.sh <huella> [<otra-huella> ...]`. Arma el repositorio con el **mismo** `.deb` de la versión (`dist/sentinel_<versión>_all.deb`, no con los demás de `dist/`), lo firma con las claves que le des y deja el commit en la rama local `gh-pages` (con tu nombre y correo de git). Sin `--subir` no sube nada y te dice cómo; con `--subir` hace el `git push`.
   - Prueba local sin publicar: `./tools/crear-repo-apt.sh --salida /tmp/repo <huella>`.
5. Tus usuarios instalan con las 4 líneas de `LEEME.txt` (carpeta `apt/`). Desde ahí el Centro de Software lo muestra gracias a `packaging/appstream/…metainfo.xml`.
   - Si quieres estar en los repositorios oficiales de Debian/Ubuntu, el camino es un paquete fuente enviado a Debian (mentors.debian.net); el .deb actual es la base.

### Cambio de clave (por qué y cómo)
Hay que cambiar de clave porque la actual estuvo guardada en GitHub como secreto (`APT_GPG_PRIVATE_KEY`, `APT_GPG_PASSPHRASE`): quien tuviera acceso a la cuenta pudo leerla. Se hace en dos tiempos para no dejar fuera a nadie:

1. **Crea la clave nueva** con `./tools/crear-clave-de-publicacion.sh "Tu Nombre" tu@correo`. Añade su parte pública a `packaging/release-key.asc` y conserva la vieja. Guarda las copias fuera del equipo. **La clave nueva debe venir certificada (firmada) por una clave vigente que los equipos ya tengan**: el script lo hace solo con las claves vigentes cuya clave privada esté en tu llavero (gpg te pedirá la frase de la vieja). Si no puede, se detiene con error y no toca `release-key.asc`; el script te explica cómo certificarla a mano.
2. **Haz commit** de `packaging/release-key.asc` (ya con las dos claves públicas).
3. **Publica la 2.12.6 firmada solo con la clave vieja**: `SENTINEL_SIGN_KEY=E46805D3F897C5C5F09D4CD879D4AF9784AD0C94 ./packaging/make-release.sh`. El repositorio APT sí se firma con las dos: `./tools/publicar-apt.sh E46805D3F897C5C5F09D4CD879D4AF9784AD0C94 <huella-nueva> --subir`.
4. **Borra los secretos** `APT_GPG_PRIVATE_KEY` y `APT_GPG_PASSPHRASE` en GitHub (Settings → Secrets and variables → Actions). Con eso GitHub deja de guardar ninguna clave privada.
5. **Desde la versión siguiente, firma con la nueva** (`SENTINEL_SIGN_KEY=<huella-nueva>`; si quieres, con las dos mientras haga falta).
6. **Más adelante**, cuando los equipos ya tengan la 2.12.6 o posterior, quita la clave vieja de `packaging/release-key.asc` y **revócala** (`gpg --gen-revoke` o el certificado que guardaste; publica la revocación).

**Por qué la 2.12.6 va firmada solo con la vieja.** Los equipos que hoy tienen la 2.12.5 comprueban la firma con `gpg` y exigen que `gpg` termine sin ningún error. Si el `.asc` trae una segunda firma de una clave que esos equipos todavía no conocen, `gpg` la marca como «clave desconocida» y termina con error, aunque la otra firma sea buena: la actualización se rechazaría. Esos equipos aún no tienen la clave nueva (la reciben justamente con la 2.12.6, que trae el `release-key.asc` con las dos), así que a ellos hay que darles una publicación con una sola firma, la que ya conocen. Desde la 2.12.6 el verificador acepta varias firmas (basta una buena de una clave que tenga), y por eso a partir de la siguiente versión ya se puede firmar con la nueva, o con las dos.

**Por qué hay que certificar.** Desde la versión que trae este cambio, cuando un equipo se actualiza **rechaza** una clave nueva del paquete que no venga certificada por una clave vigente que ese equipo ya tenía. Así la confianza en la clave nueva queda escrita en el propio archivo (cualquiera puede comprobar qué clave la avaló) y no se puede publicar por error una clave que los equipos no conocen. Ojo: esto no protege si alguien roba una clave vigente, porque con ella podría certificar la suya; ante un robo, lo que sirve es retirar esa clave del archivo y revocarla. (Renovar la caducidad de una clave que el equipo ya tiene sí se acepta sin más: ver la sección siguiente.) `make-release.sh` comprueba lo mismo antes de armar la publicación y se detiene si la clave nueva no está certificada.

El repositorio APT es distinto: `apt` acepta si **al menos una** de las firmas es de una clave de su llavero, así que ahí desde ya se firma con las dos. Además, el `.deb` trae el llavero (`/usr/share/keyrings/sentinel-archive-keyring.gpg`) y, al instalarse, reemplaza la copia que quien usa APT puso en `/etc/apt/keyrings/`: así, cuando retires la clave vieja, esos usuarios ya tendrán la nueva.

### Renovar la clave antes de que caduque
Las claves de publicación caducan, y **un equipo solo se actualiza solo mientras tenga alguna clave vigente**. Las que trae hoy `packaging/release-key.asc` caducan:
- `E46805D3F897C5C5F09D4CD879D4AF9784AD0C94`: **2029-11-13**.
- `F25C02CD5C56C98D345D6BB9411C54B7B3EA279E`: **2029-12-04**.

Qué hacer, bastante antes (**al menos 6 meses antes** de la primera fecha):
1. Renueva la caducidad **sin cambiar de clave**: `./tools/renovar-clave.sh <huella> [duración]` (por defecto 3 años; hazlo con cada clave que quieras seguir usando). Pide tu frase secreta, alarga la caducidad y reemplaza en `packaging/release-key.asc` solo el bloque de esa clave.
2. Haz commit de `packaging/release-key.asc`.
3. **Publica una versión nueva** (la guía de arriba) para que los equipos reciban la fecha nueva: la clave renovada llega a cada equipo dentro de esa publicación, que todavía va firmada con la clave vigente.
4. **Los equipos que no actualicen antes de la fecha vieja se quedan sin poder actualizarse** y hay que reinstalarlos a mano desde la última versión publicada.

Para que no te pase por sorpresa, cada equipo avisa **180 días antes** de que caduque la clave que más dura (en `sentinel doctor` y, en Linux, como alerta de la actualización automática, como mucho una vez al mes; con menos de 30 días el aviso es de gravedad alta). Eso es el último recurso: lo normal es renovar mucho antes.

## 2. Snap Store (confinamiento *classic*)
1. Cuenta en https://snapcraft.io y `snapcraft register sentinel-hids` (si el nombre está tomado, cambia `name:` en `snap/snapcraft.yaml`).
2. Descarga el `.snap` del trabajo `snap` de la CI (artefacto) o compila con `snapcraft`.
3. `snapcraft upload --release=candidate sentinel-hids_*.snap`.
4. **Pide el confinamiento classic** en https://forum.snapcraft.io (categoría *store-requests*): explica que Sentinel necesita leer registros y archivos del sistema y, con permiso, cambiar el cortafuegos. Un revisor humano lo aprueba; hasta entonces no se puede publicar en `stable`.

## 3. Flathub (solo el panel, lectura)
El motor necesita ser root, algo que Flatpak no permite; por eso Flathub llevaría **solo el panel** que muestra el estado del motor instalado por APT o Snap.
1. Sigue https://docs.flathub.org/docs/for-app-authors/submission con `packaging/flatpak/io.github.saraivaruas.sentinel.yml` (abre un PR a `flathub/flathub`).
2. Prepárate para explicar `--share=network` (el panel es un servidor local) y los permisos de solo lectura a `/var/lib/sentinel`, `/var/log/sentinel` y `/etc`.
