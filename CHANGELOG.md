# Historial de cambios

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el versionado [SemVer](https://semver.org/lang/es/).

## [Sin publicar]

## [2.12.11] - 2026-12-31

### Documentación
- README: invitación a colaborar, con enlaces a los issues para una primera contribución y a los que piden ayuda.
- README: explica que, con `[ban] protect_private = no`, la red local y Tailscale se bloquean igual que cualquier IP, y qué sigue sin bloquearse siempre pase lo que pase.

### Agregado
- **Excepción fija: este equipo y su puerta de enlace nunca se bloquean.** Antes, desactivar `protect_private` dejaba sin ninguna protección contra bloquearse a sí mismo por error. Ahora, sin importar la configuración, la IP con la que este equipo sale a internet y la de su router nunca se bloquean (se recalculan solas cada 5 minutos, porque la identidad de este equipo rota).
- **Detección del escaneo lento de puertos.** El escaneo de puertos solo se notaba con 12 puertos distintos en 60 segundos; quien probaba un puerto nuevo cada tanto, a propósito, para quedar bajo ese umbral, no se detectaba nunca. Ahora un segundo contador, con ventana de 24 horas y 20 puertos (`[auth] scan_ports_lento` / `scan_horas_lento`), lo nota y lo bloquea igual.

### Cambiado
- **Trazabilidad completa de quién toca los puertos o los señuelos.** La red local, Tailscale y las demás redes protegidas (`protect_private`) ahora quedan en el expediente del atacante con su historial, aunque Sentinel nunca las bloquee; antes solo avisaban, sin dejar registro. Este mismo equipo (`127.0.0.1`) nunca abre expediente. Para volver al comportamiento anterior: `[allow] expediente_red_local = no`.

### Corregido
- **`rsync -e ssh` ya no se avisa como shell reversa.** La regla de netcat (`nc … -e`) coincidía con el final de «rsync»; ahora exige que `nc` o `ncat` sea una palabra completa.

## [2.12.10] - 2026-12-12

### Agregado
- **Firma y notarización del instalador de Mac.** El trabajo `mac-firma` de GitHub arma el `.pkg`, firma cada programa que lleva dentro y el paquete con los certificados «Developer ID», lo notariza con Apple, lo instala para comprobarlo y lo deja como archivo descargable. Se lanza a mano y pide aprobación. Primera ejecución el 2026-12-09: Apple aceptó el paquete de la 2.12.9 y quedó instalado y funcionando en el Mac de prueba.

### Cambiado
- La CI de macOS corta una prueba que se cuelgue a los 45 minutos, en vez de dejar la ejecución detenida horas.

### Corregido
- **Mac con procesador de Apple: la aplicación «Sentinel» abre.** Se lanzaba en modo Intel (Rosetta) y el Python de las herramientas de Apple no carga así. Ahora se declara y se fuerza el modo nativo (`arm64`).
- **Mac: el PIN ya no se ve al escribirlo aunque la salida se copie con `tee`.** Se lee directo del terminal con el eco ya apagado cuando aparece el aviso; si no hay terminal, se usa una ventana. Nunca se muestra.
- **Tras actualizar no vuelven a avisar como «alta» lo propio de Sentinel.** Al poner, cambiar o quitar el PIN, y al actualizar en Mac, el archivo del PIN y las tareas de launchd propias ya retiradas se aceptan en la referencia de integridad. Un cambio tuyo ajeno a Sentinel (por ejemplo un ajuste de SSH) sigue avisando una vez, hasta que lo marques como normal. Se usa la ruta con que la referencia ya conoce el archivo, porque en macOS `/etc` y `/var` son enlaces a `/private`.
- **Una auditoría desde el propio equipo ya no dispara alarma.** Si un programa de este mismo equipo (por ejemplo `nmap -F 127.0.0.1` de una auditoría programada) se conecta a un puerto señuelo, Sentinel lo anota como aviso informativo, sin expediente ni intento de bloqueo. Antes quedaba como aviso alto cada vez y dejaba el estado en «requiere atención». Las conexiones desde la red local u otras direcciones siguen avisando como antes.
- **Menos ruido del modo aprendizaje y del modo trabajo.** Los avisos «se aceptaron N puertos como normales» salían hasta cada 10 minutos; ahora sale uno por hora con el total acumulado.

## [2.12.9] - 2026-12-09

### Cambiado
- **El panel es más sencillo.** El inicio muestra si el equipo está protegido y cuatro acciones: revisar ahora, ver quién puede entrar, actualizar y modo trabajo. Las cifras y gráficos aparecen con «Ver detalles». El menú deja a la vista lo de todos los días («Resumen» pasa a llamarse «Inicio» y «Eventos», «Avisos») y guarda el resto en «Avanzado». El color principal pasa a verde.

### Agregado
- `sentinel doctor` revisa quién puede escribir en el programa: `/opt/sentinel`, todo lo que tiene dentro y cada carpeta de arriba hasta `/`. Avisa de lo que no es de root, de lo que tiene escritura para el grupo o para otros y de los permisos extendidos (ACL), que en Linux se ven con `getfacl` y en macOS con `ls -le`. En macOS una ACL que deja escribir a otros cuenta como fallo aunque los permisos digan 755, porque allí no se ve en los permisos normales; las que solo niegan, que Apple pone en carpetas del sistema, no cuentan. Las carpetas de arriba importan aunque el programa esté bien: si `/opt` es escribible por todos, como en las máquinas de GitHub, cualquiera puede renombrar `/opt/sentinel` y poner otro programa en su lugar. La auditoría (`sentinel audit` y el informe periódico) revisa lo mismo.
- `sudo sentinel doctor --reparar` deja solo de root la carpeta del programa, como lo hace el paquete .deb al instalarse: borra las cachés de Python, deja todo de root sin escritura para el grupo ni para otros y quita las ACL (con `setfacl` en Linux y `chmod -N` en macOS). Recorre la carpeta sin seguir enlaces, así que cambiarla por otra cosa a mitad de camino no lo desvía. Las carpetas de arriba no las cambia, porque pueden ser de otros programas: dice con qué comando arreglarlas. En la referencia de integridad solo acepta lo que no cambió de contenido: si alguien aprovechó los permisos para cambiar el código, Sentinel lo sigue avisando.
- `sentinel doctor` también avisa de los enlaces de dentro de `/opt/sentinel` que llevan fuera del programa, como una caché de Python que apunta a la carpeta de un usuario: quien escribe allí puede cambiar lo que ejecuta root, aunque el programa sea solo de root. Cuenta igual un enlace que pasa por fuera y vuelve al programa, y uno roto que apunta fuera, porque quien pueda crear lo que falta decide qué hay allí. Los enlaces que quedan dentro, como los del Python propio de macOS (`bin/python3` → `python3.12`), no avisan. `sudo sentinel doctor --reparar` no borra enlaces, así que este aviso no se repara solo: dice con qué comando mirarlo y que, si no lo pusiste tú, reinstales Sentinel. La auditoría revisa lo mismo.

### Pruebas
- **La prueba real de Mac cubre lo que faltaba:** un ataque desde una dirección de fuera termina en bloqueo sin intervención, el bloqueo se repone si pf lo olvida, macOS acepta la notificación que envía el servicio, una instalación que falla o se corta se puede repetir, y desinstalar dos veces o sin el programa funciona. La revisión de los guiones pasa sin avisos. Tiene 35 minutos de límite.

### Corregido
- **`thermald` ya no sale como un posible espía del teclado.** Es el control de temperatura de Ubuntu y lee la tapa y los botones de encendido. Como el resto de los programas del sistema de esa lista, solo se acepta si el archivo que corre es del administrador y nadie más puede cambiarlo.
- **Retirar el método antiguo de rotación ya no deja un servicio «fallido».** Si `macchanger.service` había fallado antes (por ejemplo, porque su adaptador de red no estaba), `sudo sentinel identidad retirar` borraba la unidad pero systemd la seguía listando en `systemctl --failed`. Ahora también limpia ese estado. En un equipo donde ya se retiró, se quita con `sudo systemctl reset-failed macchanger.service`.
- **Un `apt upgrade` ya no deja el equipo en «peligro» por sus archivos temporales.** Mientras actualiza un paquete, dpkg deja la configuración nueva como `archivo.dpkg-new` hasta configurarlo. Si era de `/etc/pam.d`, como en una actualización de gdm3, cada uno salía como alerta crítica. Ahora, con apt en marcha, una copia igual a su original en contenido, dueño y permisos se anota solo como información, y cuando dpkg la retira no se avisa. Un temporal con otro contenido, con otros permisos, sin original, sin actividad de apt, fuera de `/etc` o en `/etc/sentinel` conserva su gravedad; por eso una actualización que de verdad cambie esa configuración sigue avisando.
- **Los señuelos de Sentinel ya no salen como un escritorio remoto abierto.** El señuelo del puerto 5900 imita a VNC, y la consulta `accesos` de Claude lo contaba como «Escritorio remoto (VNC)» escuchando en todas las interfaces, así que parecía que alguien podía controlar el equipo. Ahora los puertos que abre el propio servicio de señuelos van aparte, en `senuelos_de_sentinel`. No se reconocen por el número sino por el servicio de systemd que los abre: un VNC de verdad en el 5900 sigue saliendo, igual que un puerto en el que además escuche otro programa o cuando no se puede comprobar.
- **En macOS, el instalador también quita los permisos extendidos (ACL) del programa.** Si `/opt` tenía una ACL que se hereda, `/opt/sentinel` la recibía al instalar o actualizar. En un Mac una ACL no se ve en los permisos normales, así que podía dejar escribir a otro usuario en el código que ejecuta root aunque todo dijera 755. Ahora `install-mac.sh` la quita con `chmod -R -N` antes de poner el programa en su lugar, como ya lo hacía el instalador de Linux. Si no puede, avisa y sigue, y `sentinel doctor` lo muestra.
- **En macOS, reinstalar o actualizar ya no hace desaparecer el icono de la barra de menú.** El instalador cerraba el icono y lo volvía a cargar enseguida, pero macOS todavía no había terminado de cerrarlo y rechazaba la carga. El icono no volvía hasta el próximo inicio de sesión. Ahora el instalador espera hasta 10 segundos a que se cierre y, si la carga igual falla, la intenta tres veces. Pasaba a veces en los Mac más lentos: la prueba de Mac de la CI lo encontró dos veces, en Mac con procesador Intel.
- **El desinstalador de macOS también detiene los servicios cuando el programa ya no está.** Si `/opt/sentinel` se había borrado a mano, quitaba los archivos de launchd pero los servicios seguían cargados hasta reiniciar.
- **En macOS, una instalación que falla a la mitad ya no deja el equipo sin vigilancia.** El instalador detiene la versión anterior antes de copiar la nueva; si después algo fallaba, Sentinel quedaba apagado hasta el próximo reinicio. Ahora lo vuelve a encender y pide repetir el instalador.

## [2.12.8] - 2026-12-05

Tercera parte del plan de corrección que salió de la revisión completa del 2026-12-05. Trae la fase C, instalación y actualización confiables, y la fase D, que lleva a la integración continua las pruebas de lo importante: actualizar desde la versión publicada, la firma real, la desinstalación y más sistemas. Está firmada con la misma clave que la 2.12.7. Se recomienda actualizar.

**Al actualizar:**
- Un equipo con la 2.12.6 o la 2.12.7 la acepta sin hacer nada, porque ya conoce la clave con que está firmada. Si usas el repositorio APT, tampoco tienes que hacer nada.
- Un equipo con la 2.12.5 o anterior que se actualiza solo, sin el repositorio APT, no conoce esa clave y no la instalará: reinstálalo una vez con el `.deb` o con el instalador del `.tar.gz`.
- Esta actualización todavía la hace el actualizador de la versión que tienes. Las mejoras del actualizador rigen desde la actualización siguiente: la prueba antes de instalar, la vuelta atrás si la versión nueva no arranca, la comprobación de una clave nueva y el uso de la misma forma de instalación.
- Si instalaste con el `.tar.gz` en Debian o Ubuntu, el actualizador de la 2.12.7 pone encima el paquete `.deb`. Después, `sentinel doctor` te dice si quedaron restos de la instalación anterior, y `sudo sentinel doctor --reparar` los quita.
- Si tenías los señuelos encendidos con puertos propios en `[honeypot]`, ejecuta una vez `sudo sentinel senuelos activar` para que se apliquen. Hasta ahora el servicio usaba siempre los de fábrica.
- En macOS se actualiza con el botón «Actualizar» del panel o con `sudo sentinel update --instalar`.

### Agregado
- En macOS, la CI corre las pruebas también con el Python que va dentro del instalador .pkg, que es con el que funciona Sentinel en un Mac. Lo hace en Apple Silicon y en Intel, y antes de usarlo comprueba que su huella coincide con la anotada en `packaging/macos/python-runtime.txt`.
- La CI corre todas las pruebas también en Fedora, con el Python de la distribución. Como GitHub no tiene máquinas con Fedora, se usa un contenedor, y las pruebas corren con un usuario normal, igual que en Ubuntu.
- La CI prueba Sentinel también con Python 3.13 y 3.14, además de 3.8, 3.10 y 3.12.
- La CI prueba la actualización que hará un usuario real, en máquinas Ubuntu 22.04 y 24.04 con systemd. Baja la última versión publicada, verifica su firma y sus huellas, y la instala con su .deb o con el `install.sh` de su .tar.gz. Después instala encima el .deb nuevo como lo hace el actualizador y comprueba: que el monitor arranca con la versión nueva, que los señuelos y los temporizadores siguen igual, la clave de firma y el llavero de APT, que la configuración del usuario y los bloqueos se conservan, que no quedan copias viejas de los servicios, que en `/opt/sentinel` solo puede escribir root y que la revisión de integridad no avisa de los archivos de Sentinel. Si la versión del código todavía es la misma que la publicada, la CI construye el paquete como `<versión>.1` para que sea de verdad una actualización.
- La prueba del paquete .deb en la CI comprueba también la despedida, con el paquete de verdad en Debian 12, Ubuntu 22.04 y 24.04. Antes de quitarlo pone un bloqueo, un cambio que hay que poder deshacer y un ícono de bandeja falso. Al quitarlo comprueba que las copias quedaron en `/var/backups/sentinel-cambios-*`, que el bloqueo ya no figura y que no queda ningún ícono de bandeja abierto. Al purgarlo comprueba que esas copias siguen ahí. Sin un cortafuegos en el contenedor el bloqueo solo se simula, y la prueba lo dice.
- La CI comprueba la firma de verdad de la última publicación: un trabajo nuevo baja su `SHA256SUMS` y `SHA256SUMS.asc` y los verifica con `gpg` y con el verificador propio de Sentinel, cada uno por separado, usando `packaging/release-key.asc`. Los dos tienen que aceptar la firma y rechazar el mismo archivo con un byte cambiado. Lo hace `tests/firma/verificar_publicada.py`, que también puede ejecutarse a mano sobre una carpeta.
- La sintaxis de todos los scripts de shell se comprueba con el bash 3.2 que trae macOS, en un trabajo nuevo de la CI que sí bloquea (las pruebas completas en macOS siguen siendo informativas). Una prueba rechaza lo que ese bash no entiende: arreglos asociativos, `mapfile`, `${x,,}`, `|&`, `[[ -v ]]`, etc.
- El snap también revisa cada 30 minutos que el monitor siga latiendo, con una tarea nueva `revision` (`scan --watchdog`, como el temporizador de Linux); antes nadie lo vigilaba en el snap. Sus tareas programadas llevan `start-timeout` (25 min la revisión y 15 min el informe) como respaldo del tope propio.
- Las revisiones programadas llevan un tope de tiempo propio: 20 minutos la revisión periódica (`scan --watchdog`), 20 minutos el informe (`report`) y 12 minutos el informe del equipo (`equipo --programado`). Si una se traba (un archivo especial, un disco lento o de red), avisa qué tarea fue y se cierra para que la siguiente pueda correr. En Linux el aviso sale antes de que systemd la corte en silencio (cada tope es menor que el de su unidad, y una prueba lo comprueba). En macOS, launchd no tiene tope y una tarea trabada no volvía a ejecutarse nunca. La actualización y el cambio de MAC/IP no llevan este tope: cortarlas a la mitad podría dejar la instalación o la red a medias.
- Al quitar el snap (`snap remove sentinel-hids`), un gancho `remove` hace lo mismo que los demás desinstaladores: quita los bloqueos de IP y guarda en `/var/backups/sentinel-cambios-*` las copias para deshacer los cambios. Si hay PIN, hay que demostrarlo antes con `sudo sentinel-hids pin verificar` (o escribirlo en la ventana que aparece si hay sesión de escritorio); si no, se guardan solo las copias y los bloqueos quedan puestos, con la opción nueva `sentinel despedida --solo-copias`, que no pide PIN porque no cambia la protección. El gancho nunca hace fallar la desinstalación, y la CI lo prueba quitando el snap de verdad.
- La integración continua prueba el instalador en Fedora, Rocky Linux 9 (sin EPEL), Arch, openSUSE Tumbleweed y Debian 12 sin el grupo `adm`: instala con `--si`, comprueba carpetas, permisos y que Sentinel responde, y lo vuelve a ejecutar sin terminal ni `--si`, como hace el actualizador de la 2.12.7, comprobando que no se llama al gestor de paquetes.
- `packaging/make-release.sh` no deja armar una publicación que los equipos rechazarían: antes de empezar compara `packaging/release-key.asc` con el de la publicación anterior y se detiene, explicando cómo arreglarlo, si trae una clave nueva sin certificar o ninguna vigente. Si la clave que más dura caduca en menos de un año, avisa que hay que renovarla.
- **La actualización solo acepta una clave de firma nueva si viene certificada por la que el equipo ya tiene:** antes de instalar, Sentinel compara las claves que trae el paquete con las instaladas. Una clave que el equipo no conoce debe venir firmada por una clave vigente del equipo; si no, no se instala nada y avisa con gravedad alta. Renovar la caducidad de una clave que ya tiene, o retirar una, sí se acepta. También se rechaza un paquete que no traiga las claves, o que no traiga ninguna vigente, porque después el equipo no podría comprobar más actualizaciones. Rige desde la actualización siguiente a la versión que lo traiga.
- Aviso antes de que caduque la clave de firma de las publicaciones: en Linux, la actualización automática avisa cuando la clave que más dura de este equipo caduca en menos de 180 días (de gravedad media, y alta con menos de 30), como mucho una vez cada 30 días, y vuelve a contar desde cero si la clave se renovó. Si ya caducaron todas, el aviso es alto y explica cómo reinstalar. La guía de publicación explica cómo renovar la clave a tiempo.
- Nuevo `tools/renovar-clave.sh <huella>`: alarga la caducidad de una clave de publicación sin cambiar de clave (3 años por defecto) y actualiza en `packaging/release-key.asc` solo el bloque de esa clave. Los equipos reciben la fecha nueva con la siguiente publicación y la aceptan sin más, porque es una clave que ya tienen.
- Nueva orden `sentinel baseline paquete`: tras actualizar con el .deb, acepta en la referencia de integridad solo lo que coincide con el manifiesto del paquete (tipo, dueño, modo y huella). También acepta lo que la instalación hace a propósito: activar sus servicios, retirar copias viejas y quitar los archivos que la versión nueva ya no trae. Nunca acepta nada de `/etc/sentinel`. Lo que no coincide se sigue vigilando y se lista con su motivo.
- El paquete .deb trae un manifiesto (`/usr/share/sentinel/paquete.json`) con la huella SHA-256, el modo y el tipo de cada archivo que instala. Es lo que permite que una actualización dé por bueno solo lo que trajo el paquete.
- `sudo sentinel doctor --reparar` (pide el PIN si hay uno) arregla lo que `sentinel doctor` marca como reparable: quita el enlace sobrante de `/usr/local/bin`, las copias viejas de los servicios que tapan las del paquete y las carpetas de una actualización que no terminó, y pone al día el llavero de APT. Anuncia cada acción y su resultado, vuelve a comprobar cada cosa justo antes de tocarla y no avisa de sus propios cambios como si fueran un ataque. Nunca toca la configuración ni la clave de firma, y no borra carpetas sobrantes mientras la instalación no funcione bien, porque alguna puede ser la copia que hace falta para recuperarla.
- Nueva orden `sentinel doctor`: revisa en un solo lugar cómo se instaló Sentinel, si quedaron restos de otra forma de instalación (el enlace de `/usr/local/bin`, copias viejas de los servicios, Snap junto a otra forma, carpetas de una actualización que no terminó), la clave de firma y cuándo caduca, el llavero de APT, las actualizaciones (configuración, temporizador, última consulta y último intento) y el monitor. Solo lee; con `--json` entrega lo mismo para otros programas.
- Cada instalación anota de qué forma se hizo (paquete .deb, instalador del .tar.gz, código de git o Mac) y `sentinel status` lo muestra en la línea «instalado desde». En los equipos instalados antes de este cambio se deduce de lo que se ve y queda anotado en la siguiente actualización.
- **Vuelta atrás si la versión nueva no arranca:** tras instalar, Sentinel espera hasta 3 minutos a que el monitor dé señales de vida con la versión nueva. Si no las da, vuelve solo a la anterior, comprueba que arranca y avisa. En el `.deb` usa la copia del último paquete instalado o el de la publicación anterior, verificado igual que uno nuevo. Con el instalador del `.tar.gz` y en macOS, usa una copia de la carpeta del programa. Una versión que obligó a volver atrás no se reintenta sola: se espera a la siguiente.
- **Se prueba la versión nueva antes de instalarla:** su código se abre en una carpeta aparte y se ejecuta con el mismo Python que usa el monitor. Si no funciona con el Python de este equipo, no se instala nada y el mensaje dice por qué, en vez de dejar el monitor caído.
- **Aviso cuando la actualización automática falla:** antes el fallo quedaba solo en el registro del sistema. Ahora avisa con el motivo: alto si la firma, la huella o el paquete no cuadran (no se instala nada y puede ser una publicación alterada) o si falla la instalación, medio si falta la clave de firma y bajo si solo falló la descarga. Avisa una sola vez por versión y paso. Si Sentinel tuvo que volver a la versión anterior, avisa siempre, y es crítico si no pudo volver.
- **Registro del último intento de actualizar:** cada vez que Sentinel intenta instalar una versión nueva anota la fecha, de qué versión a cuál, si salió bien y, si falló, en qué paso (descarga, firma, prueba del código nuevo, instalación, arranque) y por qué. Se ve en `sentinel status` y en el panel, junto al aviso de versión nueva.

### Cambiado
- Las pruebas en macOS ya cuentan en la CI: si fallan, el flujo de pruebas falla. Antes eran informativas y el flujo salía bien aunque fallaran.
- Las pruebas de firma ya no pueden saltarse en silencio en la CI: en Ubuntu se ejecutan con `SENTINEL_EXIGIR_GPG=1` y, si falta `gpg`, fallan en vez de saltarse. En un equipo sin `gpg` se siguen saltando, con un aviso. Lo hace el decorador nuevo `requiere_gpg` de `tests/helpers.py`, que se usa en las pruebas de firma, de continuidad de clave, del aviso de caducidad y de las herramientas de claves.
- La CI ya falla si shellcheck encuentra cualquier aviso en un script de shell. Antes terminaba con `|| true`, se saltaba varias reglas y solo miraba algunos scripts. La prueba nueva `tests/test_shellcheck.py` busca todos los scripts por su primera línea, así que uno nuevo no puede quedar fuera, y comprueba también su sintaxis. Sin shellcheck instalado, la prueba se salta en local y falla en la CI.
- Si no hay ningún cortafuegos, en Fedora, RHEL y openSUSE el instalador pone iptables en vez de firewalld: un firewalld recién instalado no le aporta nada a Sentinel y, al activarse en el siguiente arranque, podía cerrar puertos de un servidor. Si ya tienes firewalld activo, Sentinel lo sigue usando para bloquear.
- En Linux, una publicación solo se acepta si su firma pasa las dos comprobaciones: la de `gpg` y la del verificador propio de Sentinel (el de macOS). Así Linux y macOS dan siempre el mismo resultado y, si alguna vez no coinciden, se rechaza. Además, de lo que dice `gpg` solo cuenta una firma del archivo hecha por la clave principal con el tipo de clave y de resumen que usa Sentinel, que es lo mismo que acepta el verificador propio.
- El verificador de firmas propio de Sentinel (el que usa macOS) ahora comprueba con la criptografía las firmas internas de cada clave, como hace `gpg` al importarla: una autofirma alterada no cuenta (por ejemplo, para alargar la caducidad), y una clave sin ninguna autofirma válida no se acepta. También sabe comprobar si una clave nueva viene certificada por otra.
- Para publicar con una clave de firma nueva, `tools/crear-clave-de-publicacion.sh` la certifica (la firma) con las claves vigentes de `packaging/release-key.asc` cuya clave privada esté en el llavero del autor, antes de añadirla al archivo. Si no puede certificarla con ninguna, no toca el archivo y explica cómo hacerlo a mano. Así la confianza en la clave nueva queda escrita y cualquiera puede comprobarla.
- El servicio de señuelos de Linux lee su propia configuración (`/etc/sentinel/senuelos.conf`) en lugar de `sentinel.conf`, que no podía leer. Si los señuelos ya estaban encendidos, ejecuta `sudo sentinel senuelos activar` una vez para aplicar tus puertos; mientras tanto siguen con los de fábrica, como hasta ahora.
- Al activar los señuelos, su configuración se valida antes de copiarla para el servicio sin privilegios: puertos de 1 a 65535 sin repetir, una dirección IP válida, hasta 1000 conexiones por IP y hasta 300 segundos de espera. Un valor que no sirve no se copia: se usa el de fábrica y se avisa.
- La actualización usa siempre la misma forma con que se instaló Sentinel: un equipo con el paquete .deb se actualiza solo con el .deb y uno instalado con el .tar.gz (o desde git) solo con el .tar.gz, aunque tenga apt. Antes, un equipo instalado con el .tar.gz en Ubuntu terminaba con el .deb encima y dos dueños para la misma carpeta. Si la publicación no trae el formato del equipo, la actualización no se instala y lo dice. Con Snap no hace nada (lo actualiza la tienda). Además, la actualización automática ya no instala paquetes del sistema ni dependencias recomendadas.
- **Los instaladores ya no dejan el equipo sin Sentinel si fallan a mitad:** `install.sh` y el instalador de macOS borraban la carpeta del programa antes de copiar la nueva. Ahora preparan la versión nueva aparte y la ponen en su lugar de golpe al final. Si algo falla antes, la versión anterior queda intacta.

### Corregido
- **Al instalar o actualizar con el .deb, en `/opt/sentinel` solo puede escribir root.** La prueba nueva de la actualización encontró que, tras pasar de una instalación con el `.tar.gz` al `.deb`, un usuario normal podía reescribir una caché de Python del programa (en `__pycache__`), y esas cachés las ejecuta root. Ahora el paquete, al instalarse, borra las cachés que quedaron (Python las vuelve a crear como root), deja todo el programa de `root:root` sin escritura para el grupo ni para otros y quita los permisos extendidos (ACL). El instalador del `.tar.gz` ya dejaba el programa de root y ahora también quita esos permisos extendidos, que una carpeta de arriba podía hacer heredar. La revisión de integridad ya avisaba de ese cambio, porque solo acepta una caché de root que coincide con su código.
- Los 28 scripts de shell del proyecto (también los de macOS, los ganchos del snap y las herramientas) pasan shellcheck sin ningún aviso. Se corrigieron las comillas de `install-gui.sh`, un `[ … -o … ]` y un `ls` en las pruebas del paquete. Las pocas excepciones que se hacen a propósito van en su línea con el motivo, y `.shellcheckrc` explica la única regla apagada para todo el proyecto (`A && B || true`, que se usa para ignorar errores sin cortar el script).
- La revisión periódica (`sentinel scan --watchdog`) mira el latido del monitor antes que nada, incluso antes de cargar los bloqueos y la vigilancia de archivos: si algo se traba o falla después, el aviso de «monitor caído» ya salió. También avisa, con gravedad alta, cuando el latido falta o está dañado durante 10 minutos o más (por ejemplo, un monitor que se cae al arrancar y nunca late); antes eso pasaba en silencio.
- Al desinstalar en macOS, `uninstall-mac.sh` borra el permiso «Acceso total al disco» de Sentinel.app (`tccutil reset SystemPolicyAllFiles io.github.saraivaruas.sentinel`, nunca uno global ni el de Python, que afectaría a otros programas). Al terminar explica cómo quitar a mano la entrada del Python al que se le dio ese permiso: si era el incluido en `/opt/sentinel`, ya apunta a un programa borrado; si era uno del sistema, solo hay que quitarla si no se usa para otra cosa.
- En macOS, desinstalar Sentinel ya no deja pf encendido por su culpa. Cada `pfctl -E` suma una «referencia» de quien necesita pf encendido. Sentinel ahora anota sus tokens (en `pf-tokens.json`, junto con el identificador del arranque) y `sentinel despedida` los suelta con `pfctl -X`. Solo se sueltan los del arranque actual, porque el número de un token de otro arranque podría ser hoy el de otro programa. Si otro programa necesita pf, sigue encendido.
- `uninstall.sh` también borra el autoarranque del ícono de la bandeja (`/etc/xdg/autostart/sentinel-tray.desktop`) y la política de polkit (`/usr/share/polkit-1/actions/org.sentinel.policy`), que quedaban en el sistema. Al desinstalar (también con `apt remove`, nunca al actualizar) se cierran los íconos de la bandeja que siguieran abiertos.
- El aviso de `install.sh` sobre el grupo `adm` escribe el nombre del usuario como `${USUARIO}`. El bash 3.2 de macOS, con el sistema en UTF-8, tomaba la «»» pegada como parte del nombre de la variable y se detenía con «unbound variable». Una prueba nueva revisa que ningún script de shell tenga una variable sin llaves pegada a una letra no ASCII.
- La simulación de `install.sh --dry-run` ya no se detiene en el paso del grupo `adm` y del usuario `sentinel` cuando el equipo no tiene `groupadd`, `addgroup`, `useradd` ni `adduser` (como macOS, donde corren parte de las pruebas): avisa de que la instalación de verdad pararía ahí y sigue mostrando el resto. La instalación de verdad se sigue deteniendo con la explicación.
- Sin systemd (Alpine, Void, Devuan, un contenedor) el instalador fallaba al copiar los servicios, y sin logrotate al dejar su regla. Ahora termina bien y, al final, explica qué no va a correr solo (el monitor, la revisión periódica, el informe, el inventario y las actualizaciones), con las órdenes, sus horarios y líneas de cron sugeridas. No instala cron ni nada por su cuenta.
- En distribuciones sin el grupo `adm` (algunas de Fedora, RHEL, Arch u openSUSE, o contenedores) el instalador fallaba al dar permisos a la configuración y al estado. Ahora crea ese grupo del sistema y, si tu usuario no está en él, te dice cómo agregarlo para que el panel pueda leer el estado (no lo hace por ti). También crea el usuario de los señuelos donde no hay `useradd` (BusyBox) y usa la ruta de `nologin` de cada distribución.
- En Fedora, RHEL y sus derivadas, si un paquete no existía el instalador fallaba entero (por ejemplo, inotify-tools y Lynis no están en RHEL, Rocky o Alma sin el repositorio EPEL). Ahora instala los paquetes de uno en uno, sigue con los demás, dice qué funciones quedan sin ellos y cómo activar EPEL; nunca activa un repositorio por su cuenta. Usa yum donde no hay dnf, y en Fedora también instala Lynis.
- **El instalador ya no instala paquetes del sistema sin que nadie lo pida:** sin terminal (una actualización automática, cron) respondía «sí» por su cuenta. Ahora solo instala paquetes con una respuesta en la terminal o con `--si`; si no, instala Sentinel igual y dice qué falta y cómo instalarlo. El instalador gráfico pasa `--si` cuando marcas «Instalar las dependencias». Importa sobre todo al actualizar desde la 2.12.7 o anteriores, cuyo actualizador ejecuta el instalador de la versión nueva sin terminal.
- Una prueba nueva de la doble comprobación de firmas (gpg y el verificador propio) fallaba en macOS, donde solo existe el verificador propio: simulaba un equipo Linux sin decirlo. El programa no cambia.
- En Linux, los puertos y la dirección que se ponían en `[honeypot]` de `sentinel.conf` nunca se aplicaban a los señuelos: su servicio corre sin privilegios y no puede leer ese archivo, así que usaba siempre los valores de fábrica. Ahora `sudo sentinel senuelos activar` deja una copia validada para el servicio y lo reinicia para aplicarla; `desactivar` la quita, y `sentinel senuelos estado` avisa si lo que dice `sentinel.conf` todavía no está aplicado.
- Una prueba nueva de `sentinel baseline paquete` fallaba a veces en la integración continua: dependía de que el reloj de archivos avanzara entre dos pasos. El programa no cambia.
- Al actualizar con el paquete .deb, Sentinel ya no da por bueno todo lo que haya en sus carpetas: acepta solo los archivos que trajo el paquete, con su huella, y nunca la configuración. Un archivo ajeno o un cambio en la configuración siguen avisando después de la actualización. Si algo no coincide, la instalación lo dice en una línea.
- Una prueba nueva de la actualización (la espera a que el monitor arranque con la versión nueva) fallaba en la integración continua de macOS: simulaba un equipo Linux sin decirlo. El programa no cambia.
- **Detener o actualizar Sentinel ya no da el aviso falso de que un módulo «se detuvo»:** al detener el servicio, el sistema cierra a la vez los programas auxiliares del monitor (la vigilancia de archivos en vivo y el lector de accesos), y el monitor lo tomaba por una caída. Salía uno o dos avisos de gravedad media en casi cada apagado o actualización. Ahora espera hasta 3 segundos la orden de detenerse antes de avisar; una caída de verdad se sigue avisando.
- **CI de macOS: la prueba de `[allow] ips` con la captura de paquetes:** exigía que un escaneo desde la lista no ejecutara ninguna orden, y en macOS contaba como orden la consulta de las direcciones propias del equipo (`ifconfig -a`). Fallaba en los 5 tipos de escaneo. Ahora esa consulta no cuenta, igual que en Linux.

## [2.12.7] - 2026-12-05

Segunda parte del plan de corrección que salió de la revisión completa del 2026-12-05: la fase B, detección más completa en Linux y macOS. Es la primera versión firmada con la clave nueva. Se recomienda actualizar.

**Al actualizar:**
- Un equipo con la 2.12.6 la acepta sin hacer nada: esa versión ya trae la clave nueva. Si usas el repositorio APT, tampoco tienes que hacer nada.
- Un equipo con la 2.12.5 o anterior que se actualiza solo, sin el repositorio APT, no conoce la clave nueva y no instalará esta versión: reinstálalo una vez con el `.deb` o con el instalador del `.tar.gz`.
- La primera revisión tras actualizar tarda más: vuelve a calcular una vez la huella de todos los archivos vigilados. Los lugares de persistencia que se vigilan desde ahora entran a la referencia con un solo aviso informativo.
- Si tienes IP en `[allow] ips`, ahora se bloquean si tocan un señuelo o hacen un ataque web grave; lo demás solo avisa.
- En macOS se actualiza con el botón «Actualizar» del panel o con `sudo sentinel update --instalar`.

### Agregado
- **kqueue para archivos sueltos en macOS:** módulo nuevo que vigila cada archivo suelto (como `~/.zshrc` o `/etc/hosts`) y su carpeta, sin recorrer nada más. Vuelve a abrir el archivo cuando un editor lo reemplaza al guardar, y no se cuelga si alguien lo cambia por un FIFO.
- **FSEvents para macOS:** módulo nuevo que recibe del sistema cada cambio de archivos en el momento, con `ctypes` y sin dependencias nuevas. Traduce las rutas reales que entrega macOS (`/private/etc/...`) a las que vigila Sentinel, revisa entera la parte afectada si el sistema avisa que perdió eventos y, antes de cerrar, espera a que termine cualquier aviso en curso.
- **Tope de avisos en pantalla:** como máximo 8 notificaciones o ventanas por minuto (`notify_max_per_min` en `[general]`; 0 lo apaga). Lo que sobra se resume en un solo «y N avisos más». Las críticas siempre se muestran.
- **`sentinel baseline host --usb=NOMBRE` y `--modulo=NOMBRE`:** aceptan solo ese dispositivo o ese módulo, sin dar por buenos los demás puertos, USB y módulos.
- **`sentinel baseline accept --solo RUTA…`:** acepta exactamente esas rutas, sin el contenido de las carpetas.
- **Registros web detrás de un proxy o de cloudflared:** antes, detrás de un proxy local todo llegaba como 127.0.0.1 y no se avisaba nada, ni siquiera de ejecución remota de código. Si la línea viene de un proxy y trae X-Forwarded-For (en nginx, agregando `"$http_x_forwarded_for"` al final del formato), el aviso nombra al visitante real. Solo se bloquea al visitante si el proxy está declarado en la opción nueva `[weblog] proxies`. Un proxy nunca se bloquea, y un proxy local no declarado solo avisa, porque esa cabecera la puede escribir cualquiera del equipo.
- **Escaneos IPv6 repartidos en una /64:** quien cambia de dirección en cada paquete dentro de su /64 ya no reparte el escaneo entre miles de contadores. Se suma por /64, el aviso nombra la red y se bloquean las direcciones vistas, hasta 16 por aviso.
- **La captura detecta la evasión por fragmentos (`nmap -f`):** los fragmentos IPv4 e IPv6 diminutos ya no se pierden. Suman al escaneo de puertos de su origen y, si son muchos (`fragment_count` en `[packets]`, 20 por omisión), avisan como evasión del cortafuegos. Los fragmentos normales de respuestas grandes no cuentan.
- **La captura de paquetes sigue las cabeceras de extensión de IPv6:** un escaneo escondido detrás de cabeceras salto a salto, de enrutamiento, de opciones de destino o AH ya no pasa sin verse. Un paquete armado con una cadena demasiado larga se descarta.
- **Persistencia también en Fedora y con zsh:** se vigilan los módulos PAM de `/usr/lib64/security` (crítico, como en Debian) y los perfiles globales `/etc/bashrc`, `/etc/zsh/`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile` y `/etc/zlogin`.
- **Los lugares de persistencia nuevos entran a la referencia sin avisos falsos:** en un equipo que ya tenía Sentinel, la primera revisión tras actualizar toma los archivos de esos lugares como punto de partida (con un solo aviso informativo) en vez de avisar de cada uno como archivo nuevo. Desde la siguiente revisión, cualquier cambio se avisa.
- **Más lugares de persistencia vigilados en Linux:** crontabs de usuarios, cron semanal y mensual, perfiles de shell (`/etc/profile`, `bash.bashrc`, `.bash_login`, `.zshrc`), systemd de usuario, autoarranque del sistema, `init.d`, `update-motd.d`, `apt.conf.d`, reglas de udev, módulos del kernel, configuración del cargador de librerías, módulos PAM y la carpeta `.ssh` de las cuentas con shell que viven fuera de `/home`. Se suman a `paths` aunque lo hayas cambiado; se apaga con `persistencia = no` o se quitan rutas con `persistencia_quitar` en `[fim]`.
- **El monitor busca shells inversas en cada revisión:** las busca en cada revisión de procesos (cada 5 minutos por omisión), no solo en el informe del equipo unas veces al día. Un aviso alto por proceso; se apaga con `shell_reversa = no` en `[hostcheck]`. El informe del equipo en Linux y en macOS usa la misma comprobación.

### Cambiado
- **La lista `[allow] ips` ya no protege de todo:** sus IP siguen avisando, y ahora se bloquean si tocan un señuelo o hacen un ataque web grave (ejecutar comandos, inyección SQL, salirse de la carpeta, buscar archivos secretos, escáner de vulnerabilidades), que exigen una conexión completa. Los escaneos e inundaciones desde la lista solo avisan, porque su IP de origen se puede falsificar para dejarte fuera. Las contraseñas fallidas tampoco bloquean, para que no te quedes fuera por equivocarte de clave. La red local, loopback y Tailscale siguen sin bloquearse nunca.
- **Un programa borrado de ~/.cache o ~/.local/share avisa en media:** antes quedaba en baja como «reinicio pendiente», porque ahí se actualizan solas aplicaciones como Chrome o JetBrains. Pero también es donde suele esconderse el software malicioso que se borra para no dejar rastro. Ahora sale un aviso medio, una sola vez mientras siga igual, que pide revisarlo si no se actualizó ninguna aplicación. Lo de compilación (`node_modules`, `.cargo`, `.npm`…) y el Flatpak del usuario siguen en baja.
- **La prueba real de macOS cubre los archivos sueltos:** la CI `mac-monitor` exige kqueue y un aviso nuevo en 15 s o menos al agregar una línea a un archivo suelto de `/etc` y al reemplazar otro como lo hace un editor.
- **macOS ya no vigila la carpeta personal entera por un archivo suelto:** antes, para vigilar `~/.zshrc`, FSEvents escuchaba todo el HOME (Library, cachés, proyectos) y Sentinel descartaba casi todo. Ahora FSEvents vigila solo las carpetas y los archivos sueltos pasan a kqueue. Si kqueue falla, Sentinel avisa una vez y esos archivos quedan en la revisión completa. El aviso de inicio dice «FSEvents y kqueue».
- **La prueba real de macOS exige FSEvents:** la CI `mac-monitor` comprueba que el monitor vigila con FSEvents y que un archivo nuevo en `/Library/LaunchDaemons` y otro bajo `/etc` avisan en 15 s o menos.
- **macOS vigila los archivos en vivo con FSEvents:** antes recorría todo lo vigilado cada 10 s; ahora el sistema avisa de cada cambio al momento. Si FSEvents no está disponible o no arranca, Sentinel lo avisa una vez y vuelve a la revisión cada `[fim] poll_seconds`. Con `[fim] fsevents = no` se usa siempre esa revisión. El aviso de inicio dice cuál de las dos se usa.
- **Leer los últimos eventos ya no carga el registro entero:** con un límite se lee por partes desde el final.
- **Los registros rotan también por tamaño:** `events.jsonl` y el registro de los señuelos rotan al pasar de 50 MB, además de cada semana (logrotate en Linux, newsyslog en macOS).
- **La base de incidentes guarda cada registro de una vez:** cada intento, bloqueo o liberación eran dos escrituras, más lentas y con riesgo de quedar a medias. Ahora es una sola transacción.
- **Una sola revisión completa de archivos:** se recorrían todos los archivos cada 15 minutos desde el monitor y además cada 30 desde el temporizador de respaldo. Ahora, si el monitor está en marcha y la hizo en los últimos 25 minutos, el temporizador no la repite; sí revisa el estado del equipo.
- **Las ráfagas de avisos altos de archivos se agrupan:** más de 5 avisos altos en la misma carpeta y la misma revisión salen como un solo aviso con la lista de rutas (`agrupar_altos_desde` en `[ruido]`; 0 lo apaga). Lo crítico y las puertas traseras siguen saliendo de uno en uno.
- **La vigilancia en vivo gasta mucha menos CPU con referencias grandes:** con 193 000 entradas, una tanda de 500 rutas costaba unos 25 s de CPU. Ahora tarda menos de 0,1 s, gracias a un índice ordenado en memoria que se rehace solo cuando cambia la referencia.
- **Registros de UFW: un escaneo de puertos desde la red local es un aviso alto:** antes era bajo. Los anuncios por difusión y multidifusión no cuentan como escaneo. No se bloquea ni crea expediente, y el aviso lo dice.
- **Señuelos: una conexión desde la red local es un aviso alto, como desde fuera:** antes era bajo (`toque_red_local`). Nadie legítimo usa esos puertos, tampoco desde dentro. No se bloquea ni crea expediente, y el aviso lo dice.
- **Las visitas web de la red local tampoco crean expediente:** avisan si son un ataque, pero no se guardan como atacante.
- **Lo que viene de la red local no crea expediente de atacante:** la captura de paquetes avisa, pero no lo guarda como atacante ni en el historial de paquetes, para que un equipo propio no aparezca entre los atacantes.
- **Los registros web también se analizan para las visitas de la red local:** solo se salta el propio equipo (loopback), donde suele haber un proxy local que mezcla a todos los visitantes. El aviso aclara si la IP no se bloquea.
- **La red local ya no es invisible para la captura de paquetes:** un escaneo o un ataque desde una IP de la red local o de una red protegida avisa con su gravedad normal. Esas redes siguen sin bloquearse, y el aviso lo dice.
- **Las exclusiones de la vigilancia de archivos valen solo en las carpetas web:** `*.log`, `cache`, `vendor` y las demás se pensaron para sitios web; fuera de ellos (cron, PAM, perfiles de shell…) ya no sirven para esconder un archivo.
- **Un programa borrado que no es de ningún paquete ya no pasa por un reinicio pendiente:** un programa en marcha cuyo ejecutable fue borrado y que no pertenece a ningún paquete instalado (ni a snap o Flatpak; en macOS, fuera de las carpetas del sistema, las aplicaciones y Homebrew) ahora es un aviso alto, no un simple «conviene reiniciarlo». En macOS se nota que el ejecutable ya no está.
- **Endurecimiento «SSH solo con llave»:** el archivo que escribe ahora también apaga `ChallengeResponseAuthentication`, el nombre que usan las versiones de OpenSSH anteriores a la 8.7 para el teclado interactivo. Para deshacerlo basta, como antes, con borrar ese archivo.

### Corregido
- **Las pruebas ya no se cuelgan con Python 3.11 y 3.12:** la prueba de un enlace a `/dev/zero` limitaba a 2 GiB la memoria de todo el proceso de las pruebas, que con los hilos de las pruebas anteriores ya ocupaba más. Cualquier hilo nuevo se quedaba sin memoria y la suite no terminaba. Ahora ese análisis corre en un proceso aparte, con su tope y un tiempo máximo.
- **La prueba del sondeo ya no falla en macOS:** daba por hecho que macOS siempre usa el sondeo. En un Mac de verdad ahora se usa FSEvents, así que la prueba simula que no está disponible para comprobar la caída al sondeo.
- **Sin hueco al relanzar FSEvents (macOS):** como en Linux, el stream nuevo arranca antes de soltar el viejo cuando cambian las carpetas vigiladas o una se mueve.
- **Sin hueco al relanzar la vigilancia en vivo (Linux):** cuando aparecía o desaparecía una carpeta vigilada, inotifywait se detenía antes de que arrancara el nuevo. Durante unos segundos (más en carpetas grandes), los cambios solo se veían en la revisión completa de cada 15 min. Ahora el vigilante nuevo arranca con el viejo activo, y el viejo se detiene recién cuando el nuevo avisa que ya vigila. En ese momento se vuelve a revisar lo que trajo la carpeta nueva.
- **CI de macOS: las pruebas de la lista de persistencia:** comprobaban la lista de Linux, que en macOS está apagada a propósito, y fallaban allí. Ahora se declaran de Linux.
- **CI de macOS: la prueba de la ruta real del propio proceso:** con el Python de python.org, el programa que de verdad corre es `Python.app` dentro del framework, no `bin/python3.x`. La prueba esperaba esa ruta exacta y fallaba; ahora acepta las dos.
- **CI de macOS: las pruebas del llavero de APT:** ejecutan el script de instalación de Debian, que usa `stat -c` de GNU, y fallaban en macOS, donde ese script nunca corre. Ahora se omiten allí.
- **CI de macOS: las pruebas del límite de SSH con ufw:** simulaban ufw sin indicar que corrían en Linux, y en macOS el código tomaba el camino de pf, como corresponde. Ahora se declaran de Linux; el camino de pf tiene sus propias pruebas.
- **El README ya no promete que ningún aviso se repite en una hora:** ahora explica cómo se repite cada tipo de aviso, la cola en segundo plano y el tope en pantalla.
- **El monitor, la CLI y el temporizador ya no se pisan la memoria de repetidos:** `dedupe.json` se escribe con un candado y fusionando con lo que hay en disco.
- **La memoria de repetidos ya no se vacía con una avalancha:** al pasar de 5000 claves se tiraba la mitad más vieja, así que quien generara miles de avisos distintos hacía que un aviso real se repitiera. Ahora se tira primero lo vencido y, solo si hace falta, lo más viejo.
- **Una crítica que sigue igual ya no se repite en cada pasada:** el 2026-12-02 salieron 122 críticas en 24 horas por 2 archivos. Ahora la misma crítica vuelve a avisar a la hora, a las 6 horas y luego cada 24 horas mientras siga igual, y dice cuántas veces se calló.
- **Un servicio de avisos caído ya no deja ciego al monitor:** el correo, el celular (ntfy), el journal y las ventanas se enviaban con todos los detectores en pausa: con ntfy caído, hasta 12 s por aviso. Ahora salen por una cola en segundo plano (`cola_max` en `[general]`, 200 por omisión). Si se llena, se descarta lo de menor gravedad, nunca una crítica. El registro se escribe al instante, como antes, y un comando de una sola vez espera los envíos pendientes antes de terminar.
- **«Cuenta nueva» y «puerto expuesto» ya no se repiten cada hora:** se anotan una vez mientras sigan igual, como los demás estados fijos del equipo.
- **«Esto es normal» acepta solo lo que figura en el aviso:** sobre una ráfaga aceptaba la carpeta entera, incluido un archivo que se había avisado aparte, y sobre un USB o un módulo aceptaba toda la referencia del equipo. Ahora acepta solo las rutas, el USB o el módulo del aviso. Si la lista de una ráfaga está cortada, no se ofrece.
- **Las carpetas vigiladas que aparecen después de arrancar se vigilan en vivo:** antes solo se veían en la revisión completa. Ahora se incorporan solas en menos de un minuto, sin reiniciar Sentinel.
- **Un `chmod` sobre una carpeta vigilada ya no da un falso crítico:** inotify entrega la carpeta con barra final (`/etc/sudoers.d/`), y se tomaba por una carpeta nueva, con un aviso crítico que se repetía.
- **Borrar entera una carpeta vigilada ahora avisa:** si desaparecía una raíz como `/etc/sudoers.d`, sus entradas se olvidaban en silencio. Ahora se avisa de lo eliminado. Lo que quitas de la configuración se sigue ignorando sin aviso.
- **Un «baseline accept» hecho durante una revisión ya no se pierde:** la revisión escribía al final la referencia que había leído al empezar. Ahora todas las escrituras de la referencia pasan por un candado entre procesos, releen el disco y cambian solo lo suyo.
- **Los registros web ya no acumulan memoria por cada visitante:** los contadores olvidan lo vencido y tienen un tope (`max_ips` en `[weblog]`, 20 000 por omisión).
- **La vigilancia de accesos ya no acumula memoria por cada IP:** los contadores de intentos y de puertos olvidan lo vencido y tienen un tope (`max_ips` en `[auth]`, 20 000 por omisión). Con 200 000 IPs llegaban a unos 390 MB.
- **La captura de paquetes ya no acumula memoria por cada origen:** olvida lo vencido y tiene un tope (`max_sources` en `[packets]`, 20 000 por omisión) que descarta lo más viejo.
- **Registros web en formato `vhost_combined` de Apache:** las líneas con «sitio:puerto» antes de la IP se descartaban enteras. Ahora se analizan.
- **El monitor ya no pierde los intentos de acceso ocurridos mientras se reinicia:** leía el journal solo desde el momento de arrancar, así que lo que pasaba durante una actualización o un reinicio del servicio no se analizaba. Ahora guarda por dónde iba y, al volver, retoma desde ahí si es de las últimas 6 horas, con la hora real de cada entrada para que las ventanas de fuerza bruta no se deformen.
- **macOS: nombrar «sentinel» o «grep» ya no esconde una shell inversa:** la búsqueda saltaba todo proceso cuya línea de comandos contuviera esas palabras, y bastaba agregarlas a un comando para pasar inadvertido. Ahora decide por el programa real que se ejecuta, como en Linux: solo se salta un buscador de verdad o el propio Sentinel (su intérprete, su lanzador y, si se puede saber, como root).
- **Pruebas de procesos que dependían del equipo:** dos pruebas anteriores daban por hecho que `/usr/bin/python3.10` es de un paquete instalado, y con el aviso nuevo de programas borrados sin paquete fallaban en la CI con Debian 12. Ahora simulan la base de paquetes.
- **UFW: la difusión a toda la subred no cuenta como escaneo:** un anuncio a x.x.x.255 no se distingue por la IP sin conocer la máscara de la red. Ahora se reconoce por la dirección MAC de destino que anota el kernel.
- **La captura no confunde el tráfico de contenedores con un escaneo:** de la red local solo cuenta lo que va dirigido a este equipo. Las conexiones de salida de contenedores Docker o de máquinas virtuales, que pasan por sus interfaces, y la difusión a toda la subred (x.x.x.255) ya no se analizan como ataques.
- **El informe del equipo ya no rebaja la persistencia sin motivo:** con Sentinel encendido, un cambio en cron, systemd o perfiles de shell solo baja a BAJO si el monitor de integridad vigila de verdad todos esos archivos; si alguno queda fuera de su lista, se mantiene en MEDIO.
- **La revisión profunda avisa si la búsqueda de archivos SUID/SGID no termina:** si pasaba de su tiempo máximo (120 s), la lista salía vacía sin ningún aviso. Ahora sale un aviso de gravedad media que dice que la revisión quedó incompleta. 1 prueba nueva.
- **La revisión profunda diaria ahora sí se ejecuta:** solo corría tras 24 horas seguidas del mismo monitor, que se reinicia al apagar, al actualizar o al cambiar un ajuste, así que en un portátil no corría nunca. Ahora se guarda en disco cuándo terminó la última; si pasó más de un día, corre 10 minutos después de arrancar, y si falla se reintenta en una hora. Pruebas nuevas en `tests/test_revision_profunda.py`.
- **Un cambio ya no pasa oculto aunque se devuelva la fecha del archivo:** si un archivo mantenía tamaño, fecha de modificación e inodo, su huella no se volvía a calcular hasta la revisión profunda diaria, y esa fecha se puede devolver con `touch`. Ahora también se compara el ctime, que no se puede fijar a mano: si cambió, se recalcula la huella (el ctime por sí solo no avisa). Los archivos de más de 64 MB, de los que solo se comparaba el tamaño, tienen además una huella de su principio y su final. Al actualizar, la primera revisión vuelve a calcular la huella de todos los archivos una sola vez y completa la referencia, sin avisos. Pruebas nuevas en `tests/test_fim_ctime.py` y `tests/test_fim_refrescar.py`.
- **SSH: «ya exige llave» solo cuando de verdad no acepta contraseñas:** con `PasswordAuthentication no`, sshd sigue aceptando contraseñas por PAM si `KbdInteractiveAuthentication` y `UsePAM` están en yes, que es lo normal en macOS. La auditoría de Linux y de macOS y el endurecimiento ahora lo tienen en cuenta.
- **La auditoría de SSH lee la configuración que de verdad aplica el servidor:** leía los archivos en el orden equivocado y sin seguir `Include`, así que un archivo como `50-cloud-init.conf` con `PasswordAuthentication yes` pasaba por «endurecido». Ahora usa `sshd -T` cuando se ejecuta como administrador y, si no, lee los archivos como lo hace sshd (gana el primer valor, sigue los `Include` y no cuenta los bloques `Match`), con los valores por defecto de sshd. Sin `PermitRootLogin` escrito vale el de sshd (`prohibit-password`), así que ya no se marca como «sin definir». Pruebas nuevas en `tests/test_ssh_efectivo.py`.

## [2.12.6] - 2026-12-05

Primera parte del plan de corrección que salió de la revisión completa del 2026-12-05: la fase A, de seguridad urgente. Se recomienda actualizar.

**Al actualizar:**
- Si usas el repositorio APT, esta versión deja en tu equipo la clave de firma nueva para las próximas versiones; no tienes que hacer nada.
- Un equipo instalado sin la clave de firma (desde `git clone` antes de esta versión, o con un `.pkg` de prueba) ya no se actualiza solo: reinstálalo una vez con el `.deb` o con el instalador del `.tar.gz`.
- Los avisos de archivos pendientes pueden repetirse una vez.
- En macOS se actualiza con el botón «Actualizar» del panel o con `sudo sentinel update --instalar`.

### Agregado
- **El `.deb` trae el llavero del repositorio APT** (`/usr/share/keyrings/sentinel-archive-keyring.gpg`). Si ya usabas el repositorio, el postinst pone al día tu copia de `/etc/apt/keyrings/sentinel-archive-keyring.gpg`, así recibes la clave nueva con una actualización normal. Solo lo hace si esa copia ya existe, es un archivo normal de root y es distinta; nunca la crea ni sigue enlaces. Pruebas nuevas en `tests/test_llavero_apt.py`.
- **Cambio de clave de firma sin dejar fuera a nadie:** el archivo de claves puede traer varias claves públicas y la publicación varias firmas. Se acepta si al menos una firma es de una clave conocida y ninguna firma de una clave conocida falla; las firmas de claves desconocidas no cuentan. Vale para `gpg` en Linux y para el verificador propio de macOS, que además rechaza las firmas anteriores a la creación de su clave y los subpaquetes críticos que no entiende. Pruebas nuevas en `tests/test_sigcheck.py`.
- **README en inglés:** ahora incluye el módulo Firewall, los expedientes de atacantes y paquetes, el panel, el asistente de IA y el conector para Claude, que solo estaban en el README en español. Es una traducción del texto existente; no agrega funciones.
- **README en inglés:** ahora incluye las vías de instalación (APT, Snap, Flatpak, instalador y macOS en pruebas), los comandos de uso diario, la arquitectura, las pruebas y lo nuevo de la 2.12, y enlaza a la versión de macOS desde el inicio. También traducción del texto existente; no agrega funciones.
- **`.mailmap`:** los 113 commits del 2026-10-30 al 2026-11-16 que guardaron la dirección noreply de GitHub (`28052181+saraivaruas@users.noreply.github.com`) se muestran ahora con `saraivaruas@gmail.com` en `git log`, `git shortlog` y `git blame`. No reescribe el historial; la web de GitHub no lee este archivo, pero ya atribuía esos commits a la misma cuenta.

### Cambiado
- **Clave de firma nueva:** `packaging/release-key.asc` trae ahora dos claves públicas: la actual (`E46805D3F897C5C5F09D4CD879D4AF9784AD0C94`) y la nueva (`F25C02CD5C56C98D345D6BB9411C54B7B3EA279E`), creada el 2026-12-05 en el equipo del autor. La 2.12.6 se firma con la actual y el repositorio APT con las dos; desde la versión siguiente se firma con la nueva.
- **Publicar y cambiar de clave, documentado en `packaging/PUBLICAR.md`:** todo se firma en el equipo del autor, y la sección «Cambio de clave» explica el orden. `tools/crear-clave-de-publicacion.sh` ahora añade la clave nueva al archivo sin borrar la anterior, toma la huella de la clave recién creada y recuerda guardar fuera del equipo la copia privada y el certificado de revocación. Pruebas nuevas en `tests/test_crear_clave.py`.
- **La CI ya no usa ninguna clave privada:** el repositorio APT se firma y se publica desde el equipo del autor con `tools/publicar-apt.sh`. Usa el mismo `.deb` de la Release (uno solo por versión), firma con una o varias claves, comprueba la firma antes de publicar y solo sube la rama `gh-pages` con `--subir`, con la identidad de git de quien publica. `tools/crear-repo-apt.sh` acepta varias huellas, `--salida` y `--deb` (cambia su forma de uso). El instalador `.pkg` de macOS usa la clave pública del repositorio. Pruebas nuevas en `tests/test_publicar_apt.py`.
- **La clave pública de las publicaciones va ahora en el repositorio (`packaging/release-key.asc`):** antes quedaba fuera de git. El `.deb` no se construye sin ella (salvo `SENTINEL_SIN_CLAVE=1`, para pruebas), y `install.sh` e `install-mac.sh` instalan la clave del código que se instala, como ya hacía el `.deb`, en lugar de conservar la que había: es lo que permite cambiar de clave. El archivo solo trae la parte pública.
- **Hoja de ruta:** se agregó el plan de corrección y avance que salió de la revisión completa del 2026-12-05 (motor de detección, panel y línea de órdenes, macOS, e instalación y actualización). Son seis fases en orden: seguridad urgente para la 2.12.6, detección más completa, instalación y actualización confiables, pruebas automáticas, macOS a la par y más potencia. El detalle de los fallos de seguridad no se publica hasta que estén corregidos.
- **README: las secciones «Conector para Claude» y «Menos ruido y actualizaciones (desde la 2.12)» estaban después de la línea de palabras clave del final.** Ahora van junto al asistente de IA y antes de las novedades de la 2.9; solo cambia el orden, no el contenido.

### Corregido
- **`tools/publicar-apt.sh` distingue un fallo de red de una rama `gh-pages` que no existe:** antes, si no podía consultar el remoto, armaba una rama nueva desde cero, y la subida fallaba con un mensaje confuso. Ahora se detiene y dice que revises la conexión. 1 prueba nueva.
- **Sin la clave de firma instalada ya no se instalan actualizaciones:** con `require_signature = auto` (lo normal), un equipo sin `release-key.asc` aceptaba una actualización pedida a mano comprobando solo la huella SHA-256, que viene de la misma publicación y no prueba quién la hizo. Ahora `auto` y `yes` exigen siempre la firma, y el mensaje explica cómo reinstalar para tener la clave. Solo `require_signature = no`, puesto a propósito, se conforma con la huella. Los equipos instalados antes sin la clave (desde `git clone` o con un `.pkg` de prueba) deben reinstalarse una vez; desde ahora `git clone` ya la trae.
- **El monitor se vigila a sí mismo:** si su bucle principal o la vigilancia en vivo de archivos dejan de avanzar más de 30 minutos (90 en la revisión profunda diaria), avisa en crítico y se reinicia. El límite se cambia con `[general] stall_minutes` (0 lo apaga). Usa un reloj que no cuenta el tiempo de suspensión, así que suspender el equipo no da falsos avisos. Pruebas nuevas en `tests/test_vigilancia_tiempo.py`.
- **La revisión de respaldo (`scan --watchdog`) comprueba el latido del monitor antes de escanear:** antes lo hacía al final, así que si el escaneo se trababa, el aviso de «monitor callado» no salía nunca.
- **Un error en un paso del monitor ya no lo detiene:** con el disco lleno, por ejemplo, fallaba al escribir su latido y systemd lo reiniciaba cada 5 segundos sin ningún aviso. Ahora cada paso del bucle va aislado, y si uno falla tres vueltas seguidas se avisa. Pruebas nuevas en `tests/test_bucle_monitor.py`.
- **Durante `apt upgrade`, los servicios que activa apt ya no avisan como persistencia sospechosa:** un enlace nuevo en `/etc/systemd/system` baja a informativo solo si apunta a una unidad de `/lib/systemd/system` o `/usr/lib/systemd/system` idéntica a la de su paquete. Un enlace a una unidad hecha a mano, modificada o de ningún paquete sigue avisando.
- **Durante `apt upgrade`, los archivos de configuración de los paquetes (conffiles) idénticos a los que instaló dpkg ya no avisan como cambios sospechosos:** se comparan con la huella que dpkg anota en `/var/lib/dpkg/status`. Un archivo de configuración editado (por ti o por otro) sigue avisando, y `/etc/sentinel` nunca se rebaja. Pruebas nuevas en `tests/test_fim_paquetes.py`.
- **Una actualización de paquetes ya no rebaja avisos por sí sola:** bastaba con que `/var/log/dpkg.log` hubiera cambiado en los últimos 5 minutos para bajar la gravedad de los cambios en `cron.d`, systemd, `/usr/local/bin`, `sshd_config` y los archivos de Sentinel, que además no se repetían en 7 días. Ahora solo se rebaja lo que coincide con el archivo del paquete instalado, nunca la configuración de Sentinel, y si un aviso sube de gravedad se avisa otra vez. Al actualizar Sentinel, los avisos de archivos pendientes pueden repetirse una vez. Pruebas nuevas en `tests/test_fim_paquetes.py`.
- **macOS: los archivos clave avisan con la misma gravedad que en Linux:** `sudoers`, `pam.d` y `master.passwd` bajo `/private/etc` se clasificaban como «medio», porque los patrones solo reconocían `/etc`. Por eso no salían por correo ni por ntfy, y el modo trabajo los aceptaba en silencio. Ahora se quita el prefijo `/private` antes de clasificar: `master.passwd` es crítico, y LaunchDaemons, LaunchAgents, `/var/at/tabs`, `/etc/periodic` y `/var/root/.ssh` son altos. Pruebas nuevas en `tests/test_fim_mac_rutas.py`.
- **Topes en los servicios de Linux:** el monitor tiene un límite de memoria (`MemoryHigh=768M`, `MemoryMax=1G`), y la revisión programada y el informe, un tiempo máximo de 25 minutos. Así un fallo no deja al equipo sin vigilancia indefinidamente.
- **La vigilancia de archivos ya no se puede trabar ni quedarse sin memoria con archivos especiales:** un tubo con nombre (FIFO) en una carpeta vigilada dejaba colgado al monitor y a la revisión de respaldo sin ningún aviso, y un enlace a `/dev/zero` en la carpeta web lo hacía leer sin fin. Ahora solo se leen archivos regulares, sin bloquearse y con tope; los tubos, sockets y dispositivos se registran por su tipo, y su aparición se avisa. Lo mismo al buscar puertas traseras, malware y persistencia. Pruebas nuevas en `tests/test_fim_especiales.py`.
- **macOS: se nota cuando alguien apaga pf:** con `pfctl -d` las reglas quedaban cargadas pero sin filtrar, y el panel seguía diciendo «activo». Ahora el estado comprueba que pf esté encendido, el vigilante lo vuelve a encender y avisa en nivel alto, y también avisa si no puede cargar las reglas o revertir una prueba. Pruebas nuevas en `tests/test_firewall_mac.py`.
- **Limitar o cerrar SSH con el cortafuegos ya no puede dejarte fuera sin aviso:** el plan decía que las sesiones SSH «se mantienen», pero solo sigue la conexión ya abierta. Ahora, si el plan limita o cierra el puerto de SSH, se exige el modo prueba con vuelta atrás automática (salvo `--se-lo-que-hago`) y se niega si tu sesión SSH actual vendría de un origen que el plan deja fuera. El texto del plan y del panel dice lo que de verdad pasa. Pruebas nuevas en `tests/test_firewall_ssh.py`.
- **iptables: los cambios del cortafuegos confirmados después de probarlos sobreviven a un reinicio:** al aplicar a prueba no se guardan las reglas, y confirmar tampoco las guardaba. Ahora confirmar las guarda. 1 prueba nueva.
- **iptables: aplicar el plan del cortafuegos ya no deja pasar a una IP bloqueada:** las reglas que permiten un puerto se insertaban al principio de INPUT, delante de los bloqueos de IP. Ahora van detrás del último bloqueo de Sentinel, y los bloqueos nuevos siguen yendo primero. 7 pruebas nuevas.
- **ufw: un cortafuegos apagado ya no se toma por encendido:** «Status: inactive» contiene la palabra «active», así que con ufw instalado pero sin encender (lo normal en un Ubuntu recién instalado) el panel decía «bloqueado» en puertos abiertos. Ahora se lee la primera línea exacta, en inglés y en español. 3 pruebas nuevas (7 casos).
- **Un proceso con nombre de gestor de paquetes ya no basta para detener Sentinel sin alerta:** si había un proceso llamado `apt`, `dpkg` o `needrestart`, detener el monitor sin PIN se tomaba como el reinicio normal de una actualización. Ahora el proceso debe ser de root y su ejecutable real tiene que ser el del sistema (`/usr/bin/apt`, `apt-get`, `aptitude`, `dpkg`, `/usr/sbin/needrestart`, o `unattended-upgrade` con el Python del sistema). 12 pruebas nuevas.
- **El permiso que da el PIN ya no queda abierto después de cambiar un ajuste o actualizar:** duraba 5 minutos, y en ese tiempo se podía detener el monitor sin alerta, ejecutar `despedida` o aceptar la referencia sin PIN. Ahora tiene alcance (reiniciar el monitor no sirve para `despedida` ni para `baseline accept`) y se retira en cuanto termina lo autorizado, también si falla. En macOS se espera a que el monitor viejo haya terminado antes de retirarlo, para no dar una falsa alerta. Nueva orden `sentinel pin revocar`, que usan los instaladores al terminar. El permiso que escribe la 2.12.5 al actualizarse sola a esta versión vale entero, para que la actualización no pida el PIN en una ventana. 15 pruebas nuevas.
- **macOS: la revisión de procesos usa la ruta real de cada programa:** tomaba el nombre que el propio proceso declara (argv[0]), así que un programa lanzado como `./programa` o con un nombre prestado no se revisaba como debía (minero, ejecución desde carpetas temporales) y podía pasar por un programa de confianza. Ahora la ruta sale del sistema (`proc_pidpath`), y un proceso sin ruta conocida se revisa igual por su nombre en lugar de saltarse. 8 pruebas nuevas; la prueba con un Mac real corre en la CI.
- **El tarball de cada versión ahora sale de lo versionado en git:** `packaging/make-release.sh` lo armaba con todo lo que había en la carpeta de trabajo, así que habría metido borradores e informes locales sin versionar (por ejemplo `documentacion/`). Ahora usa `git archive` desde `HEAD` y se niega si hay cambios sin commit; la clave pública de publicación entra con lo demás, porque ahora va en git. Las versiones ya publicadas no llevaban esos archivos. Su prueba (`tests/test_make_release.py`) arma el tarball sobre un repositorio git de prueba.
- **Falsa alarma «ofuscación avanzada» en librerías de claves** (phpseclib, `Crypt/RSA.php`): el puntaje contaba como texto escondido los bytes binarios de la estructura de una clave (`\x2a\x86\x48…`, `chr(0)`, `chr(0xFF)`). Ahora solo cuentan las secuencias `\x41` que forman texto legible y los `chr()` de letras y símbolos. 1 prueba nueva.
- **Falsa alarma «decodificadores anidados» en librerías legítimas:** un mismo decodificador repetido (como `strrev` dentro de `strrev`, que usa PhpSpreadsheet en `NumberFormatter.php`) se marcaba como puerta trasera crítica. Ahora hacen falta al menos dos decodificadores distintos, que es lo que hace el código ofuscado real. 1 prueba nueva.
- **README: la cantidad de pruebas estaba desactualizada:** decía «100 pruebas, ~12 s» y la suite tiene 752 pruebas que corren en unos 30 s (medido en Linux, sin permisos de administrador). Ahora dice «más de 750 pruebas, ~30 s».
- **README: el ejemplo de instalación del `.deb` apuntaba a la 2.4.0** (en español y en inglés). Ahora usa `sentinel_*_all.deb` y enlaza a la última publicación en Releases, para que no se desactualice con cada versión.
- **README: «sin librerías externas» era inexacto** (en español y en inglés): el motor usa solo la librería estándar de Python, pero el aviso en la esquina y el ícono de la bandeja usan GTK (PyGObject) si el sistema lo tiene; si no, el aviso sale por `notify-send`.
- **README: el comando de «descarga e instalación en un paso»** usaba `bash get-sentinel.sh`, pero el script está en `packaging/get-sentinel.sh`. Corregido en español y en inglés; el ejemplo de la dirección tampoco fija ya la versión 2.0.0.

## [2.12.5] - 2026-12-01

Corrige los demás fallos hallados en la auditoría de la 2.12.3 y los que aparecieron al revisar esos arreglos. Se recomienda actualizar.

**Al actualizar:**
- Si tenías el panel abierto, ábrelo de nuevo con `sentinel ui`.
- Si en tus sitios ya había código en carpetas `uploads`, saldrá un solo aviso para que lo revises.
- Pueden aparecer avisos de programas de tu carpeta personal que lean el teclado; márcalos como normales si son tuyos.
- Si cambias el servidor de correo o la dirección de la IA, tendrás que escribir otra vez la contraseña o la clave.
- Un Mac instalado con la 2.12.4 desde el `.tar.gz` necesita reinstalarse una vez a mano con `sudo ./install-mac.sh`.

### Corregido
- Las pruebas de GitHub guardan sus archivos con `actions/upload-artifact` 7 (cambio automático de Dependabot).
- La prueba de las carpetas anidadas solo corre en Linux: macOS limita las rutas a 1024 caracteres y fallaba al crearlas.
- **Lanzar a mano el flujo «paquetes» publicaba el repositorio APT** con el código del momento. Ahora hay que marcar «publicar también el repositorio APT»; al publicar una versión sigue siendo automático. 1 prueba nueva.
- **Actualizar con `install.sh` dejaba corriendo el vigilante anterior.** Ahora se reinicia, y con PIN se pregunta una sola vez. 1 prueba nueva.
- **Actualizar apagaba los señuelos activados.** Ahora solo se apagan al instalar o al venir de una versión anterior a la 2.2.0, que los encendía sola. 3 pruebas nuevas.
- **El nombre del equipo podía quedar sin enviarse** a la red según el orden en que se rotaba la identidad, se activaba el modo discreto y se deshacían. 1 prueba nueva.
- **Desinstalar dejaba bloqueos puestos y purgar borraba las copias** para deshacer los cambios. Ahora los desinstaladores quitan los bloqueos, dicen qué cambios siguen en el sistema y guardan sus copias en `/var/backups/sentinel-cambios-…` (orden nueva `sentinel despedida`). Los cambios no se deshacen solos. 4 pruebas nuevas.
- **Revertir el endurecimiento decía que todo volvía a como estaba** y los parámetros del kernel seguían puestos. Ahora se devuelven, se dice cuáles requieren reiniciar y qué recarga falló; en Fedora, Arch y openSUSE se recarga `sshd`. 2 pruebas nuevas.
- **El conector mostraba los nombres de tus otros servidores:** su nombre, dirección, usuario de entrada y nombre de máquina ahora salen como marcadores. 1 prueba nueva.
- **Algunas direcciones IPv6 no se ocultaban** antes de enviarlas a la IA o al conector, si terminaban una frase o llevaban un rótulo pegado. 2 pruebas nuevas.
- **El registro de los señuelos no se rotaba:** `logrotate` se lo saltaba por los permisos de su carpeta. 1 prueba nueva y una comprobación en la prueba del paquete.
- **Los señuelos de Linux no podían escribir su registro:** `/var/log/sentinel` no dejaba pasar a su usuario, así que un toque no quedaba anotado ni avisaba. Ahora puede pasar hasta su carpeta, sin listar ni leer lo demás (como en macOS). 1 prueba nueva y una comprobación en la prueba del paquete.
- **Restaurar el cortafuegos perdía bloqueos:** la copia traía bloqueos caducados y perdía los nuevos, y con `iptables` un reinicio volvía a las reglas deshechas. Ahora se guardan las reglas y se reponen los bloqueos vigentes. `restaurar --pendiente` sin nada pendiente ya no toca nada. 2 pruebas nuevas.
- **La contraseña del correo o la clave de la IA se enviaban a un servidor nuevo** sin volver a pedirlas. Ahora, si cambia el servidor de correo (o se quita el cifrado) o la dirección de la API, se borran y hay que escribirlas otra vez. 2 pruebas nuevas.
- **Un destinatario con salto de línea dejaba la configuración ilegible.** Ahora ningún ajuste acepta saltos de línea ni caracteres de control. 1 prueba nueva.
- **«Esto es normal» podía autorizar más de lo que se veía:** un proceso llamado `x,sshd` o con saltos de línea añadía varias entradas, o ajustes, a la configuración. Ahora solo se acepta un valor válido, sin comas ni saltos. 2 pruebas nuevas.
- Una regla tuya de `ufw` con `log` sobre una dirección ahora también se reconoce y no se toca.
- **Bloqueo con `ufw` que quedaba para siempre:** si `ufw` no respondía al caducar, se olvidaba el bloqueo pero la regla seguía. Ahora se reintenta. 1 prueba nueva.
- **Candado de los bloqueos:** un miembro del grupo `adm` podía tomarlo y dejar parado al vigilante. Ahora solo lo abre el administrador. 1 prueba nueva.
- La prueba de instalación en Mac retira la clave de prueba que copia, para que un paquete posterior no salga con ella.
- **macOS, instalación a medias:** si el permiso del PIN vencía, el instalador se detenía con Sentinel parado. Ahora avisa y termina.
- **Renombrar el binario evitaba la revisión de shell inversa:** una copia propia llamada `grep` o `python` ya no basta; solo se exceptúan programas del administrador. 1 prueba nueva.
- **Avalancha de avisos al actualizar:** el código que ya había en `uploads` salía archivo por archivo en la primera revisión. Ahora se anota con un solo aviso para revisarlo; lo que parezca una puerta trasera sigue siendo crítico. Sustituye a la advertencia de la entrada de `uploads`. 1 prueba nueva.
- **`.htaccess` en `cache` o `vendor`:** se aceptaban sin avisar, aunque permiten ejecutar archivos que no parecen código. 1 prueba nueva.
- **Inicios de sesión web, ajuste:** un 200 en `/api/…` o `/auth/…` es un acceso correcto y ya no cuenta; las redirecciones (así fallan muchas aplicaciones) vuelven a contar, con el triple de intentos antes de bloquear. 2 pruebas nuevas.
- **Puerto restringido abierto por un perfil:** con `restrict`, una regla como `OpenSSH` quedaba abierta a cualquiera. Ahora se sustituye por la restringida, y ninguna regla se cierra si su sustituta no se pudo abrir. 2 pruebas nuevas.
- **Actualizar podía revertir el cortafuegos:** un pendiente que la 2.12.4 dejara sin cerrar (por ejemplo, tras un reinicio a media prueba) se habría restaurado, pisando las reglas posteriores. Ahora se descarta sin tocar reglas y se avisa. 2 pruebas nuevas.
- **SSH, listas de quién puede entrar:** con `AllowUsers root` (o reglas de grupos) se podía prohibir `root` aunque nadie más pudiera entrar. Ahora se respetan. 1 prueba nueva.
- La prueba de la lista de bloqueos compartida ya no depende de que `iptables` esté instalado (fallaba en un contenedor con Python 3.8).
- **Lista de bloqueos, un cambio podía no verse:** se comparaban número de archivo, fecha y tamaño, que pueden repetirse; ahora se compara el contenido. 1 prueba nueva.
- **Usar una API de sesión podía bloquearte 24 h:** 15 `POST` correctos a rutas con `/auth` o `/session` contaban como fuerza bruta. Ahora solo cuentan los rechazados (400, 401, 403, 422, 429) y, en formularios de acceso, los que responden 200. 2 pruebas nuevas.
- **Unas mil carpetas anidadas rompían la revisión:** cualquier cuenta podía dejar sin revisión de integridad al equipo. Ahora las carpetas se recorren sin recursión, también en la auditoría, el informe y la búsqueda de SUID. 2 pruebas nuevas.
- **Un vigilante podía morir en silencio:** si la vigilancia en vivo de archivos, la lectura del registro o la captura terminaban, no se avisaba (y la de archivos no volvía). Ahora se avisa, se reinicia y, si insiste, el aviso es alto; el fallo de la revisión diaria también se anota. 4 pruebas nuevas.
- **Tanda deshecha y repetida enseguida:** completa el arreglo anterior; si una tanda se deshacía y volvía en menos de 10 minutos, seguía sin avisarse.
- **La reducción de ruido callaba cosas nuevas 7 días:** otra tanda de cambios en la misma carpeta, o un cambio que se deshacía y volvía, no se avisaba. Ahora lo ya avisado sigue sin repetirse, pero una tanda distinta o algo que vuelve a ocurrir genera un aviso. 3 pruebas nuevas.
- **Procesos que evitaban el aviso:** bastaba nombrar a `sentinel` en la orden, ejecutarse desde memoria (`memfd`) o llamarse `Xorg` para leer el teclado. Ahora solo se calla de Sentinel el aviso de «conviene reiniciarlo», un programa en memoria se avisa como alto y los nombres de `input_ok` solo valen si el archivo es el programa del sistema. Pueden aparecer avisos nuevos de programas instalados en tu carpeta personal que lean el teclado (márcalos como normales). 5 pruebas nuevas.
- **Registro web, un usuario con espacios escondía la petición:** la línea no se reconocía y el ataque no se contaba. Ahora se leen. 1 prueba nueva.
- **Puertas traseras en `uploads`, `cache` y `vendor` sin revisar:** esas carpetas se excluían enteras. Ahora, dentro de un sitio web, se avisa de cualquier archivo de código (o `.htaccess`) en `uploads`, y en `cache` y `vendor` si parece una puerta trasera (`[fim] codigo_en`). En la primera revisión puede avisar de código que ya estaba en `uploads`. 3 pruebas nuevas.
- **Un PHP preparado podía colgar la revisión o agotar la memoria:** miles de líneas vacías o espacios atascaban las búsquedas y un bloque comprimido se inflaba sin límite. Ahora cada archivo de 2 MB se analiza en pocos segundos y se descomprimen como mucho 6 MB. 4 pruebas nuevas.
- **La llave del panel se podía capturar:** si otro programa ocupaba el puerto, `sentinel ui` le abría el navegador con la llave, y esta iba además en la lista de procesos. Ahora se exige que el puerto demuestre ser tu panel, el navegador recibe un permiso de un solo uso y la cookie solo vale para el panel en marcha (tras cerrarlo hay que volver a abrirlo con `sentinel ui`; si estaba abierto al actualizar desde la 2.12.4, dirá que la sesión no vale: ejecuta `sentinel ui` una vez). 4 pruebas nuevas.
- **Actualizar con los instaladores aceptaba lo alterado:** `install.sh` rehacía la referencia de integridad (y en Mac se aceptaba entera), y con PIN `install.sh` se detenía a la mitad. Ahora solo se aceptan los archivos que escribe el instalador y, sin el PIN, avisa y termina. 3 pruebas nuevas.
- **Lista de bloqueos pisada entre el vigilante y la terminal:** un bloqueo podía quedar permanente o perderse. Ahora cada cambio toma un candado, parte de lo último guardado y usa temporales propios por hilo; además, los bloqueos de `iptables` y `firewalld` se reponen tras reiniciar. 3 pruebas nuevas.
- **Bloqueos con `ufw`:** fallaban con direcciones IPv6 y, al caducar, podían borrar un `deny` puesto por el usuario. Ahora se anteponen (`ufw prepend`), si ya hay una regla tuya sobre esa dirección no se toca y solo se borra la que conserva la marca de Sentinel. 3 pruebas nuevas.
- **Endurecimiento SSH podía dejarte sin acceso:** un `authorized_keys` solo con comentarios contaba como llave, la llave de `root` valía aunque `root` no pudiera entrar y se prohibía `root` cuando era la única forma de acceso. Ahora se exige una llave de verdad de una cuenta que pueda entrar, y cada medida se vuelve a evaluar justo antes de aplicarla. 5 pruebas nuevas.
- **Cortafuegos, `--endurecer`:** con `ufw` no se revertía (la política por defecto no iba en la copia), en `ip6tables` cortaba IPv6 y denegaba por defecto aunque hubiera fallado algo antes. Ahora la copia incluye `/etc/default/ufw`, se permiten ICMPv6 y DHCPv6, y no se deniega si falla una regla previa o queda un puerto sin abrir. 4 pruebas nuevas.
- **Cortafuegos, la reversión automática de una prueba podía no ocurrir:** una segunda prueba antes de confirmar daba por bueno lo no confirmado, un proceso interrumpido no llegaba a programarla y un reinicio la perdía. Ahora no se aplica nada con una prueba pendiente, la reversión se programa antes de cambiar nada (plazo mínimo, 30 s) y, si el temporizador no actúa, el vigilante vuelve a las reglas anteriores y avisa. 7 pruebas nuevas.
- **Cortafuegos, aplicar podía cerrar SSH:** con activación por socket (Ubuntu 22.10 en adelante) el puerto no se reconocía, y una regla por perfil (`OpenSSH`, `Nginx Full`) se cerraba sin mirar qué puertos abre. Ahora se detectan los puertos del socket, de los perfiles, de las listas y de los rangos; lo que no se puede interpretar queda para revisar a mano. Un `ufw limit` ya no se convierte en `allow`. 4 pruebas nuevas.
- **GitHub no incluía la clave en el `.pkg`:** al publicar una versión (o al lanzar el trabajo a mano) se genera el instalador de macOS con la clave pública, que se exporta en un paso aparte: la máquina Mac nunca recibe la clave privada. El paquete queda como archivo del trabajo, sin firma de Apple. Sin probar todavía en GitHub.
- **Instalador `.pkg` sin clave de firma:** podía generarse sin `release-key.asc`, y ese Mac actualizaba sin exigir firma. Ahora no se genera sin ella (salvo `SENTINEL_SIN_CLAVE=1`, para pruebas). La prueba en Mac comprueba que la clave quede instalada y que la firma se verifique. 1 prueba nueva.
- **macOS, un equipo con la clave de firma no podía actualizarse:** macOS no trae `gpg` y toda actualización se rechazaba con «falta gpg». Ahora Sentinel comprueba la firma Ed25519 con su propio verificador (solo verifica; probado contra firmas de `gpg`, claves caducadas y revocadas, y la publicación 2.12.4). En Linux se sigue usando `gpg`. 7 pruebas nuevas.
  - Un Mac instalado con la 2.12.4 desde el `.tar.gz` no puede pasar solo a esta versión: hay que reinstalarlo una vez con `sudo ./install-mac.sh` desde la descarga.
- **Publicación:** el archivo `.tar.gz` podía llevarse la carpeta local `.claude`. Ahora se excluye. 1 prueba nueva.

## [2.12.4] - 2026-12-01

Corrige cuatro fallos graves de seguridad y hace que la página «Endurecimiento» muestre el estado real de cada equipo. Se recomienda actualizar. La ficha del programa lo anuncia.

### Seguridad
- **Bloqueos y alertas fabricados desde el registro:** un texto preparado podía hacer bloquear una dirección ajena, inventar avisos o no contar los intentos del atacante. SSH se atiende solo si lo escribe `sshd` como administrador, los bloqueos del cortafuegos solo si los anota el kernel, y la dirección es la que añade `sshd` al final de la línea. 6 pruebas nuevas.
- **Vigilante ciego por un nombre raro:** un solo archivo o proceso cuyo nombre no fuera UTF-8, que puede crear cualquier cuenta, rompía los avisos, las revisiones y la vigilancia en vivo, y el monitor se reiniciaba una y otra vez. Ahora se registran con los bytes escapados (`\udcff`) y todo sigue funcionando. 6 pruebas nuevas.
- **La instalación por script perdía la clave de firma:** `install.sh` e `install-mac.sh` borraban la carpeta del programa sin reponer `release-key.asc`, y desde entonces se aceptaban actualizaciones sin firma. Ahora conservan la clave instalada y, si no hay, copian la que trae la descarga. Las instalaciones por `.deb` no estaban afectadas. 3 pruebas nuevas.

### Corregido
- **Cortafuegos con `ufw`, se borraba una regla distinta:** al aplicar, los números de las reglas sobrantes se leían antes de abrir los puertos nuevos, que renumeran la lista. Podía cerrarse un puerto que debía quedar abierto y seguir abierto el que se pidió cerrar, informando «ok». Ahora se vuelve a leer el número antes de borrar cada regla y, si ya no aparece, no se borra nada en su lugar. 2 pruebas nuevas.
- **Endurecimiento, SSH «pendiente» para siempre:** la medida leía el archivo principal antes que los incluidos. En Ubuntu, con `Include` arriba y `X11Forwarding yes` más abajo, seguía pendiente aunque SSH ya usara `no`. Ahora la configuración se lee en el mismo orden que `sshd` (gana el primer valor y los bloques `Match` no cuentan). Si el `Include` falta, los archivos sueltos ya no se dan por buenos. 5 pruebas nuevas.
- La prueba de endurecimiento en macOS usaba un `sshd_config` vacío; ahora incluye `sshd_config.d`, como en un Mac real.
- **Endurecimiento, «Auditoría» pendiente aunque estuviera aplicada:** el panel corre con tu usuario y no puede abrir `/etc/audit`. Ahora el vigilante anota cada 15 minutos (y al aplicar o deshacer) lo que ve como administrador. Si no hay una anotación reciente, la medida sale como **«sin comprobar»**, no como pendiente. 6 pruebas nuevas.
- **Endurecimiento, «Red» pendiente con un filtro más estricto:** `rp_filter = 1` (estricto) filtra más que el `2` recomendado, pero se marcaba como pendiente y aplicar lo habría aflojado. Ahora cuenta como correcto y se respeta. 2 pruebas nuevas.
- **Endurecimiento, pendiente sin explicación:** si otro archivo, leído después del de Sentinel, vuelve a cambiar un ajuste (`/etc/sysctl.conf`, otro `.conf` de `sysctl.d`) o SSH usa un valor anterior, la medida ahora dice **qué archivo y qué línea** la anulan. Tras aplicar se vuelve a comprobar y, si sigue pendiente, se avisa en vez de anunciarla como aplicada. 6 pruebas nuevas.
- **Endurecimiento en macOS:** el vigilante también anota el estado de las medidas, para que en un Mac nada quede «sin comprobar» por falta de permisos. 2 pruebas nuevas.
- **Endurecimiento, «Red» volvía a quedar pendiente con `ufw`:** `ufw` aplica su `/etc/ufw/sysctl.conf` al arrancar y al recargar, y en Ubuntu apaga `log_martians`. Ahora, si `ufw` está activo, la medida dice qué línea la contradice (aunque en ese momento el valor esté bien) y al aplicar ajusta solo esas líneas, con copia; `revertir` repone solo esas líneas y conserva lo que se haya cambiado después en el archivo. Aplicar de nuevo no cambia nada. Es el único archivo del sistema que se edita; si `ufw` usa otro, solo se señala. Un filtro de ruta inversa estricto se respeta. 9 pruebas nuevas.
- **Endurecimiento con `ufw`, una medida pisaba a otra:** si dos medidas de la misma tanda ajustaban `/etc/ufw/sysctl.conf`, quedaban solo los cambios de la segunda. 1 prueba nueva.
- **Modo discreto, el equipo volvía a contestar ping:** `ufw` apagaba el ajuste al arrancar o recargar y volver a aplicar respondía «Ya estaba aplicado». Ahora se ajusta también la línea de `/etc/ufw/sysctl.conf` (al deshacer se repone solo esa), la revisión avisa si no se va a mantener y, si algo lo deshace, el panel lo marca «sin efecto» y aplicar de nuevo lo repone. Si `ufw` usa otro archivo, no se da por puesta y se dice dónde está. Confirmado en un equipo real; 4 pruebas nuevas.
- La prueba real de instalación en macOS compara ahora SSH con lo que dice `sshd -T` y exige que ninguna medida quede sin efecto ni sin comprobar.
- La hoja de ruta recoge qué piezas de privacidad de red pasan en la CI y cuáles se han aplicado en un equipo real, y que las versiones publicadas ya incluyen el instalador de Mac.

## [2.12.3] - 2026-11-29

Versión publicada para que los equipos reciban la corrección.

### Corregido
- **Falso aviso de «lee el teclado/ratón» al arrancar:** systemd, mientras prepara un servicio (copias llamadas `(chgrp)`, `(urnalctl)`…), conserva unos instantes dispositivos de entrada. Se omite solo si el programa en ejecución es el propio systemd; el nombre entre paréntesis no basta. 2 pruebas nuevas.

## [2.12.2] - 2026-11-28

### Nuevo
- **Botón «Conectar con Claude»** en el panel (Asistente de IA): agrega o quita el conector en Claude Code y Claude Desktop del usuario, sin permisos de administrador y sin tocar otros conectores. 5 pruebas nuevas.

### Corregido
- **Avalancha de avisos por cambios masivos:** cuando muchos archivos de una carpeta cambian igual (un `chown -R`, una copia, una compilación) se anota un solo resumen, con «Esto es normal» para toda la carpeta. Antes salía un aviso por archivo (más de 100.000 en un caso real). Lo alto, lo crítico y las puertas traseras siguen uno por uno. `[ruido] agrupar_desde = 20`. 4 pruebas nuevas.
- Dos pruebas de la actualización automática fallaban en la CI de Mac porque suponían Linux (el programa se comportaba bien); ahora fijan el sistema que prueban.

## [2.12.1] - 2026-11-28

### Nuevo
- El resumen que se consulta por SSH de otro servidor incluye sus últimas señales de acceso o intrusión (hasta 10 en 24 h), no solo el conteo; el conector para Claude las muestra. Requiere la 2.12.1 en el otro equipo. 1 prueba nueva.
- **Conector para Claude (`sentinel mcp`), para vigilar que nadie controle tus equipos sin permiso:** sesiones abiertas, accesos remotos escuchando, señales de intrusión, eventos, atacantes y estado de tus servidores. Solo lee; las acciones las propone como comando y las ejecutas tú. Oculta datos personales. Ver README. 8 pruebas nuevas.

### Corregido
- **macOS y actualización automática:** todavía no existe en Mac (no trae la herramienta para comprobar la firma). El comando lo dice y el panel deja la opción desactivada; se actualiza con el botón «Actualizar» o `sudo sentinel update --instalar`. 1 prueba nueva.
- **Excepciones en macOS:** los programas de confianza no funcionaban (se buscaban en `/proc`), «Agregar Claude» ponía rutas de Linux y se podía declarar como carpeta de trabajo una carpeta personal completa de `/Users`. 2 pruebas nuevas.
- **Falsa alerta crítica al guardar ajustes:** con PIN configurado, `sentinel config` y `sentinel excepciones claude` reiniciaban el monitor sin marcar la parada como autorizada y salía «Alguien intentó detener Sentinel sin el PIN». 1 prueba nueva.

## [2.12.0] - 2026-11-28

### Nuevo
- **Actualización automática:** un temporizador (`sentinel-update.timer`, cada 6 h) instala la versión nueva solo si la publicación viene firmada con la clave que trae el equipo. Encendida de fábrica; se apaga con `[update] auto = no` o desde el panel. Los equipos con una versión anterior necesitan actualizar una vez a mano para recibirla. En Snap actualiza la tienda. 2 pruebas nuevas.
- **Borrar el historial (`sudo sentinel historial borrar`; `sentinel historial` muestra qué borraría):** vacía los eventos y elimina avisos ya vistos, expedientes de atacantes e informes. Pide confirmación y PIN. Conserva configuración, PIN, referencias y bloqueos vigentes. 1 prueba nueva.
- **Modo trabajo (`sudo sentinel trabajo iniciar --horas 4` y `terminar`):** mientras haces cambios (instalar, configurar, programar con un asistente) se aceptan en la referencia y quedan anotados, sin alertar. Pide el PIN, dura 12 h como máximo y caduca solo. Lo crítico, los SUID, las puertas traseras, los archivos de Sentinel y los ataques siguen avisando. 3 pruebas nuevas.
- `sentinel excepciones` muestra las excepciones; `sudo sentinel excepciones claude` agrega Claude como programa de confianza (con PIN).
- **Excepciones configurables (vacías de fábrica):** programas de confianza (nombre **y** carpeta de su ejecutable) cuyos puertos locales o efímeros y avisos de reinicio no se registran, y carpetas de trabajo cuyos cambios se aceptan sin avisar, salvo lo crítico y las firmas de puerta trasera. No admiten `/etc`, `/usr`, `/root` ni la carpeta personal completa. Sección `[excepciones]`. 5 pruebas nuevas.

### Corregido
- **Cambiar ajustes ya no alarma:** al usar `sentinel config` o `sentinel allow` (o el panel), el cambio en `sentinel.conf` se anota como hecho por Sentinel en vez de salir como alerta alta.
- **Puertos que cambian solos:** los puertos TCP altos que solo escuchan en este equipo y los UDP efímeros (aunque cambie la red o el contenedor) se avisan una vez por programa, no uno por cada número nuevo. Lo que escucha en todas las interfaces se sigue distinguiendo. 2 pruebas nuevas.
- **Lo que sigue igual ya no se anota cada hora:** un archivo cambiado, un puerto, un USB o un módulo que no varía se registra una vez por semana (`[ruido] repetir_cada_horas = 168`; `0` vuelve a lo anterior). Si el archivo vuelve a cambiar se avisa de inmediato; lo crítico y los ataques en curso no se silencian. 3 pruebas nuevas.
- **Menos ruido tras actualizar:** los archivos que coinciden con su paquete oficial, las cachés `__pycache__` de Sentinel que corresponden a su código fuente (se comprueban, no se excluyen) y los archivos que la versión nueva ya no trae se aceptan en la referencia con un solo aviso informativo; antes se repetían en cada revisión como alertas altas. Un archivo alterado, o que además cambie de dueño o permisos, sigue avisando. Se apaga con `[ruido] aceptar_oficiales = no`. 7 pruebas nuevas.
- **La tarea de Flatpak de la CI vuelve a construir:** fallaba con «Invalid cross-device link» cada vez que Flathub publicaba un entorno más nuevo que el de su imagen, porque intentaba actualizarlo dentro de las capas de la imagen; ahora esa carpeta va en un volumen.
- **Sentinel ya no se alerta a sí mismo al activar o apagar el cambio de MAC e IP** (ni al retirar lo antiguo o apagar Avahi): marca esos archivos como cambios propios antes de tocarlos; antes la vigilancia en vivo los veía primero y salían como alerta alta. Detectado al activarlo en un equipo real. 1 prueba nueva.
- **La MAC nueva se perdía en equipos con el paquete `macchanger`:** su gancho (`ENABLE_ON_POST_UP_DOWN`) ejecuta `macchanger -e` cada vez que la red se desconecta y reescribía la MAC recién puesta. Ahora Sentinel lo detecta, `rotar` avisa sin cortar la red y `retirar` lo apaga con su propio interruptor (con copia; `devolver` lo repone). Causa confirmada en un equipo real. 1 prueba nueva.
- **`identidad rotar` y `restaurar` ya no dan por buena una vuelta atrás sin mirar la MAC:** si la tarjeta queda con una MAC distinta de la esperada, lo dicen (con la que se pidió y la que tiene) y la alerta sube a gravedad alta. Detectado en la primera prueba en un equipo real. 1 prueba nueva.

### Agregado
- La hoja de ruta recoge que el cambio programado de MAC e IP funcionó solo en un equipo real.
- La hoja de ruta ordena lo que falta para publicar la versión de Mac y de qué depende cada paso.
- El README explica cómo instalar, comprobar, actualizar y desinstalar la versión para macOS (en pruebas) y en qué se diferencia de la de Linux.
- La prueba del instalador en macOS desinstala con la copia que queda en `/opt/sentinel`.
- **El desinstalador de Mac queda instalado** en `/opt/sentinel/uninstall-mac.sh`: ya no hace falta conservar la carpeta descargada (ni tenerla, si se instaló con el `.pkg`). 1 prueba nueva.
- La hoja de ruta recoge que el `.pkg` autónomo de macOS pasa su prueba real; falta firmarlo y publicarlo.
- La hoja de ruta recoge que el `.pkg` ya lleva Python y el icono, y que falta firmarlo.
- La prueba del instalador en macOS comprueba que el `.pkg` funciona con su propio Python y el icono precompilado, sin alertar por sus archivos, y que luego se puede actualizar desde el código.
- Quien instaló con el `.pkg` en macOS puede actualizar sin las herramientas de Apple: se conservan el Python propio y el icono.
- El `.pkg` de macOS incluye Python 3.12 para Apple Silicon e Intel (python-build-standalone, con la huella SHA-256 fijada en el repositorio): instalarlo ya no exige las herramientas de Apple. 1 prueba nueva.
- El `.pkg` de macOS lleva el icono de la barra de menú ya compilado para Apple Silicon e Intel; quien instala no necesita compilador. 1 prueba nueva.
- El instalador de macOS usa el Python que venga en el paquete (sin necesitar las herramientas de Apple) y precompila antes de tomar la referencia, para no alertar por sus propios archivos. 2 pruebas nuevas.
- La hoja de ruta recoge que el endurecimiento y el informe del equipo pasan sus pruebas reales en los cuatro tipos de Mac.
- La prueba real del endurecimiento compara también, tras revertir, los ajustes de actualización automática y los archivos de configuración de SSH.
- **`endurecer revertir` ya no dice «todo quedó como estaba» sin mirarlo:** si el sistema no deja deshacer un cambio (macOS reciente no permite apagar Gatekeeper por comando), lo dice y sale con error. 1 prueba nueva.
- La hoja de ruta recoge que el cortafuegos de puertos de macOS pasa su prueba real.
- La prueba real de los señuelos en macOS exige que ni su tarea ni su copia de configuración generen alertas por encima de «info».
- **Activar los señuelos ya no dispara una alerta contra Sentinel:** el monitor podía ver sus archivos antes de que se anotaran, y la copia de configuración se anotaba con una ruta distinta de la vigilada. Encontrado en la prueba real. 1 prueba nueva.
- En macOS los cambios que Sentinel hace en `/etc` ya no salen como ataque: `/etc` es un enlace a `/private/etc` y ahora se anota también la ruta real. 1 prueba nueva.
- La hoja de ruta recoge que el icono de la barra de menú y el instalador `.pkg` ya pasan en los cuatro tipos de Mac.
- **Primera prueba real de MAC e IP en un equipo:** `retirar`, `restaurar` y `rotar` funcionaron en un adaptador USB `r8152`; la hoja de ruta lo recoge.
- La hoja de ruta marca como probados en Mac real los señuelos, la vigilancia de USB y la protección con PIN.
- La hoja de ruta marca como escritos, pendientes de prueba real, el cortafuegos de puertos, el informe completo y el endurecimiento en macOS.
- La prueba del instalador en macOS aplica y revierte el endurecimiento de verdad, genera el informe completo y pide el plan del cortafuegos.
- **Endurecimiento guiado en macOS:** cortafuegos, Gatekeeper, actualizaciones automáticas, cuenta de invitado, modo sigiloso y SSH (FileVault solo se revisa). Cada medida se comprueba tras aplicarla y `revertir` deja el equipo como estaba. 5 pruebas nuevas.
- **Prueba real del cortafuegos de puertos en macOS:** conexiones de verdad comprueban que lo elegido sigue abierto, lo demás se rechaza, lo ya conectado continúa, una prueba sin confirmar se revierte sola y el bloqueo de IPs sigue mandando.
- **Cortafuegos de puertos en macOS:** `sentinel firewall` y la página del panel muestran el plan, aplican a prueba con reversión automática, confirman y restauran. Solo rechaza conexiones nuevas desde fuera (lo ya iniciado y lo que sale siguen; loopback, ping, DHCP, mDNS y Tailscale pasan) y el monitor lo repone tras reiniciar. Por defecto un Mac no abre ningún puerto salvo SSH si está encendido. 7 pruebas nuevas.
- La preparación de `pf` en macOS sirve ahora para cualquier ancla de Sentinel, no solo la del bloqueo de IPs.
- **El informe del equipo en macOS completa sus secciones:** firma de los programas que arrancan solos, SIP y Gatekeeper, y actualizaciones pendientes. 3 pruebas nuevas.
- La hoja de ruta marca como probados en Mac real la captura, el panel y los requisitos, y como escritos el `.pkg`, el icono de la barra y las ventanas.
- La prueba del instalador en macOS genera el `.pkg`, lo instala con la herramienta del sistema y comprueba que Sentinel queda funcionando.
- **Instalador `.pkg` para macOS** (`packaging/macos/build-pkg.sh`), que ejecuta el mismo instalador de siempre. Sale sin firmar: macOS avisará al abrirlo hasta firmarlo y notarizarlo con una cuenta de Apple Developer. 2 pruebas nuevas.
- La prueba del instalador en macOS comprueba que el icono se compila, lee el estado y queda corriendo.
- **Icono en la barra de menú de macOS:** un escudo del color del estado, con «Abrir panel». El instalador lo compila y lo arranca; el desinstalador lo quita. 1 prueba nueva.
- **PIN sin terminal en macOS:** se pide con una ventana del sistema (antes dependía de `zenity`, que no existe en Mac). 2 pruebas nuevas.
- **Ventana grande de alerta en macOS** (si activas `popup_min`), con el botón «Abrir panel»; el texto de la alerta viaja como dato. 2 pruebas nuevas.
- **Panel, Ajustes → «Modo discreto en la red»:** muestra qué delata al equipo y deja elegir qué activar (nombre, anuncios, ping) o deshacerlo, con confirmación, PIN y clave de administrador. 3 pruebas nuevas.
- **Modo discreto (Linux), `sudo sentinel discrecion aplicar` y `revertir`:** no envía el nombre del equipo al router, apaga mDNS, LLMNR y Avahi y no contesta ping (IPv4 e IPv6). Cada medida se puede elegir con `--solo`, guarda lo que había y se deshace; no corta la red. Piden el PIN. `identidad restaurar` respeta el nombre oculto. 8 pruebas nuevas (con un sistema simulado).
- **`sudo sentinel identidad retirar` y `devolver` (Linux):** quitan el método antiguo de rotar MAC e IP (tareas de cron, `macchanger.service`, scripts `change-mac`/`change-ip` y sus registros). Muestra la lista, pide confirmación y PIN, guarda una copia antes de tocar nada y respeta las demás tareas. 7 pruebas nuevas.
- La hoja de ruta marca los requisitos de macOS como pendientes de su prueba real.
- La hoja de ruta muestra pieza por pieza qué tiene macOS igual que Linux, qué espera su prueba real y qué falta.
- La prueba del instalador en macOS activa los señuelos, los toca, comprueba su usuario sin privilegios y muestra los USB y extensiones que lee.
- **Señuelos en macOS:** `sentinel senuelos activar` abre los puertos falsos con el usuario `_sentinel`, que solo puede escribir su registro y recibe una copia de su configuración. El instalador crea ese usuario y el desinstalador lo borra. 1 prueba nueva.
- **USB y extensiones en macOS:** avisa de dispositivos USB nuevos y de extensiones del núcleo o del sistema que no son de Apple (donde se instalan cortafuegos, VPN… o programas espía). 4 pruebas nuevas.
- **`sentinel discrecion` (Linux):** revisa qué delata al equipo en la red (nombre enviado por DHCP, programas que anuncian o buscan equipos, puertos que escuchan hacia la red y respuesta a ping). Solo lee; lo que no puede asegurar lo marca «por comprobar». 5 pruebas nuevas.
- **Prueba real de la captura (`mac-captura`):** un escaneo de puertos de verdad que debe detectarse, y tráfico normal que no debe confundirse con un ataque.
- **Captura de paquetes en macOS (BPF):** detecta escaneos de puertos, sigilosos e inundaciones en la interfaz por la que el equipo sale a la red, y la sigue si cambia. Antes salía «no disponible». 6 pruebas nuevas.
- La prueba del instalador en macOS ejecuta la auditoría real del equipo.
- **Auditoría en macOS:** revisa cortafuegos, SIP, FileVault, Gatekeeper, actualizaciones automáticas, SSH, credenciales y Sentinel; antes puntuaba el Mac con comprobaciones de Linux. Lo que no se puede determinar no se da por bueno. 3 pruebas nuevas.
- Las pruebas del panel de endurecimiento simulan Linux, que es lo que comprueban, también en la CI de Mac.
- **Endurecimiento en macOS:** las medidas son de Linux, así que ya no se evalúan ni se aplican en un Mac; la línea de comandos y el panel lo dicen y remiten a la auditoría. 1 prueba nueva.
- **Actualizar en macOS** descarga y verifica el paquete y ejecuta `install-mac.sh` (antes habría ejecutado el instalador de Linux). Las publicaciones anteriores no lo traen: en ese caso lo dice y no instala nada. 2 pruebas nuevas.
- La prueba en simulación del instalador de macOS ya no depende de si el equipo que la corre tiene Sentinel instalado.
- La prueba del instalador en macOS comprueba que con PIN no se reinstala ni desinstala sin escribirlo, y que una actualización autorizada sí termina.
- **Reinstalar o actualizar en macOS con PIN** ya no pide el PIN varias veces ni se queda a medias sin terminal: se comprueba una vez, se detiene el servicio y la referencia anterior se conserva con `baseline accept`.
- La prueba del instalador en macOS abre además cada página del panel, pulsa «Revisar ahora», envía una notificación y comprueba requisitos y alertas de prueba.
- En macOS el instalador deja **Sentinel** en Aplicaciones (abre el panel) y el desinstalador lo quita. 1 prueba nueva.
- **Los botones del panel funcionan en macOS:** en vez de `pkexec` (que no existe allí) usan `sudo` con una ventana de contraseña del sistema; el PIN sigue viajando por la entrada estándar. 4 pruebas nuevas.
- **Avisos en pantalla en macOS:** las alertas salen como notificaciones del sistema en la sesión de quien usa el equipo (antes no aparecía nada). El texto de la alerta viaja como dato, nunca dentro del guion, para que un atacante no pueda ejecutar nada. 2 pruebas nuevas.
- Las pruebas del horario del informe y de `status` simulan `systemd`; en la CI de Mac fallaban desde que existe el manejo con `launchd`.
- La prueba de «no reponer lo liberado» dependía de que el equipo tuviera `pfctl` y fallaba en Debian 12; ahora lo simula.
- **Panel, Ajustes → «Privacidad de red»:** muestra la MAC, la IP y si se envía el nombre; permite activar o apagar el cambio programado, elegir el intervalo, cambiar ahora y volver a la MAC de fábrica, con confirmación, PIN y clave de administrador. Si otro programa ya cambia la MAC, no deja activarlo y dice cuál. 4 pruebas nuevas.
- **Cambio programado de MAC e IP (Linux), apagado por defecto:** `sudo sentinel identidad activar --cada 2` y `desactivar`, con un temporizador de systemd. El primer cambio llega al cumplirse el intervalo y no se activa si otro programa ya cambia la MAC o la IP. Piden el PIN. 7 pruebas nuevas.
- **`sentinel requisitos` en macOS** comprueba `launchd`, el registro del sistema, `lsof`, `pf` y `ssh-keygen`; antes pedía instalar `systemd`, `iproute2` y otras piezas de Linux. 1 prueba nueva.
- **Informe del equipo en macOS:** usa `lsof`, `ps` y el registro del sistema para puertos, conexiones, accesos fallidos, shells reversas, túneles, cuentas, dueños y persistencia. Antes inventaba una conexión a partir de un error y daba por revisados paquetes, accesos y actualizaciones que no había mirado: lo que no se revisa en Mac ahora lo dice. 4 pruebas nuevas.
- **Detener e iniciar en macOS:** `launchd` responde antes de terminar, así que `sentinel iniciar` justo después de `detener` no hacía nada y el desinstalador fallaba al borrar carpetas en uso. Ahora se espera a que el servicio termine. Encontrado con la prueba real. 2 pruebas nuevas.
- **`sudo sentinel identidad rotar` y `restaurar` (Linux):** MAC aleatoria a través de NetworkManager e IP nueva por DHCP, sin enviar el nombre del equipo. Si no llega una IP o la puerta de salida deja de responder, vuelve sola a lo anterior; `restaurar` regresa a la MAC de fábrica y a los ajustes originales. Piden el PIN. 7 pruebas nuevas (con una red simulada).
- **`sentinel identidad estado` (Linux):** muestra la MAC en uso y la de fábrica, la IP, si se envía el nombre del equipo a la red y si otros programas ya cambian la MAC o la IP. Solo lee. 5 pruebas nuevas.
- **Hoja de ruta de privacidad de red:** rotación de MAC e IP dentro de Sentinel (fase 1) y modo discreto para anunciarse lo menos posible (fase 2), con sus límites.
- **Prueba real del instalador (`mac-instalar`):** en los cuatro equipos instala, comprueba que el servicio vigila y alerta, que revive si lo matan, que `detener`/`iniciar` y las tareas programadas funcionan, reinstala encima y desinstala sin dejar restos.
- **Instalador para macOS (`sudo ./install-mac.sh`) y desinstalador (`uninstall-mac.sh`):** instala en `/opt/sentinel`, escribe una configuración propia de Mac, programa las tareas, crea la referencia de integridad y arranca; respeta el PIN y rota los registros. 2 pruebas nuevas.
- El comando `sentinel` usa el Python que el instalador de macOS anota (uno que un usuario corriente no pueda cambiar), en vez del primero del PATH. En Linux no cambia nada. 1 prueba nueva.
- **Parada con PIN en macOS:** `launchd` no deja distinguir un apagado de una orden de detener ni negarse a ella, así que Sentinel avisa (gravedad alta) y sale, en vez de insistir y registrar un «intento de detener» crítico en cada reinicio. Es una protección más débil que en Linux. 1 prueba nueva.
- **`status`, `detener`, `iniciar`, el panel y el horario del informe funcionan en macOS** con `launchd`; antes mostraban errores de `systemctl`. Los señuelos figuran como no disponibles. En Linux no cambia nada. 2 pruebas nuevas.
- **Servicios en macOS (`launchd`):** definición de las cuatro tareas (monitor siempre encendido, revisión cada 30 minutos, informe semanal e informe del equipo) y cómo cargarlas, consultarlas y detenerlas. Python corre aislado y sin carpetas modificables por usuarios en el PATH. 5 pruebas nuevas.
- **Falsa alerta del agente SSH:** las versiones recientes de OpenSSH (la de macOS 26, y las nuevas de Linux) crean sockets en `~/.ssh/agent` en cada sesión y salían como alerta ALTA. Se ignoran la carpeta y los sockets; cualquier archivo que aparezca dentro se sigue avisando. 1 prueba nueva.
- **Prueba del monitor completo en macOS (`mac-monitor`):** lo arranca como administrador con las rutas reales, crea un programa de arranque, provoca accesos fallidos, ejecuta los comandos principales y exige que no haya errores.
- En macOS los registros y el estado quedan legibles para el grupo `admin` (allí no existe `adm`), para que el panel pueda leerlos. 1 prueba nueva.
- **Valores por defecto de macOS:** se vigilan sus rutas críticas (`/private/etc`, `LaunchDaemons`, `LaunchAgents`, tareas programadas, `/Users/*/.ssh`…), sus carpetas y registros web (Apache y Homebrew), y el señuelo ya no usa el 5900 («Compartir pantalla»). Lo que escribas en `sentinel.conf` sigue mandando. 1 prueba nueva.
- En macOS la página del cortafuegos explica que todavía no se administra (y que el bloqueo con `pf` sí funciona) en vez de pedir `ufw` o `iptables`. 1 prueba nueva.
- **Prueba real del bloqueo en macOS (`mac-bloqueo`):** conexiones IPv4 e IPv6 de verdad que deben cortarse al bloquear, seguir para las demás direcciones y volver al liberar o caducar.
- **Los bloqueos sobreviven a un reinicio en macOS:** el sistema olvida las reglas de `pf` al apagarse, así que el monitor repone los bloqueos vigentes (respetando los que liberaste desde la terminal). 2 pruebas nuevas.
- **Bloqueo de IP en macOS con `pf`:** Sentinel bloquea y libera atacantes en un ancla propia (`com.apple/sentinel`) sin tocar `/etc/pf.conf`, y corta las conexiones que la IP ya tenía abiertas. Si las reglas del equipo no incluyen esa ancla, avisa en lugar de fingir que bloqueó. 4 pruebas nuevas.
- La hoja de ruta marca como hecha la detección de fuerza bruta en macOS, probada en equipos reales de GitHub.
- **Prueba real de la fuerza bruta en macOS:** `mac-registro` deja de solo capturar muestras: en macOS 26 y 15 (Apple Silicon e Intel) provoca accesos fallidos de SSH, `sudo` y `su` mientras el detector de Sentinel escucha, y falla si no salen las alertas.
- **Fuerza bruta en macOS:** el detector de accesos lee el registro unificado (`log stream`) en lugar del journal: SSH (fuerza bruta, acceso tras intentos fallidos, root remoto), `sudo` y `su`. Solo acepta mensajes escritos por los programas del sistema (por su ruta completa), para que otro programa no pueda inventar ataques y provocar bloqueos. En Linux no cambia nada. 2 pruebas nuevas.
- **`su` fallido en macOS:** se reconoce el aviso «BAD SU» y se alerta igual que en Linux. 1 prueba nueva.
- La tarea `mac-registro` falla la clave de `sudo` con un usuario administrador y la de `su` con terminal, para ver lo que anota cada uno.
- La tarea `mac-registro` ya no se corta en el primer acceso fallido (era justo lo que debía provocar) y comprueba la clave del usuario de prueba.
- **Muestras reales del registro de macOS:** una tarea aparte de la CI (`mac-registro`) provoca accesos fallidos de SSH, sudo y su en macOS 26 y 15 y muestra lo que anota el sistema, para escribir el detector de fuerza bruta sobre datos reales.
- **Hoja de ruta (`ROADMAP.md`):** estado del porte a macOS, lo que falta por orden de importancia y cómo se prueba.
- **Inicio del porte a macOS:** la CI corre ahora las pruebas también en macOS (macOS 26 Tahoe y macOS 15 Sequoia, cada uno en Apple Silicon e Intel; Python 3.12, y 3.10 en Tahoe). macOS 14 y 13 ya no existen en GitHub Actions. Es informativo (`continue-on-error`) y no bloquea el resto: sirve para ver qué módulos dependen de Linux antes de reescribirlos.

- **Módulo `plataforma`:** un solo lugar donde se decide si el equipo es Linux o macOS y si existe `/proc`; los detectores preguntan ahí en vez de mirar el sistema por su cuenta. 3 pruebas nuevas.
- **Procesos sospechosos en macOS:** sin `/proc`, `hostcheck` lee los procesos con `ps` y sigue detectando mineros y programas que corren desde carpetas temporales (comparando `/tmp` con `/private/tmp`). El «ejecutable borrado» se queda solo en Linux, porque macOS no lo informa.
- **Archivos SUID en macOS:** el `find` de macOS no entiende `-perm /6000`, así que allí la búsqueda se hace en Python (mismas exclusiones: `node_modules`, `.git`, cachés, contenedores; no cruza de disco). Carpetas por defecto de Mac: `/usr`, `/bin`, `/sbin`, `/opt`, `/etc`, `/private/tmp`, `/Users`. 1 prueba nueva.
- **Puertos y conexiones en macOS:** `ss` no existe allí; se usa `lsof` y su salida se convierte al formato de `ss`, de modo que las alertas de puerto nuevo, puerto expuesto y conexión a puertos de troyanos funcionan igual. En macOS el monitor necesita correr como administrador para ver todos los procesos. 3 pruebas nuevas (con muestras escritas a mano; falta contrastarlas con un Mac real).
- **Cuentas en macOS:** se leen con `pwd` (el servicio de directorio) y siguen avisando de cuentas nuevas con acceso y de un segundo usuario con UID 0. «Cuenta sin contraseña» no se revisa en Mac (no hay `/etc/shadow`). 2 pruebas nuevas.
- **La revisión del equipo ya no se cae en macOS:** las revisiones que dependen de `/proc` (lectores de teclado y procesos ocultos, solo Linux) quedan desactivadas en Mac en lugar de fallar. USB y módulos del kernel todavía no se vigilan en Mac. 1 prueba nueva.
- Las pruebas del estado de la captura de paquetes simulan `AF_PACKET` y corren también en macOS. La captura real en Mac (con BPF) queda pendiente: hoy el panel la mostrará como no disponible.
- Las pruebas del instalador gráfico (`install-gui.sh`, con zenity y pkexec) se omiten en macOS: es el instalador de Linux. El de Mac (`.pkg` y `launchd`) queda pendiente.
- Las pruebas de falsos positivos de procesos simulan `/proc`, así que prueban la clasificación (binario borrado, reinicio pendiente, Sentinel no se reporta a sí mismo) igual en Linux y en macOS. En la CI de Mac, de las 8 pruebas que fallaban solo quedaban estas 3.
- **Sondeo de cambios para la vigilancia en vivo de macOS (`fim.cambios_rapidos`):** compara solo metadatos (tipo, permisos, dueño, tamaño, fecha, inodo) entre dos pasadas, sin leer ni calcular hashes, y respeta las exclusiones. En las carpetas ignora fecha y tamaño (cambian con cada archivo que entra o sale, aunque esté excluido, y provocarían revisiones de más). Es la base de la vigilancia en vivo sin `inotifywait`. 2 pruebas nuevas.
- **Vigilancia de archivos en vivo en macOS:** sin `inotifywait`, el monitor revisa cada 10 segundos (`[fim] poll_seconds`) qué archivos vigilados cambiaron y manda a comprobar solo esos, en vez de esperar la revisión periódica de 15 minutos. En Linux no cambia nada. 3 pruebas nuevas.

## [2.11.2] - 2026-11-16

### Corregido
- **Falso positivo de «shell reversa»:** un script que solo usa `/dev/tcp/127.0.0.1/...` (o `localhost`/`::1`) para esperar a un servicio local, como el que usa el bouncer de CrowdSec, ya no se marca como ALTO. Si el mismo comando trae un destino externo o un patrón clásico (`bash -i >`, `nc -e`, `socat exec`…), sigue alertando.
- Cuando sí alerta, el informe local ahora incluye el comando (recortado a 140 caracteres) para poder investigar sin abrir `/proc`. El correo no cambia. 2 pruebas nuevas.

## [2.11.1] - 2026-11-14

### Agregado
- **El informe del equipo revisa los dueños de lo crítico:** carpetas y archivos del sistema (`/var/lib/dpkg`, `/var/lib/apt`, `/etc/sudoers.d`, `/usr/bin`…) que no sean de root, o que cualquiera pueda escribir sin «sticky», salen como **ALTO**. Caso real que lo motivó: un `chown -R` equivocado dejó `/var` y dpkg/apt en manos de un usuario, que así podía llegar a root en la siguiente actualización. 4 pruebas nuevas.

## [2.11.0] - 2026-11-14

### Agregado
- **Página «Endurecimiento» en el panel:** cada medida con ✔/○/✖, qué hace, para qué sirve, riesgo y estado actual; eliges cuáles aplicar (perfil básico / recomendado / estricto), se confirma, pide administrador y PIN, y hay botón «Deshacer la última tanda».
- **Página «Primeros pasos»:** lista de lo que está listo y lo que falta (requisitos, PIN, correo, endurecimiento, IA) con un botón «Ir» a cada lugar; se abre sola la primera vez si falta algo y deja un aviso numérico en el menú.

- **Paquetes para las tiendas, probados en la CI:** AppStream (Centro de Software), repositorio APT firmado (`tools/crear-repo-apt.sh`, verificado con `apt` real, rechaza una firma alterada), Snap *classic* (`snap/`), Flatpak solo-panel en modo lectura (`packaging/flatpak/`) y la guía `packaging/PUBLICAR.md`. La CI instala, actualiza, quita y purga el `.deb` en Debian 12, Ubuntu 22.04 y 24.04 y corre las pruebas también en Debian 12.

### Seguridad
- El cliente HTTP del asistente de IA **nunca sigue redirecciones**: antes habría reenviado la clave de la API (cabecera) a otro servidor si el destino redirigía. Prueba incluida.

### Corregido
- Tailscale: su puerto UDP (41641) ya no se informa como «bloqueado por el firewall»: Tailscale lo abre por su cuenta y solo responde a pares autenticados (queda como «privada» con la explicación).
- Las pruebas del firewall ya no leen el `sentinel.conf` real del equipo que las ejecuta.
- `pyproject.toml` toma la versión del código (decía 2.1.0).

## [2.10.0] - 2026-11-14

### Agregado
- **Asistente de IA que explica cada detección** (opcional, apagado de fábrica). Botón «Explicar con IA» en cada evento y página «Asistente de IA» para configurarlo (`sentinel ia estado|configurar|probar|quitar`). Dos modos: **local** (Ollama en tu equipo, nada sale de aquí; es el predeterminado) o **api** (Anthropic u OpenAI/compatible, con tu propia clave).
- **Solo explica, nunca actúa:** el módulo no puede ejecutar programas; la respuesta es texto y el panel la pinta como texto. Siempre rotulada «generado por IA, puede equivocarse». Sin IA, sin red o con error se muestra una explicación fija.
- **Privacidad:** antes de enviar se ocultan IPs (v4/v6), correos, usuarios, nombre del equipo, rutas `/home/…` y cadenas que parecen claves; la respuesta se restaura solo en tu pantalla. El evento viaja como dato no confiable (puede traer texto de un atacante) y no puede cerrar la marca del prompt.
- La clave de la API se guarda en `/etc/sentinel/ia.key` (0640 root:adm, como los registros; el panel corre con tu usuario) y nunca en `sentinel.conf` ni en la lista de procesos; el modo local solo acepta direcciones de este equipo y la API solo https. Cambiar la configuración pide administrador y PIN.
- 13 pruebas nuevas.

## [2.9.1] - 2026-11-14

### Cambiado
- **El instalador (`install.sh`) ya no pide empezar con `sudo` ni instala en silencio.** Corre con tu usuario, detecta qué tiene tu equipo, lo muestra con ✔ / ✖, pregunta («¿Instalar lo que falta y después Sentinel?») y **solo si aceptas** pide tu contraseña de administrador y sigue. Si dices que no, no se instala nada (y sin Python 3 avisa que Sentinel no podría funcionar). `--si` instala sin preguntar (para automatizar) y sin terminal también continúa. 6 pruebas nuevas, con un `sudo` falso para que nunca instalen nada real.

## [2.9.0] - 2026-11-14

### Agregado
- **Endurecimiento guiado** (`sentinel endurecer plan|aplicar|revertir`). Catálogo de medidas explicadas en lenguaje claro (red, kernel, módulos poco usados, SSH, actualizaciones automáticas, volcados de memoria, auditoría) en tres perfiles acumulativos: básico, recomendado y estricto. Fuentes: CIS Benchmarks, Lynis y el Kernel Self Protection Project (no es una certificación). Pensado para equipos ajenos: **nada se aplica solo** (el plan es solo lectura), cada medida escribe archivos propios (drop-ins) y guarda una copia con manifiesto, una medida con comprobación que falla (`sshd -t`) se **deshace sola**, SSH solo con llave **no se aplica si nadie tiene una llave** (no te deja fuera) y `revertir` lo deja todo como estaba. Aplicar y revertir piden el PIN. El vigilante de archivos no reporta como ataque lo que Sentinel mismo cambia.
- **Requisitos** (`sentinel requisitos` y página «Requisitos» del panel): detecta solo qué tiene el equipo, lo marca con ✔ / ✖ / ○ (obligatorio, recomendado, opcional), pregunta y, si aceptas, instala lo que falta con apt, dnf, pacman o zypper pidiendo tu contraseña de administrador (sudo en la terminal, la ventana de clave del sistema en el panel). Nada se instala sin que lo aceptes.
- **Página «Correo e informes» en el panel**: configurar o cambiar el SMTP (con atajos para Gmail y Outlook y la explicación de la contraseña de aplicación), probarlo, quitarlo, elegir las horas del informe del equipo (`sentinel equipo --horario 08:00,16:00,23:00`, con un drop-in del temporizador que una actualización no pisa), activar o apagar el envío y mandar un informe ahora. La contraseña viaja por la entrada estándar, nunca en la lista de procesos ni en el panel.

## [2.8.4] - 2026-11-14

### Corregido
- **`sentinel status` dice lo mismo que el panel.** Empieza con el veredicto («PROTEGIDO» o «REQUIERE ATENCIÓN» y por qué), ya no cuenta ni lista los avisos que marcaste como revisados, y muestra la referencia de integridad sin necesitar sudo (antes decía «0 elementos · falta: baseline init» aunque existiera).

## [2.8.3] - 2026-11-14

### Corregido
- **Se podía saber qué es un paquete pero no si Sentinel los estaba detectando.** El estado de la captura (`packets_stats.json`) solo se escribía cuando había algo sospechoso que guardar; en una red tranquila quedaba horas sin actualizarse y el panel decía «captura apagada» con la captura funcionando. Ahora se escribe cada 5 s siempre.
- **El panel y `sentinel packets` muestran el estado real**: «Capturando ahora · N paquetes vistos · M escaneo(s) detectado(s) (sin novedades: es lo normal)», «Sin señal de la captura hace X» si el monitor se detuvo, o «Captura apagada» con el motivo (por ejemplo, sin permisos).

## [2.8.2] - 2026-11-14

### Corregido
- **Detener Sentinel con tu PIN ya no pone el panel en «Requiere atención».** El aviso «Sentinel fue detenido de forma autorizada» salía con gravedad *alta* y cada actualización o limpieza (que detienen el monitor) dejaba el resumen en naranja. Ahora es *baja*: queda en el historial pero no cuenta como alerta. Una parada **sin** PIN sigue siendo CRÍTICA.

## [2.8.1] - 2026-11-14

### Corregido
- **Actualizar el paquete ya no pisa `sentinel.conf`.** El archivo iba como «conffile» de dpkg y el propio Sentinel lo edita (`allow`, `config`, `smtp`): al actualizar a la 2.8.0 se reemplazó por el de fábrica y se perdieron la lista blanca y `notify_min` (quedó la copia en `sentinel.conf.dpkg-old`). Ahora el paquete instala solo un ejemplo en `/usr/share/sentinel/` y el `postinst` crea la configuración únicamente si no existe.
- **`sentinel smtp estado` sin sudo** decía «contraseña: falta» aunque `/etc/sentinel/smtp.pass` existe (solo root puede leerla). Ahora dice «guardada (solo root puede leerla)».

## [2.8.0] - 2026-11-14

### Agregado
- **Informe completo del equipo** (`sentinel equipo`): autenticación (journal), firewall con los **puertos abiertos a cualquier origen** y cómo cerrarlos, conexiones salientes por proceso, indicadores de shell reversa, procesos desde carpetas temporales, integridad de paquetes (`dpkg -V`), cuentas/sudoers/llaves SSH, persistencia, salud de CrowdSec y del resto de herramientas, túneles públicos, actualizaciones pendientes y los eventos de Sentinel de las últimas 24 h. Reúne y reemplaza los scripts sueltos `auditoria_red.sh` y `auditoria_extra.sh`. El resultado es ALTO / MEDIO / BAJO; solo ALTO y MEDIO suben el riesgo. No incluye el historial de comandos ni los argumentos de los procesos (el informe viaja por correo).
- **Correo por SMTP desde Sentinel** (`[smtp]`, `sentinel smtp estado|configurar|importar|probar|quitar`): sin depender del comando `mail`, con STARTTLS o SSL. La contraseña **no** va en `sentinel.conf` (lo lee el grupo `adm`): se guarda en `/etc/sentinel/smtp.pass` (0600, solo root). `sentinel smtp importar --desde ~/.msmtprc` reutiliza una configuración de msmtp sin volver a escribirla. Las alertas por correo usan SMTP si está configurado, con tope por hora (`email_max_per_hour`; las críticas siempre salen).
- **Temporizador `sentinel-equipo.timer`**: genera el informe a las 08:00, 16:00 y 23:00 y lo manda por correo. Con `Persistent=true`: si el equipo estaba apagado a esa hora, se ejecuta al encender (con el cron anterior esos informes se perdían).

### Corregido (falsos positivos)
- **Parar Sentinel durante `apt upgrade`** ya no es una alerta CRÍTICA de «intento de detener sin PIN»: apt/needrestart reinician servicios al actualizar. Sin una actualización en curso la alerta sigue igual. (El servicio `unattended-upgrade-shutdown`, siempre encendido en Ubuntu, no cuenta como actualización.)
- **Programas de desarrollo reemplazados mientras corrían** (`claude` o `node` actualizados con npm, proyectos .NET recompilados) ya no son «binario borrado» de gravedad alta: pasan a «reinicio pendiente». En `/tmp`, `/dev/shm`, `/var/tmp` y `/run/user` sigue siendo alta.
- **Respuestas UDP** a puertos donde el equipo tiene un programa (Meet/WebRTC/STUN de Google) ya no cuentan como «escaneo de puertos UDP»: antes bloqueaban 24 h una IP de Google. Un escaneo real a puertos sin nada escuchando se detecta igual.
- **Regla de firewall del loopback** (`Anywhere on lo`): ya no se informa como «abierta a cualquiera» (la etiqueta lleva «[N]» delante y no coincidía) ni al agregarla ni al quitarla.
- **Sentinel no se reporta a sí mismo**: sus archivos en `/opt/sentinel` que coinciden con el paquete oficial bajan a informativos (si no coinciden, el aviso se mantiene: alguien los tocó) y sus propios procesos no se analizan como sospechosos.

## [2.7.0] - 2026-11-01

### Agregado
- **«Esto es normal»**: botón en cada evento que lo acepta (lista blanca o referencia nueva) en vez de editar archivos; nunca se ofrece para ataques ni posibles puertas traseras. Con **modo aprendizaje** (`sentinel aprender 3`, o desde Ajustes) los puertos, USB y módulos nuevos se aceptan sin avisar durante unos días.
- **Vigilancia de los registros web** (nginx y apache): inyección SQL, ejecución de comandos (log4shell, `eval`, `<?php`), salida de carpeta (`../`), archivos secretos (`.env`, `.git`), escáneres, paneles de administración, ráfagas de 404 y fuerza bruta de inicio de sesión; con bloqueo temporal y explicación para niños de cada tipo.
- **Latido externo**: Sentinel avisa cada 5 min a un servicio de tu elección (healthchecks.io u otro, solo `https`) que sigue vivo; si se apaga a la fuerza, ese servicio te avisa al correo o al celular. También se configuran el correo y ntfy desde Ajustes.
- **Publicaciones firmadas con GPG**: el actualizador exige la firma de `SHA256SUMS` cuando el equipo trae la clave pública del autor (que viene en el paquete ya instalado, no en la descarga). `tools/crear-clave-de-publicacion.sh` crea la clave y `SENTINEL_SIGN_KEY=… packaging/make-release.sh` firma.
- **ClamAV y reglas YARA** opcionales para las carpetas web (si ya están instalados), con tope de archivos por revisión; se incluyen reglas YARA básicas.
- **Verificación contra el paquete oficial** (como `debsums`): un archivo del sistema que coincide con el de su paquete baja a informativo.
- **Horas de silencio** (sin avisos en pantalla de noche, salvo críticos) y eventos **«resueltos»** que dejan de contar en el resumen y los informes.
- **Ícono en la barra del sistema** (AppIndicator) con el color del estado; se inicia solo.
- **Varios servidores en un panel**: página *Servidores* que consulta por SSH, con tus llaves y solo en lectura, el resumen de otros Sentinel (`sentinel resumen --json`).

## [2.6.3] - 2026-11-01

### Corregido
- Al actualizar con `apt` teniendo un PIN, el PIN se pregunta **una sola vez** (antes salía «PIN de Sentinel:» dos veces y la primera, sin explicación, parecía un cuelgue). Si se omite con Enter, no se vuelve a preguntar.

## [2.6.2] - 2026-11-01

### Corregido
- Al actualizar con `apt` teniendo un PIN, la pregunta del PIN ahora se ve claramente en la terminal, se puede omitir con Enter y no espera más de 2 minutos (antes quedaba esperando sin explicar y la instalación parecía colgada).

## [2.6.1] - 2026-11-01

### Corregido
- **Informes sin ruido**: con los eventos reales de un equipo de pruebas, los avisos de gravedad media o más bajaron de 79 a 0 (todo era ruido propio). Cambios: los puertos UDP altos que cambian solos al reiniciar (syncthing, chrome, timesyncd) ya no son «puerto nuevo»; un puerto nuevo que solo escucha en local es gravedad baja; `acpid` no se marca como lector de teclado; un cambio en `/etc/ufw/user*.rules` es gravedad baja (el módulo Firewall avisa con detalle qué regla cambió y deja en alta lo que abre un puerto a cualquiera); y el informe cuenta solo hallazgos reales (sin pruebas, arranques ni paradas del monitor).
- **Informe y eventos más claros**: «eliminado» ahora dice qué significa (el archivo ya no existe: se borró o se reemplazó) y el informe junta los eventos repetidos de una misma carpeta en una sola fila (antes salían 21 líneas por 7 archivos).
- Las copias antiguas de los servicios de Sentinel que el paquete reemplaza se aceptan en la referencia al actualizar, así no se vuelven a avisar cada hora como «eliminadas» (y bajan a gravedad baja con su explicación).

## [2.6.0] - 2026-11-01

### Cambiado (solo diseño; no se quitó ninguna función)
- **Menú lateral con hamburguesa**: se recoge a solo íconos (con la sección y el nombre al pasar el cursor), recuerda tu elección y en pantallas angostas es un cajón que se abre y se cierra.
- **Tablero de gráficos** en Resumen: tarjetas con mini-gráfica de 7 días, actividad por hora, **dona por gravedad**, **barras por módulo**, IPs más activas, servicios y eventos recientes, en una cuadrícula ordenada de 12 columnas.
- Barra superior fija, tablas con encabezado fijo y columnas ordenadas, contenedores con el mismo espacio y tamaño, insignias más sobrias y tema claro/oscuro más calmo.
- Corregido: los botones y campos con `hidden` (por ejemplo «Quitar PIN» sin PIN) se veían igual.

## [2.5.1] - 2026-11-01

### Corregido
- Si se instala una versión nueva con `apt` o el instalador mientras el panel está abierto, el panel **se reinicia solo** con el código nuevo (antes seguía con el viejo y rechazaba las acciones nuevas, como guardar el PIN).

## [2.5.0] - 2026-11-01

### Agregado
- **PIN de protección** (se configura en *Ajustes*): sin él no se puede detener Sentinel (`sentinel detener`, `systemctl stop`), desinstalarlo (`apt remove`, `uninstall.sh`), cambiar ajustes, ampliar la lista blanca, aceptar cambios de integridad, liberar IPs ni aplicar cambios al firewall. Se guarda como hash PBKDF2-SHA256 con sal; 5 errores seguidos bloquean 10 minutos; cada intento deja una alerta. Si alguien ordena detener el servicio sin PIN, el monitor **sigue vigilando** y lanza una alerta crítica. Límite: quien ya es root puede apagar cualquier programa a la fuerza (`kill -9`); el PIN cierra las vías normales y deja rastro.
- **Detección de puertas traseras con desofuscación**: reconstruye texto partido (`'ev'.'al'`), `chr()`, `\x65`, comentarios dentro de palabras y base64/gzip anidados antes de buscar firmas, detecta funciones elegidas por la petición, `preg_replace /e`, decodificadores anidados y puntúa señales de ofuscación. Probado sin falsos positivos sobre 4000 archivos PHP reales.
- Política de polkit (`org.sentinel.policy`) para que el sistema recuerde la clave unos minutos.

### Cambiado
- Menos contraseñas: guardar los ajustes del firewall pide la clave una sola vez (antes una por ajuste), el plan se actualiza solo y se quitó el botón «Actualizar (pide clave)».

## [2.4.0] - 2026-11-01

### Agregado
- **Aviso en la esquina inferior derecha** (propio, con GTK): aparece unos segundos y se cierra solo, y un aviso nuevo reemplaza al anterior. Si no hay GTK, se usa la notificación normal del escritorio. Se elige con `notify_style`.
- Panel: página **Ajustes** para activar o apagar los señuelos y configurar los avisos (gravedad mínima, dónde aparecen, segundos visibles, ventana grande).
- Eventos: los filtros de gravedad muestran cuántos eventos hay en cada nivel, se filtran al instante y hay un selector de **módulo**.

### Corregido
- Los cambios en los servicios de Sentinel (`/etc/systemd/system/sentinel-*`, enlaces `*.wants`) durante su propia actualización salían como eventos de gravedad alta; ahora quedan informativos.

## [2.3.0] - 2026-11-01

### Agregado
- **Exposición real** en el módulo Firewall: cruza lo que escucha el equipo con lo que permite el firewall y dice, puerto por puerto, si se alcanza desde afuera, con el programa y un consejo (por ejemplo, hacer que un servicio escuche solo en 127.0.0.1).
- **Detección de Docker**: los puertos que publica Docker en todas las interfaces saltan el firewall; ahora se detectan, se marcan como lo más grave y se avisa cuando aparece uno nuevo.
- **Aplicar a prueba con reversión automática**: el panel aplica el plan con 90 s para confirmar; si no confirmas, el firewall vuelve solo a como estaba (`sentinel firewall aplicar --probar 90`, `confirmar`, `restaurar`).
- **Puertos limitados por origen** (`restrict = 22=100.64.0.0/10|203.0.113.7`), **perfiles listos** (estación, web, servidor) y **límite de intentos al SSH** (`ssh_limit`, ufw limit).
- **Aviso de cambios externos**: si alguien agrega o quita reglas del firewall sin pasar por Sentinel, se registra un evento (alto si abre un puerto a cualquiera).

## [2.2.0] - 2026-11-01

### Cambiado
- **Avisos menos molestos**: las alertas salen como notificación en la esquina de la pantalla y se cierran solas (8 s; las graves 15 s, configurable con `notify_seconds`). La ventana grande ya no aparece por defecto (`popup_min = never`; se puede activar).

### Agregado
- **Módulo Firewall**, separado de la detección: deja abiertos desde afuera solo los puertos que configures (por defecto 80 y 443) y cierra el resto, con **ufw** o **iptables** (`sentinel firewall estado|plan|aplicar|config`). Mantiene el puerto de SSH si el equipo sirve SSH (tus conexiones ssh de despliegue hacia otros servidores son salientes y no se tocan), nunca cierra nada si el tráfico saliente no está permitido y guarda una copia de las reglas antes de cambiar.
- El panel del firewall se recarga solo cada 5 s, muestra la antigüedad de la información (en rojo si pasa de 3 min), tiene botón **↻ Recargar** y el monitor lee el firewall cada 60 s (`refresh_seconds`).
- Panel: menú lateral en dos grupos, **Sentinel · detección** y **Firewall · puertos** (páginas *Puertos* y *Reglas y ajustes*, con plan, aplicar y configuración).

### Seguridad
- **Sentinel ya no abre puertos**: se eliminó la opción `--exponer-senuelos` y la regla de cortafuegos que permitía los puertos señuelo. La instalación y la actualización apagan los señuelos y borran las reglas `sentinel-senuelo` que dejaron versiones anteriores.

## [2.1.1] - 2026-10-30

### Seguridad
- **Los señuelos (honeypot) ya no se activan solos**: la instalación no abre ningún puerto nuevo. Se activan a propósito con `sudo systemctl enable --now sentinel-honeypot` o `./install.sh --exponer-senuelos`. Si ya estaban activos, la actualización no los toca.

### Corregido
- Los cambios en los archivos de Sentinel durante su propia actualización ya no se muestran como alertas (quedan como informativos) y la nueva versión se acepta como referencia de integridad.
- El panel no podía leer `events.jsonl` creado por versiones anteriores (dueño `root:root`) y mostraba la lista de eventos vacía; ahora se corrige el grupo `adm` al escribir y al actualizar el paquete.

## [2.1.0] - 2026-10-30

### Agregado
- **Expedientes de atacantes** (SQLite): por cada IP, de dónde viene (país, ciudad, red, empresa), cuántos intentos hizo y de qué tipo, usuarios y puertos probados, paquetes enviados y su historial de bloqueos y liberaciones.
- **Ubicación geográfica** con lector MMDB en Python puro (DB-IP / GeoLite2, offline) y consulta opcional a RIPEstat/RDAP, con caché de 30 días.
- **Captura y análisis de paquetes** propia (AF_PACKET, sin dependencias): escaneos de puertos SYN y UDP, escaneos sigilosos (NULL/FIN/XMAS), inundación SYN y ping masivo, con bloqueo automático.
- **Explicaciones en lenguaje sencillo** («como para un niño») de cada tipo de ataque y de cada tipo de paquete, con semáforo de peligro y recomendaciones.
- Panel: páginas **Atacantes** (con liberar y bloquear) y **Paquetes** (qué es un paquete, glosario, últimos sospechosos). Comandos `sentinel attackers`, `attacker`, `packets` y `bans ban`.

- **Actualizaciones:** el panel detecta cuando hay una versión nueva publicada en GitHub y ofrece instalarla con un botón. Se descarga solo de las publicaciones del repositorio, se exige que la huella SHA-256 coincida y que el paquete sea Sentinel con la versión anunciada; el panel se reinicia solo. `sentinel update [--instalar]`. Desactivable con `[update] check = no`.

### Seguridad
- El lanzador `sentinel` ya no carga código de la carpeta actual ni de `PYTHONPATH` (usa `python -I`). Antes, ejecutar `sudo sentinel` dentro de una carpeta con un paquete falso llamado `sentinel` lo ejecutaba como administrador.

### Corregido
- Los paquetes de la interfaz local (tipo de enlace 772) no se interpretaban.

## [2.0.0] - 2026-10-30

Reescritura completa de Sentinel-JSR (v1).

### Agregado
- Vigilante de integridad de archivos con referencia SHA-256, permisos y dueño; vigilancia en vivo (inotify) y detección de SUID/SGID nuevos.
- Detección de puertas traseras web y shells inversas en carpetas de aplicaciones.
- Detección en vivo desde el journal: fuerza bruta (SSH, sudo, su), acceso exitoso tras ataque y escaneo de puertos.
- Puertos señuelo en un proceso aislado y sin privilegios.
- Detectores del equipo: puertos nuevos, procesos desde carpetas temporales, binarios borrados, mineros, lectores de teclado, USB, módulos del kernel, cuentas y procesos ocultos.
- Auditoría de postura con 16 revisiones y su comando de arreglo.
- Panel gráfico local (tema oscuro y claro) y ventanas emergentes de alerta.
- Bloqueo temporal con CrowdSec, firewalld, ufw o iptables.
- Instalación automática de dependencias (apt, dnf, pacman, zypper), instalador con ventanas, paquete `.deb` y descarga verificada por SHA-256.

### Corregido respecto a la v1
- El reemplazo de archivos críticos por renombre (como hacen `useradd` y `vipw`) ya se detecta.
- La IP del atacante se extraía mal y el bloqueo nunca se aplicaba.
- El arranque dependía de un `/etc/rc.local` inexistente; ahora usa systemd.
