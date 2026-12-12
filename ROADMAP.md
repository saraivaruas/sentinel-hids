# Hoja de ruta

Estado de la privacidad de red, del porte de Sentinel a macOS y de lo que viene después. Lo ya publicado está en el [historial de cambios](CHANGELOG.md).

**Leyenda:** ✅ hecho y probado en la CI · 🟡 en parte · ⬜ pendiente

## Plan de corrección y avance (revisión del 2026-12-05)

Revisión completa del código en cuatro frentes: motor de detección, panel y línea de órdenes con privilegios, macOS, e instalación y actualización.

- **Prioridad:** las fases van en orden. Dentro de cada fase, lo primero es lo más grave.
- **Detalle de los fallos de seguridad:** queda fuera del repositorio hasta que estén corregidos.
- **Al terminar cada punto:** sus pruebas nuevas pasan en la CI y se anota en el [historial de cambios](CHANGELOG.md).

### Fase A: seguridad urgente (versión 2.12.6)

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| A.1 | 🟡 | Cadena de confianza de las actualizaciones | Ninguna clave privada en GitHub: la Release y el repositorio APT se firman en el equipo del autor. La clave pública va en el repositorio y en el `.deb`, se aceptan varias claves para poder cambiarla sin dejar fuera a nadie, y sin clave instalada no se actualiza. Hecho y publicado en la 2.12.6, firmada con la clave actual; el repositorio APT, con las dos. La clave ya no está en la CI (secretos borrados el 2026-12-05). La 2.12.7, publicada el 2026-12-05, es la primera firmada solo con la clave nueva. Antes se probó en un equipo real la actualización desde la 2.12.6 con su propio actualizador automático, sin pedir el PIN. Falta, cuando los equipos tengan la 2.12.6 o posterior, retirar y revocar la clave anterior. |
| A.2 | 🟡 | Vigilancia de archivos a prueba de archivos especiales | Solo leer archivos regulares (sin seguir enlaces, sin bloquearse), con topes de lectura, de tiempo y de memoria en el monitor y en los servicios. Hecho, con vigilancia de tiempo dentro del propio monitor y pasos del bucle aislados ante errores; probado con simulaciones. |
| A.3 | 🟡 | Permiso del PIN de un solo uso | El permiso que se concede para reiniciar el monitor o actualizar se retira al terminar y no sirve para otras órdenes. Hecho; la actualización desde la 2.12.5 se probó en un equipo real, sin pedir el PIN ni dar la alerta de intento de detener. Falta el proceso real de un PIN que no sea de apt (abajo). |
| A.4 | 🟡 | Actividad de paquetes comprobada | Bajar la gravedad de un cambio solo si el archivo coincide con el del paquete instalado; nunca para la configuración ni el código de Sentinel. Hecho, también para los procesos de apt, los archivos de configuración de los paquetes y los servicios que activa apt; probado con simulaciones, falta un `apt upgrade` real. |
| A.5 | ✅ | Procesos de macOS con su ruta real | La ruta del ejecutable sale del sistema (`proc_pidpath`), no del nombre que declara el proceso; también para las excepciones de confianza. Hecho y probado con simulaciones; su prueba real (la ruta del propio proceso, leída con `proc_pidpath`) pasa en la CI en macOS 15 y 26, Apple Silicon e Intel, también con el Python incluido. |
| A.6 | 🟡 | Cortafuegos | Bloqueos siempre por delante de lo permitido (iptables); estado real de ufw y de pf; modo prueba obligatorio y comprobación de la sesión actual al limitar SSH; guardar al confirmar. Hecho y probado con simulaciones; falta probarlo en un servidor real (ufw, iptables y SSH) y en un Mac. Más adelante: una cadena propia para los bloqueos, inmune a reglas de otros programas. |
| A.7 | 🟡 | Rutas de macOS bien clasificadas | `/private/etc/...` con la misma gravedad que `/etc/...`; LaunchDaemons y LaunchAgents como altos. Hecho y probado con simulaciones; falta comprobarlo en un Mac. |
| A.8 | ✅ | Publicación desde la etiqueta | Tarball con `git archive` desde lo versionado y un único `.deb` por versión: el repositorio APT usa el de la Release, con `tools/publicar-apt.sh`. Estrenado en la 2.12.6. |
| A.9 | ✅ | Publicar 2.12.6 | Publicada el 2026-12-05, con A.1–A.8 y los arreglos de falsas alarmas. Antes se probó en un equipo real la actualización desde la 2.12.5, tal como la hace la actualización automática. |

### Fase B: detección más completa (Linux y macOS) (versión 2.12.7)

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| B.1 | 🟡 | Revisión profunda que sí se ejecute | Fecha de la última guardada en disco, con aviso si no termina. Hecho y probado con simulaciones; falta verla correr en un equipo real tras un reinicio. |
| B.2 | 🟡 | Huella que no se engaña con la fecha | Comparar también `ctime`; en archivos grandes, una huella parcial. Hecho y probado con simulaciones; falta medir en un equipo real la primera revisión tras actualizar, que recalcula todo una vez. |
| B.3 | 🟡 | Más lugares de persistencia | Crontabs de usuarios, arranque de shells, systemd de usuario, autoarranque, udev, apt, módulos PAM y `.ssh` de cuentas de servicio; exclusiones web solo dentro de la web. Hecho en Linux y probado con simulaciones. Visto en un equipo real al actualizar a la 2.12.7: 258 archivos entraron a la referencia con un solo aviso informativo. Falta llevar lo mismo a macOS. |
| B.4 | 🟡 | Shells inversas y procesos sospechosos en cada revisión | Llevar al monitor la comprobación que hoy solo hace el informe de equipo; programas borrados fuera de paquetes como altos. Hecho y probado con simulaciones; falta verlo en un Mac real y tras actualizar un programa de fuera de los paquetes. |
| B.5 | 🟡 | Detectar también lo que viene de la red local | Las redes protegidas deciden solo si se bloquea, no si se avisa. Hecho en la captura de paquetes, los registros web, UFW y los señuelos, y probado con simulaciones y con los bloqueos reales de UFW de un equipo; falta verlo unos días en un equipo con contenedores. |
| B.6 | 🟡 | SSH con su configuración efectiva | Leer lo que realmente aplica `sshd` (`sshd -T`), incluidos keyboard-interactive y PAM, en la auditoría y en el endurecimiento. Hecho y probado con simulaciones; falta comprobar `sshd -T` en un servidor real y los valores por defecto en un Mac. |
| B.7 | 🟡 | Avisos que no tapan avisos | Envío en cola, sin frenar a los detectores; agrupar ráfagas de avisos altos; repetir lo crítico con intervalo creciente; tope de avisos en pantalla; rotación de registros por tamaño. Hecho y probado con simulaciones; falta verlo unos días en un equipo real. La base de incidentes sigue sin WAL a propósito: el panel la lee sin permiso de escritura. |
| B.8 | 🟡 | Referencia sin carreras | Candado y fusión al escribir; «Esto es normal» acepta solo lo listado; vigilancia en vivo sin falsas carpetas nuevas y con las raíces que aparecen después. Hecho y probado con simulaciones; falta verlo unos días en un equipo real. |
| B.9 | 🟡 | Rendimiento con referencias grandes | Índice en memoria por carpeta; una sola revisión completa programada; FSEvents en macOS en lugar del sondeo. Hecho: con 193 000 entradas, una tanda en vivo baja de unos 25 s a menos de 0,1 s de CPU. En macOS, FSEvents vigila las carpetas y kqueue los archivos sueltos; si FSEvents falla, se vuelve al sondeo. Al relanzar la vigilancia, en Linux y en macOS, el vigilante nuevo arranca antes de soltar el viejo. Falta verlo en un Mac real: la CI `mac-monitor` lo prueba en macOS 15 y 26. |
| B.10 | 🟡 | Captura y registros web | Fragmentos e IPv6 con cabeceras de extensión, escaneos repartidos en una /64, registros detrás de un proxy (`X-Forwarded-For` de proxies conocidos) y formato `vhost_combined`; tope de memoria por IP. Hecho y probado con simulaciones; falta verlo con tráfico real (`nmap -f`, IPv6) y detrás de un proxy real. Bloquear la /64 entera queda pendiente: hoy se bloquean las direcciones vistas. |
| B.11 | 🟡 | Robustez del bucle principal | Ningún error de un paso (disco lleno, por ejemplo) detiene el monitor; cursor del journal entre reinicios. Hecho y probado con simulaciones y con el journalctl real; falta verlo en una actualización real del paquete. |

### Fase C: instalación y actualización confiables (versión 2.12.8)

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| C.1 | 🟡 | Actualización atómica con vuelta atrás | Copiar a una carpeta nueva, comprobar y cambiar; volver a la anterior si el monitor no arranca. Linux y macOS. Hecho: la versión nueva se prueba con el Python del equipo antes de instalarla; tras instalar se espera el latido del monitor hasta 3 minutos y, si no llega, se vuelve a la anterior y se avisa; los instaladores preparan la carpeta nueva aparte y la cambian de golpe. Probado con simulaciones; falta verlo en una actualización real y en un Mac. Pendiente: si falla la instalación misma (no el arranque) no se vuelve atrás, y tras volver atrás con el `.tar.gz` las unidades de systemd quedan las de la versión nueva. |
| C.2 | 🟡 | Avisar cuando una actualización falla | Alerta con el motivo (firma, descarga o instalación) y último intento visible en el panel y en `status`. Hecho, también si hubo que volver a la versión anterior (crítico si no se pudo volver); probado con simulaciones. Rige desde la actualización siguiente a la versión que lo traiga: falta verlo en una actualización real. |
| C.3 | 🟡 | Actualizar con el mismo formato con que se instaló | Anotar el origen (.deb, tarball, Snap, Mac) y respetarlo; sin dependencias recomendadas en servidores. Hecho: cada instalador anota su forma en `/opt/sentinel/origen` (en los equipos anteriores se deduce) y `status` la muestra; la actualización usa solo ese formato (si la publicación no trae el `.deb` de un equipo `.deb`, falla con un mensaje claro en vez de cambiar de formato), con Snap no hace nada, el instalador del `.tar.gz` corre sin instalar paquetes del sistema y los `apt-get` van sin dependencias recomendadas. Probado con simulaciones; rige desde la actualización siguiente a la versión que lo traiga. |
| C.4 | 🟡 | `sentinel doctor` | Origen de la instalación, instalaciones mezcladas, clave y su caducidad, último intento de actualización; reparar lo que se pueda. Hecho: `sentinel doctor` revisa (solo lectura, también en `--json`) el origen, los restos de otra forma de instalación, la clave, el llavero de APT, las actualizaciones y el monitor; `sudo sentinel doctor --reparar` (con el PIN) quita el enlace sobrante, las copias viejas de los servicios y las carpetas sobrantes, y pone al día el llavero de APT, anunciando cada acción y volviendo a comprobar justo antes de tocar; las carpetas no se borran si la instalación no está sana. También revisa quién puede escribir en el programa (`/opt/sentinel`, lo que tiene dentro y las carpetas de arriba, con sus ACL), y la reparación deja solo de root la carpeta del programa; las de arriba solo se avisan. Probado con simulaciones y en solo lectura en un equipo real; la CI `mac-instalar` comprueba en macOS que doctor da el programa por bueno y marca como fallo una ACL que se hereda en `/opt` (falta ver su primera corrida). Falta probar la reparación en un equipo real y en un Mac. |
| C.5 | 🟡 | El `.deb` no acepta archivos ajenos | Al actualizar, aceptar solo los archivos del paquete con su huella; nunca la configuración. Hecho: el `.deb` trae un manifiesto con la huella SHA-256 de cada archivo y el postinst usa `sentinel baseline paquete`, que acepta solo lo que coincide con él (más los enlaces de sus servicios, las copias viejas que retira, los archivos que la versión nueva ya no trae y las cachés de Python verificadas); nunca `/etc/sentinel`. Lo ajeno o alterado sigue avisando. Probado con simulaciones y con el `.deb` real armado y abierto; rige desde la actualización a la versión siguiente a la que lo traiga: falta verlo en una actualización real. |
| C.6 | 🟡 | Señuelos de Linux con su propia configuración | Como en macOS: archivo legible por el servicio de señuelos, con sus puertos y su dirección. Hecho: `sudo sentinel senuelos activar` deja en `/etc/sentinel/senuelos.conf` una copia validada de `[honeypot]` (en Linux y en macOS) y reinicia el servicio, que la lee; `desactivar` la quita y `estado` avisa si `sentinel.conf` cambió y no está aplicado. Hasta activarlos de nuevo, los equipos que actualicen siguen con los valores de fábrica, como antes. Probado con simulaciones; falta verlo en un equipo real con los señuelos encendidos. |
| C.7 | 🟡 | Rotación de la clave antes del 2029-11-13 | Clave nueva aceptada solo si viene firmada por la instalada; mismo resultado con `gpg` y con el verificador propio. Hecho: al actualizar, una clave que el equipo no conoce solo se acepta si viene certificada por una clave vigente suya (renovar o retirar una clave sí se acepta); en Linux la firma debe pasar `gpg` y el verificador propio, que ahora comprueba las autofirmas como `gpg`; `make-release.sh` se niega a armar una publicación que los equipos rechazarían; `tools/crear-clave-de-publicacion.sh` certifica la clave nueva y `tools/renovar-clave.sh` alarga la caducidad sin cambiar de clave; los equipos Linux avisan 180 días antes de que caduque la clave. Probado con simulaciones y con las firmas reales de la 2.12.6 y la 2.12.7; rige desde la actualización siguiente a la versión que lo traiga. Falta renovar las claves (caducan el 2029-11-13 y el 2029-12-04) y retirar la vieja (A.1). |
| C.8 | ✅ | install.sh fuera de Ubuntu y Debian | Sin systemd, sin grupo `adm`, RHEL sin EPEL; nunca instalar paquetes sin preguntar en la actualización automática. Hecho: los paquetes del sistema solo se instalan con un «sí» en la terminal o con `--si` (sin terminal, como en la actualización automática de la 2.12.7, no se instala ninguno); se instalan de uno en uno y lo que falta (RHEL sin EPEL) se explica sin detener la instalación; iptables en lugar de firewalld; se crea el grupo `adm` si falta; sin systemd termina bien y explica qué lanzar a mano. Probado con simulaciones y en un contenedor Debian sin red y sin `adm`; la CI lo prueba en Fedora, Rocky 9, Arch, openSUSE Tumbleweed y Debian 12 sin `adm`, y su primera corrida pasó en las cinco. En esa corrida fallaron las pruebas en macOS (la simulación se detenía sin `groupadd` y el bash 3.2 de Mac leía mal una variable): corregido, y ya pasan en la CI. Fuera de alcance: Alpine (sin gestor apk). |
| C.9 | 🟡 | Desinstalar del todo | Autoarranque de la bandeja y polkit en Linux; gancho de desinstalación en el Snap; pf y permisos en macOS. Hecho: `uninstall.sh` borra el autoarranque de la bandeja y la política de polkit, y al desinstalar (también con `apt remove`) se cierran los íconos de la bandeja; quitar el snap quita los bloqueos y guarda las copias con un gancho `remove` (con PIN, `sentinel-hids pin verificar` antes; si no, solo las copias) que nunca hace fallar la desinstalación; en macOS se sueltan las referencias que Sentinel tomó de pf (`pfctl -X`, solo las del arranque actual) y se borra el permiso «Acceso total al disco» de Sentinel.app, explicando cómo quitar a mano el del Python. Probado con simulaciones; la CI quita el snap de verdad y pasa (amd64 y arm64, classic y devmode); falta probarlo en un Mac real. |
| C.10 | 🟡 | Topes de tiempo en las revisiones programadas | Y revisar el latido del monitor antes que el resto. Hecho: la revisión periódica mira el latido antes de cargar nada más y avisa también si falta o está dañado durante 10 minutos; la revisión, el informe y el informe del equipo llevan un tope propio (20, 20 y 12 min) que avisa y las cierra, antes que el corte silencioso de systemd y también en macOS, donde launchd no tiene tope; el snap revisa el latido cada 30 minutos (tarea `revision`) y sus tareas llevan `start-timeout`. La actualización y el cambio de MAC/IP no llevan tope propio (cortarlas a la mitad sería peor). Probado con simulaciones; el snap se arma y se instala en la CI (amd64 y arm64); falta un Mac real. |

### Fase D: pruebas automáticas que cubran lo importante (versión 2.12.8)

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| D.1 | ✅ | Shellcheck que falle de verdad | Incluidos los scripts de macOS. Hecho: los 28 scripts de shell (se buscan por su primera línea) pasan shellcheck sin avisos y la CI falla con cualquiera; su sintaxis se comprueba también con el bash 3.2 de macOS en un trabajo que bloquea, y una prueba rechaza lo que ese bash no entiende. Probado en la CI (shellcheck 0.9 en Ubuntu y bash 3.2 en macOS 15). |
| D.2 | ✅ | Actualizar de la versión anterior a la nueva | En un contenedor con systemd: .deb a .deb y tarball a .deb, revisando servicios, señuelos y clave. Hecho, directamente en las máquinas Ubuntu 22.04 y 24.04 de GitHub, que tienen systemd: se instala la última publicada (verificada) con su .deb o con su .tar.gz, se le pone encima el .deb nuevo como lo hace el actualizador y se revisan el monitor con la versión nueva, los señuelos, los temporizadores, la clave y el llavero, la configuración, los bloqueos, las unidades viejas, la integridad y que en `/opt/sentinel` solo escriba root. Su primera corrida encontró que, al pasar del `.tar.gz` al `.deb`, un usuario normal podía reescribir una caché de Python del programa (corregido en la 2.12.8); desde entonces pasa en las cuatro combinaciones. |
| D.3 | ✅ | Firma real en la CI | Verificar un `SHA256SUMS.asc` de prueba con `gpg` y con el verificador propio. Hecho: un trabajo de la CI baja la firma de la última publicación y la verifica con `gpg` y con el verificador propio por separado; los dos deben aceptarla y rechazar el archivo alterado. Además, las pruebas de firma ya no se saltan en la CI si falta `gpg`: fallan. Pasa en la CI. |
| D.4 | ✅ | Más sistemas | Python 3.13 y 3.14; Fedora; macOS sin «continuar aunque falle» y con el Python incluido. Hecho: Python 3.13 y 3.14 en Ubuntu 24.04; la suite en un contenedor de Fedora con su Python y un usuario normal; las pruebas de macOS ya bloquean, y corren también con el Python del .pkg (Apple Silicon e Intel, con su huella comprobada). Una prueba vigila que la CI mantenga todo esto. Pasa en la CI: Python 3.8, 3.10, 3.12, 3.13 y 3.14 en Ubuntu, el de Fedora y macOS 15 y 26 (Apple Silicon e Intel), también con el Python del .pkg. |
| D.5 | ⬜ | Exigir el flujo de paquetes para fusionar a `main` | |
| D.6 | ✅ | Pruebas de `despedida` | Hecho: la prueba del .deb en la CI (Debian 12, Ubuntu 22.04 y 24.04) pone un bloqueo, un cambio que deshacer y un ícono de bandeja falso; al quitar el paquete comprueba las copias en `/var/backups`, que el bloqueo ya no figura y que no queda la bandeja, y al purgar, que las copias siguen. En el contenedor no hay cortafuegos, así que el bloqueo solo se simula. Pasa en la CI en las tres imágenes. |

### Fase E: macOS a la par

Se suma a «Qué falta para publicar la versión de Mac» (M.1–M.7), más abajo.

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| E.1 | ⬜ | Siempre el Python incluido | También al instalar desde el código; nunca el de Apple ni el de python.org. |
| E.2 | ⬜ | Rutas fijas para todo lo que corre como administrador | El panel no depende de `/usr/local/bin`. |
| E.3 | ⬜ | «Acceso total al disco» para un ejecutable propio | Comprobar que lo tiene y avisar si falta; indicar cómo retirarlo al desinstalar. |
| E.4 | ⬜ | Cortafuegos pf | La excepción de Tailscale solo en su interfaz; estado real de pf. |
| E.5 | ⬜ | Firma de programas | Distinguir firmas ad hoc de las de un desarrollador (Team ID) y la notarización. |
| E.6 | ⬜ | Captura en todas las interfaces y solo lo entrante | |
| E.7 | ⬜ | Menos ruido | Homebrew, conexiones salientes propias de macOS, auditoría sin avisos de privacidad del sistema. |
| E.8 | ⬜ | Persistencia propia de macOS | Elementos de inicio (BTM), perfiles, plugins de autorización y extensiones del sistema. |
| E.9 | ⬜ | Permisos de privacidad (TCC) | Quién tiene Accesibilidad, Monitoreo de entrada, Grabación de pantalla y «Acceso total al disco». |
| E.10 | ⬜ | Versión mínima declarada | macOS 13, comprobada por el instalador. |

### Fase F: más potencia

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| F.1 | ⬜ | Procesos en tiempo real | eBPF o auditd en Linux y Endpoint Security en macOS, para ver lo que dura segundos. |
| F.2 | ⬜ | Binarios del sistema contra el gestor de paquetes | `debsums` o `rpm -Va` periódicos, incluidos los módulos PAM. |
| F.3 | ⬜ | Rootkits del núcleo | Núcleo marcado (`tainted`) y módulos ocultos. |
| F.4 | ⬜ | Evidencia fuera del equipo | Cada evento enviado al momento a otro equipo, para que un intruso con root no pueda borrarlo. |
| F.5 | ⬜ | Comportamiento | Primer acceso desde un país nuevo, la misma cuenta probada desde muchas IP y primer uso de `sudo`. |
| F.6 | ⬜ | nftables y firewalld | Hasta entonces, negarse con un mensaje claro en lugar de aplicar reglas. |
| F.7 | ⬜ | Contención | Aislar el equipo, detener un proceso y cortar sus conexiones, con PIN. |
| F.8 | ⬜ | Registro de las acciones de administración y exportación forense | |
| F.9 | ⬜ | Paquetes RPM y PKGBUILD | |
| F.10 | ⬜ | Despliegue escalonado y paquetes reproducibles | Con atestaciones de origen. |

## Privacidad de red (Linux)

Dos objetivos: cambiar cada cierto tiempo la MAC y la IP del equipo, y anunciarse lo menos posible en la red.

**Límite que no se puede saltar:** ningún equipo conectado es invisible. El router o el switch ven su MAC y su tráfico, y quien esté en la misma red puede encontrarlo con un barrido ARP. Lo que sí se puede es no anunciar el nombre, no contestar a sondeos, no ofrecer puertos y cambiar de identidad.

### Fase 1: rotación de MAC e IP

Reemplaza a los scripts sueltos (`change-mac.sh` y `change-ip.sh`).

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| 1.1 | 🟡 | `sentinel identidad estado` | Solo lee: interfaz, MAC actual y de fábrica, IP, si se envía el nombre del equipo y si hay otros programas rotando. Probado en un equipo real; sus pruebas simuladas pasan en la CI. |
| 1.2 | 🟡 | `sentinel identidad rotar` y `restaurar` | MAC aleatoria a través de NetworkManager y dirección IP nueva por DHCP, sin enviar el nombre. Si la red deja de responder, vuelve sola a lo anterior. **Probado en un equipo real** (adaptador USB `r8152`) una vez apagado el gancho de `macchanger`; sus pruebas simuladas pasan en la CI. |
| 1.3 | 🟡 | Rotación programada | `activar` y `desactivar`, cada cuántas horas, con un temporizador de systemd. Apagado por defecto. **Probado en un equipo real**: activado, y el primer cambio automático (MAC e IP) llegó a las dos horas con la red respondiendo. En la CI solo pasa con un sistema simulado. Un cambio falló por tiempo agotado el 30 de noviembre, al cerrarse la sesión, y se volvió a la identidad anterior. |
| 1.4 | 🟡 | Retirar los scripts antiguos | `sudo sentinel identidad retirar` (con confirmación y copia) y `devolver`. `retirar` **probado en un equipo real**; `devolver` solo con archivos de ejemplo. Sus pruebas simuladas pasan en la CI. |
| 1.5 | 🟡 | Apartado en Ajustes del panel | «Privacidad de red»: estado, activar o apagar, intervalo, «Cambiar ahora» y volver a la MAC de fábrica. Hecho y visto en el navegador; sus pruebas simuladas pasan en la CI; falta usar sus botones en un equipo real. |

La IP se obtiene por DHCP: no se inventa una al azar, porque puede chocar con la de otro equipo o quedar fuera del rango de la red.

### Fase 2: discreción en la red

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| 2.1 | 🟡 | Revisión de lo que delata al equipo | Solo lee: nombre por DHCP, LLMNR, mDNS, NetBIOS, SSDP, puertos abiertos, respuesta a ping y anuncios de programas (Syncthing, por ejemplo). Comando `sentinel discrecion`, probado en un equipo real sin permisos de administrador; falta con ellos. Sus pruebas simuladas pasan en la CI. |
| 2.2 | 🟡 | No anunciarse | Apagar LLMNR, mDNS y Avahi y no enviar el nombre. Pruebas simuladas en la CI; aplicado en un equipo real, donde `systemd-resolved` y Avahi dejaron de anunciar. Falta probar `revertir` allí. Chrome y Syncthing siguen anunciándose: son ajustes de cada programa. |
| 2.3 | 🟡 | No contestar a ping | Solo la petición de eco en IPv4 e IPv6; ARP y el descubrimiento de vecinos se mantienen. Afecta también al ping desde la VPN y el propio equipo. En un equipo real con `ufw` se deshacía solo; corregido y probado con un sistema simulado. Falta comprobar el arreglo en un equipo real. |
| 2.4 | ⬜ | Entrada cerrada | Con el módulo cortafuegos: nada abierto desde fuera, sin respuesta a lo no pedido. |
| 2.5 | 🟡 | Modo discreto | `sentinel discrecion aplicar` y `revertir`: aplica 2.2 y 2.3 y se puede deshacer. Aplicado en un equipo real (ahí apareció el fallo del ping). Falta sumar 2.4 y probar `revertir`. |
| 2.6 | 🟡 | Apartado en Ajustes del panel | «Modo discreto en la red»: hallazgos, elegir medidas y deshacer. Hecho y visto en el navegador; sus pruebas simuladas pasan en la CI; falta usar sus botones en un equipo real. |

### Fase 3: más adelante

| N.º | Estado | Pieza |
|---|---|---|
| 3.1 | ⬜ | Wi-Fi: MAC distinta por red y búsqueda de redes con MAC aleatoria |
| 3.2 | ⬜ | Lo mismo en macOS |

## Porte a macOS

«Probado en la CI» significa que pasan las pruebas automáticas en los equipos macOS de GitHub Actions (macOS 26 Tahoe y 15 Sequoia, Apple Silicon e Intel). Ninguna pieza se da por buena como producto hasta probarla en un Mac real.

«Probado en la CI» se marca solo cuando la prueba real de esa pieza pasó en GitHub. 🟡 incluye lo escrito y probado solo con simulaciones, o cuya prueba real aún no termina.

## Base del porte a macOS

| Estado | Pieza |
|---|---|
| ✅ | La CI corre las pruebas en macOS |
| ✅ | Módulo `plataforma` (decide si es Linux o macOS) |
| ✅ | Procesos sospechosos con `ps` |
| ✅ | Archivos SUID |
| ✅ | Puertos y conexiones con `lsof` |
| ✅ | Cuentas del sistema |
| ✅ | USB y extensiones del núcleo y del sistema |

## Paridad con Linux

| N.º | Estado | Pieza | Detalle |
|---|---|---|---|
| 1 | ✅ | Vigilancia de archivos | En vivo por sondeo cada 10 s, con las rutas críticas de macOS. |
| 2 | ✅ | Fuerza bruta | Lee el registro unificado: SSH, `sudo` y `su` (`mac-registro`). |
| 3 | ✅ | Bloqueo de IP | Con `pf`, repuesto tras reiniciar (`mac-bloqueo`). |
| 3b | ✅ | Administrar puertos del cortafuegos | Con `pf`: plan, aplicar a prueba, confirmar y restaurar; probado con conexiones reales (`mac-bloqueo`). |
| 4a | ✅ | Servicio e instalador | `install-mac.sh` y `launchd`: instalar, detener, iniciar, desinstalar y protección con PIN (`mac-instalar`). |
| 4b | 🟡 | Instalador `.pkg` | Autónomo (su Python y el icono compilado), probado en los cuatro tipos de Mac (`mac-instalar`). Ya no se genera sin la clave de firma y hay un trabajo de GitHub que lo arma con ella (falta probarlo). Firmado y notarizado desde GitHub (trabajo `mac-firma`, 9-dic-2026: Apple lo aceptó y se instaló en macOS 15). Falta probarlo en un Mac real y publicarlo. |
| 4c | ✅ | Icono en la barra de menú | Se compila, lee el estado y queda corriendo (`mac-instalar`). Falta verlo en un Mac con pantalla. |
| 5 | ✅ | Captura de paquetes | Con BPF; detecta un escaneo real (`mac-captura`). |
| 6 | ✅ | Configuración, `status` y requisitos propios de macOS | Probados con el servicio instalado. |
| 7 | ✅ | Panel | Páginas, acciones, avisos y aplicación en Aplicaciones probados (`mac-instalar`). Falta ver la ventana de contraseña en un Mac con pantalla. |
| 8 | ✅ | Informe del equipo y auditoría | Todas las secciones propias de macOS, probadas (`mac-instalar`). |
| 9 | ✅ | Señuelos | Con usuario propio sin privilegios; probados (`mac-instalar`). |
| 10 | 🟡 | Actualizaciones | Usan el instalador de Mac, que las versiones publicadas ya incluyen; falta probar la actualización en un Mac real. La actualización **automática** de la 2.12 es solo de Linux: en macOS no está activada. La firma ya se comprueba en el Mac sin `gpg`, con un verificador propio, y sus pruebas pasan en la CI de macOS. |
| 11 | ✅ | Endurecimiento guiado | Aplicar y revertir probado en los cuatro tipos de Mac (`mac-instalar`). FileVault solo se revisa. |
| 12 | 🟡 | Ventana grande de alerta y PIN sin terminal | Con ventanas del sistema; falta verlas en un Mac con pantalla. |
| 13 | ⬜ | API y app de iOS | La app solo acompaña: alertas, estado de los equipos y bloquear o liberar IPs. iOS no permite que una app vigile el sistema. |

## Qué falta para publicar la versión de Mac

En este orden.

| N.º | Estado | Paso | Depende de |
|---|---|---|---|
| M.1 | ⬜ | Primera instalación en un Mac con pantalla: ventanas de contraseña, PIN y alerta, icono, «Acceso total al disco» y un Mac sin las herramientas de Apple (con el `.pkg`) | Un Mac real |
| M.2 | ⬜ | Corregir lo que aparezca en M.1 | M.1 |
| M.3 | ✅ | Membresía de Apple Developer | Activa desde el 9-dic-2026 (vence el 9-dic-2027) |
| M.4 | ✅ | Certificados «Developer ID Application» y «Developer ID Installer» | M.3 |
| M.5 | ✅ | Firmar (también los programas del Python incluido) y notarizar el `.pkg` desde GitHub, con los certificados guardados como secretos | M.4 |
| M.6 | 🟡 | Publicar la versión con el `.pkg` firmado: el trabajo `mac-firma` ya lo agrega a la publicación (`-f tag=vX.Y.Z`); falta hacerlo con la 2.12.10 | M.2 y M.5 |
| M.7 | ⬜ | API y app de iOS (punto 13) | Proyecto aparte; publicarla requiere M.3 |

## Cómo se prueba

- **GitHub Actions con macOS:** pruebas automáticas en cada subida. No tiene pantalla interactiva.
- **Mac en la nube, por horas:** para lo que exige un equipo real (permisos como «Acceso total al disco», barra de menú, instalador, simulador de iPhone y TestFlight).
- Publicar la app de iOS requiere una cuenta de Apple Developer.
