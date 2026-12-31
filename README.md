# Sentinel — detector de intrusiones para Linux (HIDS)

[![tests](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml/badge.svg)](https://github.com/saraivaruas/sentinel-hids/actions/workflows/tests.yml)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-green.svg)](LICENSE)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue)
![Linux](https://img.shields.io/badge/plataforma-Linux-lightgrey)
![Sin dependencias](https://img.shields.io/badge/dependencias%20de%20Python-0-brightgreen)

**Sentinel** es un **sistema de detección de intrusiones para el equipo (HIDS)** de código abierto para Linux: vigila la **integridad de archivos**, detecta **puertas traseras web (webshells)**, **fuerza bruta**, **escaneo de puertos** y **procesos sospechosos**, tiene **señuelos (honeypots)**, bloquea atacantes de forma temporal y te avisa con **ventanas de alerta** y un **panel gráfico**. Escrito en Python: el motor usa solo la librería estándar (el aviso en la esquina y el ícono de la bandeja usan GTK si tu sistema lo tiene; si no, los avisos salen por `notify-send`). 🇬🇧 [English version](README.en.md). 🍎 ¿Tienes un Mac? Hay una [versión para macOS en pruebas](#instalar-en-macos-nuevo-en-pruebas).

![Panel de Sentinel](docs/panel-resumen-oscuro.png)

> Reemplaza a «Sentinel-JSR» (v1, scripts de shell). Se instala solo, con sus dependencias, en Ubuntu/Debian, Fedora/RHEL, Arch y openSUSE.

> **Se buscan colaboradores.** Puedes ayudar probando Sentinel en tu distribución o en un Mac, mejorando la detección o la documentación. Si quieres empezar, mira los [issues para una primera contribución](https://github.com/saraivaruas/sentinel-hids/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) o los que [piden ayuda](https://github.com/saraivaruas/sentinel-hids/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22); si tienes una idea o encontraste un error, [abre un issue](https://github.com/saraivaruas/sentinel-hids/issues/new/choose). Los cambios entran por *pull request* (guía en [CONTRIBUTING.md](CONTRIBUTING.md)).

## Firewall (módulo aparte)

Sentinel detecta y avisa; el **módulo Firewall** decide qué puertos quedan abiertos. Se configura en `[firewall]` de `sentinel.conf` (o en el panel, grupo «Firewall») y funciona con **ufw** o **iptables**:

```bash
sentinel firewall plan                      # muestra qué se cerraría y qué se abriría (no cambia nada)
sudo sentinel firewall aplicar              # lo aplica, guardando antes una copia de las reglas
sudo sentinel firewall config allow_tcp 80,443,8443
```

El panel muestra la **exposición real** (incluidos los puertos de Docker, que saltan el firewall), aplica los cambios **a prueba** (si no confirmas en 90 s vuelve atrás solo), permite limitar puertos a ciertos orígenes (`restrict`), elegir un perfil (`profile`) y avisa si alguien cambia las reglas por fuera de Sentinel.

Por defecto solo quedan abiertos el **80 y el 443**, más el puerto de SSH si este equipo sirve SSH. Las conexiones ssh que haces *desde* este equipo hacia otros servidores (despliegues) no se ven afectadas, y no se aplica nada si el tráfico saliente está bloqueado.

## Qué bloquea y qué solo avisa

Sentinel **bloquea direcciones IP, nada más**. Todo lo demás lo detecta y te avisa, pero **no toca tus archivos ni detiene procesos**.

**Bloquea una IP por 24 horas** (con CrowdSec, firewalld, ufw o iptables) cuando:

| Qué hace la IP | Umbral por defecto (configurable) |
|---|---|
| Adivina contraseñas (SSH, sudo, su) | 5 intentos fallidos en 10 minutos (`[auth] fail_threshold`) |
| Escanea puertos | 12 puertos distintos en 60 segundos, visto en el registro del cortafuegos (`[auth] scan_ports`) |
| Escanea puertos despacio, a propósito, para no cruzar el umbral de arriba | 20 puertos distintos en 24 horas (`[auth] scan_ports_lento` / `scan_horas_lento`); 0 en cualquiera de los dos lo apaga |
| Escaneo con paquetes (SYN, UDP, sigiloso NULL/FIN/XMAS) | según `[packets]`; necesita la captura de paquetes (root) |
| Inundación de conexiones (SYN flood) o ping masivo | más de 300 intentos o 100 pings en 10 segundos |
| Toca un señuelo | cualquier conexión (solo si activaste los señuelos) |

**Nunca bloquea** tu red local, el equipo mismo (loopback) ni Tailscale (`protect_private`): avisa igual y lo dice en la nota. Con `protect_private = no` esa excepción desaparece y tu red local y Tailscale se bloquean igual que cualquier otra IP — solo quedan sin bloquearse, siempre, pase lo que pase: este mismo equipo (la IP con la que sale a internet ahora mismo) y su puerta de enlace (el router), para no perder el acceso a la red ni a uno mismo por un falso positivo. Las conexiones a señuelos y los escaneos desde la red local o Tailscale quedan además en el expediente del atacante (`[allow] expediente_red_local = no` para que no). Las IP de tu lista blanca (`[allow] ips`) avisan siempre, pero solo se bloquean ante un ataque que exige una **conexión completa** (tocar un señuelo, ejecutar comandos en la web, inyección SQL, salirse de la carpeta, buscar archivos secretos o un escáner de vulnerabilidades); los escaneos e inundaciones solo avisan (y quedan en el expediente), porque su IP de origen se puede falsificar para dejarte fuera, y las contraseñas fallidas y las ráfagas de páginas inexistentes también solo avisan, para que no te quedes fuera de tu propio servidor por equivocarte de clave. También puedes bloquear o liberar una IP a mano (a mano tampoco se bloquean las IP protegidas ni las de la lista).

**Solo avisa** (sin bloquear nada):

| Qué detecta | Gravedad típica |
|---|---|
| Archivos del sistema cambiados, nuevos o borrados (`/etc/passwd`, `sudoers`, SSH, cron, servicios, llaves…), permisos abiertos y SUID nuevos | alta / crítica |
| Puertas traseras web (webshells) en `/var/www/html` | crítica |
| Ingreso exitoso después de muchos intentos fallidos, o ingreso remoto como root | crítica / alta |
| Procesos desde `/tmp`, con el ejecutable borrado, mineros de criptomonedas, conexiones a puertos de troyanos | media / crítica |
| Puertos nuevos en escucha, lectores de teclado no esperados, USB nuevos, módulos del kernel, cuentas nuevas o sin contraseña, procesos ocultos | media / crítica |
| Cambios en el firewall hechos por fuera de Sentinel, y puertos que Docker publica saltándose el firewall | media / alta |

**Qué cierra puertos.** Eso no lo hace el detector sino el **módulo Firewall** (ver arriba): deja abiertos solo lo que configures y cierra el resto.

**PIN de protección.** En *Ajustes* puedes registrar un PIN. Con PIN, para detener Sentinel, desinstalarlo, cambiar sus ajustes, ampliar la lista blanca, aceptar cambios de integridad o aplicar cambios al firewall hay que escribirlo (el panel y los comandos lo piden; `apt remove` y `uninstall.sh` también). Se guarda como hash, 5 errores seguidos bloquean 10 minutos y cada intento sin PIN deja una alerta crítica; si alguien ordena detener el servicio sin PIN, **Sentinel sigue vigilando**.

**Límites.** El escaneo de puertos solo se ve si el cortafuegos registra los bloqueos o si la captura de paquetes está activa. Quien ya es root puede apagar cualquier programa a la fuerza (por ejemplo `kill -9`): el PIN cierra las vías normales, avisa y deja rastro, pero no es una barrera absoluta. Si el monitor deja de latir, un temporizador aparte te avisa.

## Dónde conseguirlo

| Vía | Qué instala | Estado |
| --- | --- | --- |
| **APT** (Debian, Ubuntu, Mint…) | Todo: motor, panel, temporizadores. Repositorio firmado; `LEEME.txt` del repositorio trae las 4 líneas de instalación. | Listo (`tools/crear-repo-apt.sh`) |
| **Snap** (`sentinel-hids`, *classic*) | Todo, con servicios del snap. Requiere aprobación de Canonical para *classic*. | Se compila y prueba en la CI |
| **Flatpak** | Solo el panel, en modo lectura (el motor necesita ser root y Flatpak no lo permite). | Se compila en la CI |

**Revisión del snap:** el snap revisa cada 30 minutos que el monitor siga latiendo, como el temporizador de Linux (y corta con aviso las revisiones que se traben).

**Quitar el snap:** `sudo snap remove sentinel-hids` quita los bloqueos de IP y guarda en `/var/backups/sentinel-cambios-*` las copias para deshacer los cambios. Si tienes PIN, primero ejecuta `sudo sentinel-hids pin verificar` (da un permiso de 5 minutos) y luego `sudo snap remove sentinel-hids`. Sin ese paso, el PIN solo se puede pedir en una ventana de tu sesión de escritorio (si la hay); si no se escribe, se guardan las copias pero los bloqueos quedan puestos, porque la desinstalación del snap no se puede impedir.

Cada cambio se prueba instalando, actualizando, quitando y purgando el `.deb` en Debian 12, Ubuntu 22.04 y Ubuntu 24.04 (`tests/paquete/probar.sh`). Pasos para publicar en cada tienda: [`packaging/PUBLICAR.md`](packaging/PUBLICAR.md).

## Asistente de IA (opcional)

Explica cada detección en lenguaje sencillo y sugiere qué hacer. **Solo explica**: no bloquea, borra ni cambia nada, y sus respuestas pueden tener errores. Viene apagado.

- **Local (predeterminado):** usa [Ollama](https://ollama.com) en tu equipo (`ollama pull llama3.2`); no sale ningún dato.
- **API en la nube:** con tu propia clave (Anthropic u OpenAI/compatible). Antes de enviar se ocultan IPs, correos, usuarios, nombre del equipo y cadenas que parecen claves.
- Configúralo en el panel («Asistente de IA») o con `sudo sentinel ia configurar --modo local`. Sentinel no tiene telemetría ni envía nada por su cuenta.

## Conector para Claude: que nadie controle tus equipos sin permiso

En el panel (`sentinel ui`) → **Asistente de IA** → **Conectar con Claude** hay un botón para Claude Code y otro para Claude Desktop. También por comando, en cada equipo con Sentinel donde uses Claude:

```bash
claude mcp add --scope user sentinel -- sentinel mcp
```

(`sentinel mcp --como-conectar` explica también Claude Desktop.) Después puedes preguntar: «¿alguien puede estar controlando mi equipo?».

Claude puede ver las sesiones abiertas, los accesos remotos que están escuchando (SSH, escritorio remoto, AnyDesk…), las señales de intrusión, los eventos, los atacantes y el estado de los servidores agregados en el panel.

Límites, a propósito:
- **Solo lee.** No sirve para manejar equipos ni cambia nada. Si hace falta actuar, propone un comando (de una lista cerrada) que ejecutas tú, con tu clave y tu PIN.
- No abre puertos: Claude arranca el conector en tu propio equipo. A los demás servidores se entra por SSH con tus llaves y un único comando de lectura.
- IPs, usuarios, nombre del equipo, rutas personales y claves se ocultan antes de entregarlos (`--sin-ocultar` para verlos). Lo que Claude lee viaja a su proveedor.
- Claude no vigila solo: revisa cuando se lo pides. La vigilancia continua y los avisos siguen siendo de Sentinel.

## Menos ruido y actualizaciones (desde la 2.12)

Después de actualizar a la 2.12, cada equipo decide en el panel, página **Excepciones**:

1. **Programas y carpetas de confianza** (vienen vacíos). El botón «Agregar Claude» configura Claude Code y Claude Desktop.
2. **Modo trabajo**, antes de instalar o cambiar cosas en el equipo.
3. **Actualizaciones automáticas**, encendidas de fábrica: solo instalan publicaciones firmadas (`[update] auto = no` para apagarlas).

Quien tenga una versión anterior debe actualizar **una vez** (`sudo apt update && sudo apt install --only-upgrade sentinel`, o el botón «Actualizar» del panel); desde entonces llegan solas.

Antes de instalar una versión nueva, Sentinel prueba su código con el Python del equipo; después espera a que el monitor arranque con ella y, si no arranca, vuelve solo a la versión anterior y te avisa. El resultado del último intento se ve en `sentinel status` y en el panel. Esto rige desde la actualización siguiente a la versión que lo trae.

## Novedades de la 2.9: endurecimiento, requisitos y correo desde el panel

- **`sentinel endurecer`**: endurecimiento guiado en tres perfiles (básico, recomendado, estricto). `plan` solo lee y explica; `aplicar` hace copia y comprueba; `revertir` lo deshace. Nunca te deja fuera (SSH solo con llave exige que ya haya una llave) y lo que Sentinel cambia no se reporta como ataque.
- **`sentinel requisitos`** y la página **Requisitos**: marca con ✔/✖ lo que ya tiene tu equipo y, si aceptas, instala lo que falta pidiendo tu contraseña de administrador.
- **Correo e informes** en el panel: configura el SMTP, cambia las horas del informe y mándalo cuando quieras, sin tocar la terminal.

## Novedades de la 2.8: informe del equipo y correo por SMTP

- **`sentinel equipo`**: una foto completa de seguridad del equipo (autenticación, firewall y **puertos abiertos a cualquier origen**, conexiones salientes por proceso, shell reversa, integridad de paquetes, cuentas, persistencia, CrowdSec, túneles y los eventos de Sentinel). El informe HTML/texto queda en `/var/lib/sentinel/informes/` y el temporizador `sentinel-equipo.timer` lo genera a las 08:00, 16:00 y 23:00 (si el equipo estaba apagado, al encender).
- **Correo por SMTP**: `sudo sentinel smtp configurar` (o `sudo sentinel smtp importar --desde ~/.msmtprc`) y `sentinel smtp probar`. Sirve para las alertas y para el informe. La contraseña vive en `/etc/sentinel/smtp.pass` (solo root), nunca en `sentinel.conf`. Con Gmail: `smtp.gmail.com`, puerto 587 y una *contraseña de aplicación*.
- **Menos falsos positivos**: parar Sentinel durante `apt upgrade`, programas de desarrollo actualizados mientras corren, respuestas UDP de Meet/WebRTC y la regla del loopback del firewall ya no generan alertas graves; Sentinel tampoco se reporta a sí mismo. Detalle en el CHANGELOG.

## Novedades de la 2.7

- **«Esto es normal» y modo aprendizaje**: aceptas un aviso con un botón (pide tu PIN) y, al instalar programas nuevos, `sentinel aprender 3` acepta los puertos, USB y módulos nuevos sin avisar durante 3 días. Los ataques nunca se «aceptan».
- **Registros web**: si tienes nginx o apache, Sentinel lee sus registros de acceso (`[weblog]`) y bloquea 24 h a quien ejecuta comandos, inyecta SQL, busca `.env`/`.git`, usa escáneres o prueba contraseñas en tu login.
- **Latido externo** (`[alerts] heartbeat_url`): un servicio como healthchecks.io te avisa si Sentinel deja de latir, aunque lo apaguen a la fuerza.
- **Actualizaciones firmadas**: crea tu clave con `tools/crear-clave-de-publicacion.sh`; los equipos que traen su clave pública solo aceptan publicaciones firmadas.
- **Antivirus y YARA** opcionales, verificación contra el paquete oficial, **horas de silencio**, eventos **resueltos**, **ícono en la barra del sistema** y página **Servidores** para ver otros Sentinel por SSH (solo lectura).

## Qué detecta

| Detector | Qué hace | Gravedad típica |
|---|---|---|
| **Integridad de archivos** | Referencia SHA-256 + permisos + dueño de `/etc/passwd`, `shadow`, `sudoers`, SSH, PAM, cron, servicios, `/usr/local/bin`, llaves `authorized_keys`, etc. Detecta archivos nuevos, modificados, eliminados, enlaces redirigidos, permisos abiertos y **SUID/SGID nuevos**. Vigila en vivo (inotify) carpetas completas, así que detecta el reemplazo de archivos que hacen `useradd` o `vipw`. | alta / crítica |
| **Puertas traseras web** | En carpetas web (`/var/www/html`) revisa los archivos nuevos o modificados contra firmas de webshells y shells inversas, **incluso ofuscadas**: reconstruye texto partido (`'ev'.'al'`), `chr()`, `\x65`, comentarios dentro de palabras y base64/gzip anidados, y puntúa señales de ofuscación. No es infalible ante código hecho a medida. | crítica |
| **Ataques en vivo** | Lee el journal: fuerza bruta SSH/sudo/su, acceso exitoso tras intentos fallidos, root remoto y **escaneo de puertos** (bloqueos del cortafuegos). | alta / crítica |
| **Señuelos** (opcionales) | Puertos falsos (2222, 2323, 3390, 5900, 60009) sin servicio real, en un proceso sin privilegios y aislado. **Vienen apagados** porque abren puertos; se activan desde *Ajustes* o con `sudo sentinel senuelos activar`. Quien se conecta queda registrado y bloqueado. Sus puertos se cambian en `[honeypot]` de `sentinel.conf` y se aplican con `sudo sentinel senuelos activar`, que deja una copia validada en `/etc/sentinel/senuelos.conf` para el servicio sin privilegios. | alta |
| **Sitios web** | Lee los registros de nginx/apache: inyección SQL, ejecución de comandos, `../`, archivos secretos, escáneres, paneles de administración, ráfagas de 404 y fuerza bruta del login. Bloquea la IP. | alta |
| **Equipo** | Puertos nuevos en escucha o que pasan de local a públicos, procesos que corren desde `/tmp`, con el ejecutable borrado o con nombre de minero, conexiones a puertos de troyanos, lectores de teclado no esperados, USB, módulos del kernel, cuentas nuevas, UID 0 duplicado, cuentas sin contraseña, procesos ocultos y SUID nuevos. | media / crítica |
| **Postura** | `sentinel audit`: 16 revisiones de configuración con su arreglo (cortafuegos, SSH, permisos web, parámetros del kernel, actualizaciones, credenciales con permisos abiertos…). | — |

**Respuesta.** Los atacantes se bloquean de forma **temporal** (24 h) con CrowdSec o ufw; nunca la red local ni Tailscale, y la lista blanca solo ante un ataque de conexión completa (ni por escaneos ni por contraseñas fallidas). A diferencia de la v1, **no detiene procesos ni modifica tus archivos**.
**Avisos.** Registro JSONL privado, journal, aviso en la esquina de la pantalla (y, si lo activas, una ventana grande de alerta) y, opcionalmente, correo o celular (ntfy). Un aviso que se repite igual se anota una sola vez por hora; lo que es un estado fijo (un archivo cambiado, un puerto, una cuenta nueva) una vez por semana; y una alerta crítica que sigue igual vuelve a avisar a la hora, a las 6 horas y después cada 24 horas, diciendo cuántas veces se calló. El correo, el celular y las ventanas salen en segundo plano (un servicio caído no frena la vigilancia) y en pantalla no salen más de 8 avisos por minuto: el resto llega como un solo «y N avisos más».

**Avisos de alerta.** Los avisos salen en la **esquina inferior derecha** de tu pantalla y se cierran solos a los pocos segundos (`notify_seconds`, 8 por defecto; las graves 15), así no molestan. Quedan en el historial de notificaciones de tu escritorio. Si prefieres una ventana grande con el botón **Abrir panel**, actívala con `popup_min = high`. Funciona desde el servicio (root) hacia tu sesión gráfica, X11 o Wayland. Prueba con `sentinel test`.

## Expedientes de atacantes y paquetes

Cuando alguien ataca, Sentinel no solo lo bloquea: **abre un expediente** de esa IP y lo explica como si se lo contaras a un niño.

- **De dónde viene:** país, ciudad, empresa y red (archivo local DB-IP o servicios públicos RIPEstat/RDAP; `geo_mode` en `[intel]`; offline = no sale nada de tu equipo).
- **Cuántos intentos hizo y de qué tipo:** adivinar contraseñas, probar usuarios o llaves, escaneo de puertos, escaneo sigiloso, inundación de timbres (SYN flood), ping masivo, caer en un señuelo. Con los usuarios y los puertos que probó.
- **Paquetes:** captura de red propia (sin `tcpdump`, necesita root) que mira solo lo no solicitado —intentos de conexión, paquetes raros, pings— y los clasifica («toc-toc», «portazo», «árbol de Navidad»…). No guarda el contenido, solo quién, a qué puerta y de qué clase.
- **Qué hizo Sentinel:** bloqueo de 24 horas, historial de bloqueos y liberaciones (quién y cuándo). Puedes **liberar** o **bloquear** una IP desde el panel o con `sentinel bans unban|ban IP`.
- **Explicado fácil:** para cada cosa, «qué es», «para qué sirve» y «¿es peligroso?» con semáforo (🟢 🟡 🔴), más una página «Paquetes» con un glosario.

```bash
sentinel attackers                 # lista con riesgo, lugar e intentos
sentinel attacker 203.0.113.9      # expediente completo, explicado fácil (--tecnico: sin explicaciones)
sentinel packets                   # qué es un paquete y los últimos sospechosos
sentinel bans ban 203.0.113.9 --horas 24
```

![Expediente de un atacante](docs/panel-atacantes.png)
![Qué es un paquete](docs/panel-paquetes.png)

La captura de paquetes se verificó con tráfico real en un contenedor (`tools/prueba_captura_real.py`). Se desactiva con `[packets] enabled = no`. Privacidad: en modo en línea la IP del atacante se consulta a RIPEstat/RDAP; los expedientes se guardan 90 días.

## Panel gráfico

Se abre desde el menú de aplicaciones («Sentinel») o con `sentinel ui`, como una ventana de aplicación. Funciona sin internet: es una página local que solo escucha en `127.0.0.1` y exige una llave que se guarda en `~/.config/sentinel/ui_token`. Al navegador no se le pasa la llave sino un permiso de un solo uso; si cierras y vuelves a abrir el panel, ábrelo de nuevo con `sentinel ui`.

- **Resumen:** estado de la protección (Protegido, Para revisar, Requiere atención, Posible intrusión), eventos por gravedad, actividad de 24 horas, servicios, IPs más activas y eventos recientes en vivo.
- **Eventos:** historial con filtros por gravedad (con conteo), módulo, período y búsqueda; cada fila se abre para ver sus datos.
- **Bloqueos:** IPs bloqueadas con su tiempo restante y botón para desbloquear; lista blanca.
- **Postura:** puntaje de seguridad del equipo y cada hallazgo con su comando de arreglo (con botón «Copiar»).
- **Ajustes:** activar o apagar los señuelos y configurar los avisos (gravedad mínima, esquina o notificación del sistema, segundos visibles).
- **Firewall (grupo aparte en el menú):** *Puertos* (exposición real, plan, aplicar a prueba con confirmación) y *Reglas y ajustes* (reglas actuales, puertos abiertos, perfiles, orígenes permitidos).
- **Acciones:** escanear ahora, revisión profunda, desbloquear y lista blanca. Las que necesitan administrador piden tu clave con la ventana normal del sistema (`pkexec`); el panel nunca corre como root.
- Tema oscuro y claro, y adaptado a celular/ventanas angostas.

Seguridad del panel: valida `Host` y `Origin` (contra DNS-rebinding y CSRF), CSP estricta, y todo texto de los eventos —que puede venir de un atacante— se muestra como texto, nunca como HTML. Las acciones son una lista cerrada con valores validados. Para verlo con datos de ejemplo sin instalar nada: `python3 tools/demo_datos.py /tmp/demo` y luego `SENTINEL_STATE=/tmp/demo/state SENTINEL_LOG=/tmp/demo/log python3 -m sentinel ui`.

## Instalar (baja e instala todo lo necesario)

El motor de Sentinel no usa librerías de Python externas (el aviso en la esquina y el ícono de la bandeja usan GTK/PyGObject si tu sistema lo tiene; si no, los avisos salen por `notify-send`). Lo que sí necesita del sistema (inotify, notificaciones, polkit, un motor de bloqueo…) **se instala solo**. Hay cuatro formas:

**0. Instalador con ventanas (la más cómoda en un escritorio).** Doble clic en `install-gui.sh` (o en «Instalar Sentinel») o `./install-gui.sh`. Salta una ventana de bienvenida, otra para elegir opciones, la **ventana de autorización del sistema** (donde escribes tu clave de administrador), una barra de avance y, al terminar, una ventana de alerta de prueba y la pregunta de si abrir el panel. Si algo falla muestra el detalle; si cancelas la autorización no cambia nada.

**1. Paquete .deb (Ubuntu, Debian, Mint…) — la más simple.** `apt` resuelve y baja las dependencias:

```bash
# Descarga el .deb de https://github.com/saraivaruas/sentinel-hids/releases/latest
sudo apt install ./sentinel_*_all.deb
```

**2. Instalador (Ubuntu/Debian, Fedora/RHEL, Arch, openSUSE).** Detecta la distribución, calcula qué falta, lo instala con `apt`, `dnf`, `pacman` o `zypper`, y después instala Sentinel:

```bash
sudo ./install.sh --dry-run      # primero mira qué haría, sin cambiar nada
sudo ./install.sh                # instala dependencias + Sentinel, retira la v1 (copia en /root/sentinel-v1-respaldo) y arranca
```

**3. Descarga e instalación en un paso**, desde cualquier servidor donde publiques el `.tar.gz` (verifica la huella antes de instalar; sin huella no instala):

```bash
sudo SENTINEL_URL=https://tu-servidor/sentinel-<versión>.tar.gz SENTINEL_SHA256=<huella> bash packaging/get-sentinel.sh
```

Después de instalar: `sentinel status`, `sentinel test` (debería salir una notificación) y `sentinel audit`.

| Paquete | Se instala si falta | Para qué |
|---|---|---|
| python3 (≥ 3.8), systemd, procps, iproute2, util-linux | siempre | base |
| inotify-tools | sí | vigilancia de archivos en vivo |
| libnotify, polkit | sí | avisos de escritorio y acciones del panel con clave |
| logrotate | sí | rotación de registros |
| ufw (Debian/Ubuntu) o iptables (el resto) | solo si no hay ningún motor de bloqueo (nunca se instala firewalld) | bloquear atacantes (se instala, **no** se activa) |
| lynis | sí (donde existe) | informe semanal |
| CrowdSec | no (opcional, [instrucciones oficiales](https://docs.crowdsec.net/)) | bloqueo colaborativo; si está activo, Sentinel lo prefiere |

Motor de bloqueo (`[ban] backend = auto`): CrowdSec → firewalld → ufw (activo) → iptables. Todos con caducidad (24 h).

Si un paquete no existe en tu distribución (p. ej. inotify-tools y Lynis en RHEL, Rocky o Alma sin el repositorio EPEL), el instalador sigue con los demás, te dice qué funciones quedan sin él y cómo activar EPEL; nunca activa un repositorio por su cuenta. Solo Python 3 (3.8 o superior) es obligatorio.

Opciones del instalador: `--si` (no preguntar: instalar lo que falte), `--sin-dependencias`, `--sin-limpiar` (no toca la v1). Los paquetes del sistema solo se instalan si respondes «sí» en la terminal o pasas `--si`: sin terminal (cron, una actualización automática) Sentinel se instala igual, pero el instalador solo lista lo que falta y cómo instalarlo.
Desinstalar: `sudo apt purge sentinel` o `sudo ./uninstall.sh` (`--todo` borra también registros y referencias).
Generar la versión (paquete + tarball + huellas): `packaging/make-release.sh` → `dist/`.

## Instalar en macOS (nuevo, en pruebas)

La versión para Mac pasa pruebas automáticas en macOS 26 (Tahoe) y 15 (Sequoia), Apple Silicon e Intel, **pero todavía no se ha usado en un Mac con pantalla**. Pruébala primero en un equipo que no sea crítico.

Todavía no está en las publicaciones (*Releases*): se instala desde la rama `main`, con una cuenta de administrador.

```bash
xcode-select --install                     # una sola vez: Python 3, git y el compilador del icono
cd ~
git clone https://github.com/saraivaruas/sentinel-hids.git
cd sentinel-hids
./install-mac.sh --dry-run                 # muestra qué haría, sin cambiar nada
sudo ./install-mac.sh                      # instala y arranca
```

Comprueba con `sentinel status` y `sudo sentinel test`. El panel se abre con `sentinel ui` o con la aplicación **Sentinel** (carpeta Aplicaciones); en la barra de menú queda un escudo con el estado. Para que pueda leer todas las carpetas, dale «Acceso total al disco» al programa que indica el instalador (Ajustes del Sistema > Privacidad y seguridad).

- **Actualizar:** `cd ~/sentinel-hids && git pull && sudo ./install-mac.sh`
- **Desinstalar:** `sudo /opt/sentinel/uninstall-mac.sh` (con `--todo` borra también configuración y registros). Al terminar te indica un último paso a mano: quitar, con el botón «−» en Ajustes del Sistema > Privacidad y seguridad > Acceso total al disco, la entrada del Python que le diste a Sentinel (si era el incluido en `/opt/sentinel`, ya apunta a un programa borrado; si era uno del sistema, quítala salvo que lo uses para otra cosa)
- **Qué cambia respecto de Linux:** usa `launchd`, `pf` para bloquear y para el cortafuegos de puertos (pruébalo primero con `sudo sentinel firewall aplicar --probar 120`: puede cortar compartir pantalla o archivos si no los permites), y medidas de endurecimiento propias de Mac. El PIN avisa si alguien detiene Sentinel, pero macOS no permite impedirlo. Los archivos se vigilan en vivo y el sistema avisa de cada cambio al instante: las **carpetas** vigiladas con **FSEvents** y los **archivos sueltos** (`~/.zshrc`, `/etc/hosts`, `/etc/passwd`…) con **kqueue**, como recomienda Apple para archivos individuales (así Sentinel no tiene que vigilar tu carpeta personal entera por un solo archivo). Si FSEvents no está disponible o falla, Sentinel avisa una vez y vuelve a un sondeo cada `[fim] poll_seconds` (10 s) que cubre todo, también los archivos sueltos. Si solo falla kqueue, avisa una vez (severidad baja) y los archivos sueltos quedan cubiertos por la revisión completa de integridad (cada 15 min) mientras FSEvents sigue con las carpetas. Para usar siempre el sondeo: `[fim] fsevents = no`. Cuando cambian las carpetas o archivos vigilados (por ejemplo, aparece una carpeta que faltaba), el vigilante nuevo arranca antes de soltar el viejo, así no queda ningún instante sin vigilancia.
- **Instalador `.pkg`:** se genera en un Mac con `./packaging/macos/build-pkg.sh` y trae su propio Python. Para generarlo hace falta la clave pública de las publicaciones en `packaging/release-key.asc` (`SENTINEL_SIN_CLAVE=1` genera uno de prueba, que no podrá instalar actualizaciones). Aún no está firmado con un certificado de Apple ni publicado, así que macOS advertirá al abrirlo.

El estado de cada función está en la [hoja de ruta](ROADMAP.md).

## Uso diario

| Comando | Para qué |
|---|---|
| `sentinel status` | servicios, latido, referencia, bloqueos y últimos eventos |
| `sentinel events --min medium --horas 48` | ver eventos |
| `sentinel scan [--deep]` | revisar ahora (código de salida 0 limpio, 1 media, 2 alta o crítica) |
| `sentinel baseline accept [rutas]` | aceptar un cambio legítimo como nueva referencia |
| `sentinel trabajo iniciar [--horas 4]` / `terminar` | mientras haces cambios, se aceptan sin alertar (pide PIN, caduca solo) |
| `sentinel excepciones [claude]` | ver programas y carpetas de confianza, o agregar Claude |
| `sentinel historial [borrar]` | ver o borrar eventos, atacantes e informes |
| `sentinel bans` / `sentinel bans unban IP` | ver o quitar bloqueos |
| `sentinel allow ip 203.0.113.7` | lista blanca (`ip`, `proc`, `port`, `path`) |
| `sentinel audit` | postura de seguridad |
| `sentinel ui` | abre el panel gráfico |
| `sentinel report --lynis` | informe HTML (semanal, automático) con el índice de Lynis |
| `sentinel equipo [--enviar] [--rapido]` | revisión completa del equipo con informe; `--aceptar` acepta como nueva referencia los cambios de cuentas y persistencia (pide PIN) |
| `sentinel smtp estado\|configurar\|importar\|probar\|quitar` | correo por SMTP para alertas e informes |
| `sentinel equipo --horario 08:00,16:00,23:00` | cambia las horas del informe del equipo (pide PIN) |
| `sentinel requisitos [--instalar]` | qué necesita Sentinel y qué tiene tu equipo (✔/✖); ofrece instalar lo que falta |
| `sentinel doctor [--json]` / `sudo sentinel doctor --reparar` | revisa la instalación (solo lectura): de qué forma se instaló, restos de otras formas, quién puede escribir en el programa y en las carpetas de arriba, clave de firma y su caducidad, actualizaciones y monitor; cada punto sale «ok», «aviso» o «fallo» con cómo arreglarlo |
| `sentinel endurecer plan\|aplicar\|revertir [--perfil basico\|recomendado\|estricto]` | endurecimiento guiado, reversible |
| `sentinel identidad estado` | MAC e IP en uso, si se envía el nombre del equipo y otros programas que las cambian |
| `sudo sentinel identidad activar --cada 2\|desactivar` | cambia MAC e IP cada tantas horas (apagado por defecto) |
| `sudo sentinel discrecion` | qué delata a este equipo en la red: nombre, anuncios, puertos y ping (solo lee) |
| `sudo sentinel discrecion aplicar\|revertir [--solo nombre,anuncios,ping]` | modo discreto: no enviar el nombre, apagar anuncios del sistema y no contestar ping · deshacerlo |
| `sudo sentinel identidad retirar\|devolver` | quita scripts, tareas y `macchanger.service` del método antiguo, con copia · lo repone |
| `sudo sentinel identidad rotar\|restaurar` | MAC e IP nuevas sin enviar el nombre (vuelve atrás si falla) · volver a la MAC de fábrica |

Configuración: `/etc/sentinel/sentinel.conf` (parte de `etc/sentinel.conf.example`). Registros: `/var/log/sentinel/`.

## Cómo está armado

```
sentinel-monitor (root)  ── vigilancia en vivo de archivos (inotify) · journal · señuelos · revisión del equipo cada 5 min · latido
sentinel-honeypot (usuario «sentinel», aislado)  ── puertos señuelo; solo escribe su registro
sentinel-scan.timer      ── revisión cada 30 min y aviso si el monitor deja de latir
sentinel-report.timer    ── informe y Lynis cada lunes
```

## Pruebas

```bash
cd tests && python3 -m unittest discover -s .     # más de 750 pruebas, ~30 s, sin permisos de administrador
```

Incluyen los dos fallos de la v1: el reemplazo de archivos por renombre y la extracción de la IP del atacante.

## Límites (lo que Sentinel no es)

- No es un antivirus: detecta cambios y comportamientos sospechosos, no analiza malware por firmas completas.
- Un atacante que ya tiene **root** puede detenerlo o alterar sus referencias. Sentinel lo hace más difícil (programa y referencias son de root, latido vigilado, vigila su propio directorio) y lo avisa si queda mudo, pero para ese caso hace falta además un registro remoto (correo/ntfy) o un monitoreo externo.
- La referencia de integridad se crea al instalar: instálalo en un equipo que consideres limpio.
- Las firmas de puertas traseras cubren patrones comunes, no ofuscación avanzada.

## Contribuir

Es código abierto (MIT) y las mejoras son bienvenidas, pero **todo cambio entra mediante un Pull Request** revisado por el mantenedor: nadie escribe directamente en `main`. Lee [CONTRIBUTING.md](CONTRIBUTING.md). Las vulnerabilidades se reportan en privado: [SECURITY.md](SECURITY.md).

## Licencia

[MIT](LICENSE) © 2026 Jorge Luis Saraiva Ruas.

<sub>Palabras clave: HIDS, detección de intrusiones, intrusion detection, monitoreo de integridad de archivos, file integrity monitoring, FIM, detector de webshells, honeypot, fuerza bruta SSH, escaneo de puertos, seguridad Linux, blue team, CrowdSec, ufw, firewalld, systemd, panel de seguridad.</sub>
