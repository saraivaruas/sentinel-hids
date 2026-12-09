#!/usr/bin/env bash
# Prueba real en macOS: instalar, comprobar que queda vigilando, detener, iniciar, reinstalar y desinstalar.
# SOLO para equipos desechables (la CI `mac-instalar`). Se ejecuta con sudo.
set -u
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "Solo en la CI (GITHUB_ACTIONS=true)."; exit 1; }
AQUI="$(cd "$(dirname "$0")/.." && pwd)"
FALLOS=0
comprobar() { local nombre="$1"; shift; if "$@" >/dev/null 2>&1; then echo "OK    $nombre"; else echo "FALLO $nombre"; FALLOS=$((FALLOS+1)); fi; }
esperar() { local s="$1"; shift; for _ in $(seq 1 "$s"); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
SVC=system/io.github.saraivaruas.sentinel
corriendo() { launchctl print "$SVC.monitor" 2>/dev/null | grep -q 'state = running'; }
no_corriendo() { ! corriendo; }
evento() { grep -q -- "$1" /var/log/sentinel/events.jsonl; }
pid() { pgrep -f '/opt/sentinel monitor' | head -1; }

# Como el /opt de las máquinas Linux de GitHub: una ACL que se hereda y deja escribir a todos. El programa no debe quedar con ella.
# shellcheck disable=SC2010 # las ACL de macOS solo se ven en la salida de «ls -le» (cada entrada en una línea « 0: …»)
con_acl() { ls -led "$1" 2>/dev/null | grep -Eq '^ *[0-9]+: '; }        # solo la carpeta misma, no lo que tiene dentro
mkdir -p /opt; chmod +a "everyone allow add_file,add_subdirectory,delete_child,write,append,file_inherit,directory_inherit" /opt
comprobar "la prueba dejó una ACL que se hereda en /opt" con_acl /opt
echo "== instalar"; "$AQUI/install-mac.sh"; comprobar "el instalador termina bien" test $? = 0
comprobar "el programa no hereda los permisos extendidos (ACL) de /opt" sh -c "! { ls -led /opt/sentinel; ls -leRA /opt/sentinel; } | grep -Eq '^ *[0-9]+: '"
estado_doctor() { /usr/local/bin/sentinel doctor --json 2>/dev/null | /usr/bin/python3 -I -c 'import json, sys
print({c["id"]: c["estado"] for c in json.load(sys.stdin)["checks"]}.get(sys.argv[1], "-"))' "$1"; }
comprobar "doctor ve el programa solo de root" test "$(estado_doctor programa)" = ok
comprobar "doctor marca como fallo la ACL que se hereda en /opt (en un Mac no se ve en los permisos)" test "$(estado_doctor programa_arriba)" = fallo
comprobar "el monitor queda corriendo" esperar 60 corriendo
for t in scan report equipo; do comprobar "tarea programada $t cargada" launchctl print "$SVC.$t"; done
comprobar "vigila en vivo" esperar 120 evento "en vivo de archivos: sí"
/usr/local/bin/sentinel status | tee /tmp/status.txt
comprobar "status lo da por activo" grep -Eq 'sentinel-monitor +.*active' /tmp/status.txt
comprobar "status no menciona systemctl" sh -c '! grep -q systemctl /tmp/status.txt'
sleep 20
comprobar "la propia instalación no genera avisos de archivos" sh -c '! grep -q "\"source\": \"fim\"" /var/log/sentinel/events.jsonl'
touch /Library/LaunchDaemons/com.ejemplo.intruso.plist
comprobar "avisa de un programa de arranque nuevo" esperar 60 evento com.ejemplo.intruso
for i in 1 2 3 4 5 6; do ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "noexiste$i@127.0.0.1" true >/dev/null 2>&1; sleep 1; done
comprobar "avisa de la fuerza bruta (el servicio lee el registro)" esperar 60 evento fuerza_bruta
comprobar "el panel de otro equipo puede leer los registros (grupo admin)" test "$(stat -f %Sg /var/log/sentinel/events.jsonl)" = admin

echo "== panel (como $SUDO_USER)"
sudo -u "$SUDO_USER" -H /usr/bin/python3 -I "$AQUI/tools/prueba-mac-panel.py"; comprobar "el panel funciona" test $? = 0
/usr/local/bin/sentinel requisitos > /tmp/req.txt; comprobar "no falta ningún requisito" grep -q "Todo lo necesario ya está instalado" /tmp/req.txt
/usr/local/bin/sentinel test; comprobar "la prueba de alertas funciona" test $? = 0
/usr/local/bin/sentinel audit | tee /tmp/audit.txt
comprobar "la auditoría reconoce las protecciones de macOS" sh -c 'grep -q "SIP" /tmp/audit.txt && ! grep -Eq "no se pudo revisar|ufw|auditd" /tmp/audit.txt'
echo "== endurecimiento"
FW=/usr/libexec/ApplicationFirewall/socketfilterfw
foto() { "$FW" --getglobalstate; "$FW" --getstealthmode; defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || echo "sin invitado"
  defaults read /Library/Preferences/com.apple.SoftwareUpdate 2>/dev/null | grep -E '(AutomaticCheckEnabled|AutomaticDownload|CriticalUpdateInstall|ConfigDataInstall) =' | sort
  ls /etc/ssh/sshd_config.d/ 2>/dev/null; }
foto > /tmp/antes.txt; spctl --status
/usr/local/bin/sentinel endurecer plan --perfil recomendado
/usr/local/bin/sentinel endurecer aplicar --perfil recomendado --si | tee /tmp/aplicar.txt
comprobar "ninguna medida tuvo que deshacerse sola" sh -c '! grep -q "se deshizo sola" /tmp/aplicar.txt'
comprobar "el cortafuegos de macOS queda encendido" sh -c "$FW --getglobalstate | grep -q 'is enabled'"
/usr/local/bin/sentinel endurecer plan --perfil recomendado
# SSH: lo que dice Sentinel tiene que coincidir con lo que usa el sshd real de este macOS
grep -nE '^[[:space:]]*(Include|PermitRootLogin|X11Forwarding|PermitEmptyPasswords)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null
comprobar "sshd usa de verdad lo que puso Sentinel" sh -c '/usr/sbin/sshd -T | grep -qix "permitrootlogin no" && /usr/sbin/sshd -T | grep -qix "x11forwarding no"'
/usr/local/bin/sentinel endurecer plan --perfil recomendado --json > /tmp/plan.json
comprobar "el plan da SSH por aplicado" /usr/bin/python3 -I -c 'import json, sys; sys.exit(0 if {m["id"]: m["estado"] for m in json.load(open("/tmp/plan.json"))}["ssh-basico"] == "aplicada" else 1)'
comprobar "ninguna medida quedó escrita sin efecto" sh -c '! grep -q "sigue pendiente" /tmp/aplicar.txt'
sudo -u "$SUDO_USER" -H /usr/local/bin/sentinel endurecer plan --perfil recomendado | tee /tmp/plan-usuario.txt
comprobar "sin administrador no queda nada sin comprobar" sh -c 'grep -q "Endurecimiento:" /tmp/plan-usuario.txt && ! grep -q "SIN COMPROBAR" /tmp/plan-usuario.txt'
comprobar "queda anotado lo que vio el administrador" test -s /var/lib/sentinel/endurecer_estado.json
comprobar "revertir funciona" /usr/local/bin/sentinel endurecer revertir
foto > /tmp/despues.txt; spctl --status
comprobar "todo vuelve a como estaba" diff /tmp/antes.txt /tmp/despues.txt

echo "== informe y cortafuegos de puertos"
/usr/local/bin/sentinel equipo | tee /tmp/informe.txt >/dev/null
comprobar "el informe no tiene secciones caídas" sh -c '! grep -q "(falló)" /tmp/informe.txt'
sed -n '/Firma de los programas/,/Persistencia/p;/Protecciones de macOS/,$p' /tmp/informe.txt | head -40
comprobar "el plan del cortafuegos responde" /usr/local/bin/sentinel firewall plan

ANTES="$(pid)"; kill -9 "$ANTES"
comprobar "si matan el monitor, launchd lo vuelve a levantar" esperar 60 sh -c "p=\$(pgrep -f '/opt/sentinel monitor' | head -1); [ -n \"\$p\" ] && [ \"\$p\" != '$ANTES' ]"
comprobar "detener funciona" /usr/local/bin/sentinel detener
comprobar "queda detenido" esperar 30 no_corriendo
comprobar "iniciar funciona" /usr/local/bin/sentinel iniciar
comprobar "vuelve a correr" esperar 60 corriendo
launchctl kickstart "$SVC.scan"; sleep 40
comprobar "la revisión programada no se cae" sh -c '! grep -q Traceback /var/log/sentinel/scan.salida.log'
launchctl kickstart "$SVC.equipo"; sleep 60
comprobar "el informe programado se genera" sh -c 'ls /var/lib/sentinel/informes/equipo-*.html'
echo "== reinstalar encima"; "$AQUI/install-mac.sh" >/dev/null; comprobar "reinstalar funciona" test $? = 0
comprobar "sigue corriendo tras reinstalar" esperar 60 corriendo

echo "== icono de la barra de menú"
comprobar "el icono se compiló" test -x /opt/sentinel/bin/sentinel-barra
sudo -u "$SUDO_USER" /opt/sentinel/bin/sentinel-barra --una-vez | tee /tmp/barra.txt
comprobar "el icono lee el estado real" grep -Eq '^(protegido|revision|atencion|peligro)\|' /tmp/barra.txt
comprobar "el icono queda en la barra de quien usa el equipo" esperar 30 pgrep -u "$SUDO_USER" -f /opt/sentinel/bin/sentinel-barra

echo "== señuelos"
comprobar "los señuelos se activan" /usr/local/bin/sentinel senuelos activar
comprobar "quedan escuchando" esperar 30 nc -z 127.0.0.1 2222
comprobar "corren con el usuario sin privilegios" test "$(ps -o user= -p "$(pgrep -f '/opt/sentinel honeypot' | head -1)" | tr -d ' ')" = _sentinel
echo hola | nc -w 3 127.0.0.1 2222 >/dev/null
comprobar "avisa de quien toca un señuelo" esperar 60 evento toque
sleep 25   # dos pasadas del sondeo
comprobar "activarlos no se reporta como ataque" /usr/bin/python3 -I -c 'import json, sys
malos = [e["msg"] for e in map(json.loads, open("/var/log/sentinel/events.jsonl"))
         if e["source"] == "fim" and e["sev"] != "info" and ("sentinel.honeypot.plist" in e["msg"] or "senuelos.conf" in e["msg"])]
sys.exit(print(malos) or 1 if malos else 0)'
comprobar "ese usuario no puede leer los registros" sh -c '! sudo -u _sentinel cat /var/log/sentinel/events.jsonl'
comprobar "los señuelos se apagan" /usr/local/bin/sentinel senuelos desactivar
comprobar "el puerto queda cerrado" sh -c '! nc -z 127.0.0.1 2222'

echo "== USB y extensiones"
/usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "/opt/sentinel"); from sentinel import hostcheck; print("usb:", hostcheck.usb_devices()); print("extensiones:", hostcheck.kernel_modules())'
ioreg -p IOUSB -l -w0 | grep -E '\+-o |idVendor|idProduct|USB Product Name' | head -30; kmutil showloaded --list-only 2>/dev/null | grep -v com.apple | head; systemextensionsctl list

echo "== ataque, detección y bloqueo solo"
# direcciones reservadas para documentación puestas en lo0: para Sentinel son de fuera (127.0.0.1 nunca se bloquea)
ATACANTE=203.0.113.10; ESTE=203.0.113.11; VECINO=203.0.113.12
for ip in $ATACANTE $ESTE $VECINO; do ifconfig lo0 alias "$ip" 255.255.255.255; done
entra() { nc -z -G 3 -s "$1" "$ESTE" 22; }
no_entra() { ! entra "$1"; }
comprobar "antes del ataque se puede conectar" entra $ATACANTE
for i in 1 2 3 4 5 6; do ssh -b $ATACANTE -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "intruso$i@$ESTE" true >/dev/null 2>&1; sleep 1; done
comprobar "Sentinel bloquea solo al atacante" esperar 90 evento "IP $ATACANTE.*bloqueada"
comprobar "el atacante ya no puede conectar" esperar 20 no_entra $ATACANTE
comprobar "otra dirección sigue entrando" entra $VECINO
# como tras reiniciar el Mac: pf olvida las reglas y la lista
pfctl -a com.apple/sentinel -F all >/dev/null 2>&1; pfctl -a com.apple/sentinel -t sentinel -T kill >/dev/null 2>&1
comprobar "sin las reglas el atacante vuelve a entrar" entra $ATACANTE
comprobar "Sentinel repone el bloqueo solo" esperar 150 no_entra $ATACANTE
comprobar "liberar la dirección funciona" /usr/local/bin/sentinel bans unban $ATACANTE
comprobar "liberada, vuelve a entrar" esperar 20 entra $ATACANTE
for ip in $ATACANTE $ESTE $VECINO; do ifconfig lo0 -alias "$ip"; done

echo "== avisos en la pantalla"
# el equipo de la CI no tiene a nadie mirando: se comprueba que macOS acepta la orden tal como la lanza el servicio, no que se vea
# shellcheck disable=SC2016 # «$(id)» va a propósito sin expandir: es texto de un atacante que no debe ejecutarse
comprobar "macOS acepta la notificación que envía el servicio" /usr/bin/python3 -I -c 'import subprocess, sys
sys.path.insert(0, "/opt/sentinel"); from sentinel import core
sys.exit(subprocess.run(core.Alerter.aviso_mac_cmd("Sentinel", "prueba \"con comillas\" $(id)", sys.argv[1], int(sys.argv[2]), True), timeout=30).returncode)' "$SUDO_USER" "$(id -u "$SUDO_USER")"

echo "== instalación que falla o se corta"
NS=/etc/newsyslog.d/sentinel.conf
chflags uchg "$NS"      # hace fallar el paso 2, ya con la versión anterior detenida
comprobar "un fallo a la mitad se informa" sh -c "! '$AQUI/install-mac.sh' >/dev/null 2>&1"
chflags nouchg "$NS"
comprobar "y Sentinel queda vigilando igual" esperar 60 corriendo
for punto in 1/5 3/5 4/5; do
  set -m; "$AQUI/install-mac.sh" >/tmp/corte.txt 2>&1 & PID_INST=$!; set +m
  for _ in $(seq 1 600); do grep -q "== $punto" /tmp/corte.txt && break; sleep 0.1; done
  kill -9 -- "-$PID_INST" 2>/dev/null; wait "$PID_INST" 2>/dev/null
  comprobar "cortada en $punto: volver a instalar funciona" "$AQUI/install-mac.sh"
  comprobar "cortada en $punto: queda vigilando" esperar 90 corriendo
  comprobar "cortada en $punto: sin carpetas a medias" test ! -e /opt/sentinel.nuevo -a ! -e /opt/sentinel.viejo
done

echo "== con PIN"
printf '\nsecreto-123\n' | /usr/local/bin/sentinel --pin-stdin pin establecer; comprobar "se puede poner un PIN" test $? = 0
comprobar "sin escribir el PIN no se reinstala" sh -c "! '$AQUI/install-mac.sh' </dev/null"
comprobar "sin escribir el PIN no se desinstala" sh -c "! '$AQUI/uninstall-mac.sh' </dev/null"
comprobar "y sigue corriendo" corriendo
echo secreto-123 | /usr/local/bin/sentinel --pin-stdin pin verificar; comprobar "con el PIN se autoriza" test $? = 0
"$AQUI/install-mac.sh" </dev/null >/dev/null; comprobar "una actualización autorizada no vuelve a pedir el PIN" test $? = 0
comprobar "sigue corriendo tras actualizar" esperar 60 corriendo
printf 'secreto-123\n' | /usr/local/bin/sentinel --pin-stdin pin verificar >/dev/null

echo "== registros"; tail -n 40 /var/log/sentinel/*.salida.log
echo "== eventos"; /usr/bin/python3 -I -c 'import json
for l in open("/var/log/sentinel/events.jsonl"):
    e = json.loads(l); print(e["sev"], e["source"], e["kind"], "|", e["msg"][:160])'
comprobar "ningún módulo informó un error" sh -c '! grep -q "\"source\": \"monitor\", \"kind\": \"error\"" /var/log/sentinel/events.jsonl'
comprobar "ningún programa se cayó" sh -c '! grep -q Traceback /var/log/sentinel/*.salida.log'

comprobar "el desinstalador queda junto al programa" test -x /opt/sentinel/uninstall-mac.sh
echo "== desinstalar (con el que dejó la instalación)"; /opt/sentinel/uninstall-mac.sh --todo; comprobar "el desinstalador termina bien" test $? = 0
comprobar "no queda el servicio" sh -c "! launchctl print $SVC.monitor"
comprobar "no quedan procesos" sh -c "! pgrep -f '/opt/sentinel monitor'"
comprobar "no queda el icono" sh -c '! pgrep -f /opt/sentinel/bin/sentinel-barra'
comprobar "no queda el usuario de los señuelos" sh -c '! dscl . -read /Users/_sentinel'
for r in /opt/sentinel /etc/sentinel /var/lib/sentinel /var/log/sentinel /usr/local/bin/sentinel; do comprobar "no queda $r" test ! -e "$r"; done
rm -f /Library/LaunchDaemons/com.ejemplo.intruso.plist

echo "== desinstalar dos veces y a medias"
comprobar "desinstalar otra vez no falla" "$AQUI/uninstall-mac.sh" --todo
"$AQUI/install-mac.sh" >/dev/null; comprobar "se instala de nuevo" esperar 90 corriendo
rm -rf /opt/sentinel      # alguien borró el programa a mano, con los servicios cargados
comprobar "sin el programa, el desinstalador termina bien" "$AQUI/uninstall-mac.sh" --todo
comprobar "y descarga los servicios" sh -c "! launchctl print $SVC.monitor"

echo "== instalador .pkg"
# la clave de firma tiene que viajar en el paquete; sin la de verdad, en estos equipos se usa la de prueba
CLAVE="$AQUI/packaging/release-key.asc"
if [ ! -f "$CLAVE" ]; then cp "$AQUI/tests/datos/firma/clave.asc" "$CLAVE"; trap 'rm -f "$CLAVE"' EXIT; fi      # la de prueba no puede quedar para un paquete real
comprobar "el .pkg se genera" "$AQUI/packaging/macos/build-pkg.sh"
PKG="$(ls "$AQUI"/dist/sentinel-*-macos.pkg)"
installer -pkg "$PKG" -target /; comprobar "macOS instala el .pkg" test $? = 0
comprobar "instalado con el .pkg, el monitor corre" esperar 90 corriendo
comprobar "sentinel responde" /usr/local/bin/sentinel status
PROPIO=/opt/sentinel/runtime/bin/python3
comprobar "el .pkg instala la clave de firma" cmp "$CLAVE" /opt/sentinel/release-key.asc
comprobar "comprueba la firma sin gpg y rechaza lo alterado" "$PROPIO" -I -c 'import sys; sys.path.insert(0, "/opt/sentinel"); from sentinel import sigcheck
d = sys.argv[1]; leer = lambda n: open(d + n, "rb").read()
bien = sigcheck.verify(leer("SHA256SUMS"), leer("SHA256SUMS.asc"), d + "clave.asc")
mal = sigcheck.verify(leer("SHA256SUMS") + b"x", leer("SHA256SUMS.asc"), d + "clave.asc")
print(bien, mal); sys.exit(not (bien[0] and not mal[0]))' "$AQUI/tests/datos/firma/"
comprobar "usa su propio Python, no el de Apple" test "$(cat /opt/sentinel/python)" = "$PROPIO"
comprobar "el monitor corre con ese Python" sh -c "launchctl print $SVC.monitor | grep -q '$PROPIO'"
comprobar "es Python 3.12" sh -c "$PROPIO --version | grep -q ' 3\.12'"
comprobar "ese Python se conecta por https" "$PROPIO" -I -c 'import urllib.error, urllib.request
try: urllib.request.urlopen("https://api.github.com", timeout=30)
except urllib.error.HTTPError: pass'
# shellcheck disable=SC2016 # el código entre comillas simples lo ejecuta «sh -c»: se expande allí
comprobar "el icono viene compilado para los dos procesadores" sh -c 'a="$(lipo -archs /opt/sentinel/bin/sentinel-barra)"; echo "$a" | grep -q arm64 && echo "$a" | grep -q x86_64'
comprobar "el icono queda en la barra" esperar 30 pgrep -u "$SUDO_USER" -f /opt/sentinel/bin/sentinel-barra
sudo -u "$SUDO_USER" /opt/sentinel/bin/sentinel-barra --una-vez
sudo -u "$SUDO_USER" -H "$PROPIO" -I "$AQUI/tools/prueba-mac-panel.py"; comprobar "el panel funciona con ese Python" test $? = 0
comprobar "los señuelos se activan con ese Python" /usr/local/bin/sentinel senuelos activar
comprobar "y quedan escuchando" esperar 30 nc -z 127.0.0.1 2222
/usr/local/bin/sentinel senuelos desactivar
touch /Library/LaunchDaemons/com.ejemplo.intruso.plist
comprobar "detecta cambios" esperar 60 evento com.ejemplo.intruso
rm -f /Library/LaunchDaemons/com.ejemplo.intruso.plist
sleep 30
/usr/local/bin/sentinel scan >/dev/null
comprobar "Python no genera avisos por sus propios archivos" sh -c '! grep -q "/opt/sentinel/" /var/log/sentinel/events.jsonl'
"$AQUI/install-mac.sh" </dev/null >/dev/null; comprobar "actualizar desde el código funciona tras el .pkg" test $? = 0
comprobar "y conserva el Python propio" test "$(cat /opt/sentinel/python)" = "$PROPIO"
comprobar "y conserva la clave de firma" cmp "$CLAVE" /opt/sentinel/release-key.asc
comprobar "sigue corriendo tras actualizar el .pkg" esperar 60 corriendo
"$AQUI/uninstall-mac.sh" --todo; comprobar "se desinstala después del .pkg" test $? = 0
comprobar "no queda /opt/sentinel tras el .pkg" test ! -e /opt/sentinel
chmod -N /opt
if [ "$FALLOS" = 0 ]; then echo "Todas las comprobaciones pasaron."; else echo "$FALLOS comprobaciones fallidas"; exit 1; fi
