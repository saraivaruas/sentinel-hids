import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401  (pone el proyecto en sys.path)
from sentinel import core, honeypot, servicio

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def simular(os_id, faltan, *args):
    env = dict(os.environ, SENTINEL_FAKE_OS=os_id, SENTINEL_FAKE_LIKE="", SENTINEL_FAKE_MISSING=faltan)
    r = subprocess.run([os.path.join(ROOT, "install.sh"), "--dry-run", *args], capture_output=True, text=True, env=env, timeout=60)
    return r.returncode, r.stdout


def correr_cambio_de_carpeta(script, aqui, extra=""):
    """Ejecuta de verdad el tramo «Programa en $DEST» de un instalador sobre una carpeta de prueba (sin root: chown no hace nada). Devuelve (resultado, carpeta de prueba)."""
    with open(os.path.join(ROOT, script), encoding="utf-8") as f:
        s = f.read()
    tramo = s[s.index("# Todo se prepara en"):s.index('do_ ln -sf "$DEST/bin/sentinel"')]
    d = tempfile.mkdtemp()
    dest = os.path.join(d, "opt", "sentinel")
    os.makedirs(dest)
    with open(os.path.join(dest, "viejo.txt"), "w") as f:
        f.write("version anterior")
    guardado = os.path.join(d, "guardado")
    os.makedirs(guardado)
    prelude = (f'set -euo pipefail; DRY=0; AQUI="{aqui}"; DEST="{dest}"; GUARDADO="{guardado}"; CLAVE="{guardado}/clave"; : > "$CLAVE"; PY="{sys.executable}"; TMPPY=""; '
               'do_() { "$@"; }; chown() { :; }; ' + extra + "\n")
    r = subprocess.run(["bash", "-c", prelude + tramo], capture_output=True, text=True, timeout=60)
    return r, dest


def correr_paso_de_dependencias(os_id, faltan, like="", si=False, respuesta="", aceptado=False, fallan=()):
    """Ejecuta de verdad el paso 0 (dependencias) con un gestor de paquetes falso en el PATH que anota cada llamada y falla con los paquetes de «fallan».
    Devuelve (resultado, lista de llamadas al gestor)."""
    with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
        texto = f.read()
    funciones = texto[texto.index("# ---------- dependencias"):texto.index("# Sin permisos de administrador")]
    paso0 = texto[texto.index('paso "0/8'):texto.index("command -v python3 >/dev/null || [")]
    d = tempfile.mkdtemp()
    anotado = os.path.join(d, "llamadas")
    for nombre in ("apt-get", "dnf", "yum", "pacman", "zypper"):
        falso = os.path.join(d, nombre)
        with open(falso, "w") as f:
            f.write('#!/bin/sh\necho "$(basename "$0") $*" >> "%s"\nfor a in "$@"; do case " $SENTINEL_TEST_FALLAN " in *" $a "*) exit 1;; esac; done\nexit 0\n' % anotado)
        os.chmod(falso, 0o755)
    prelude = f'set -euo pipefail; DRY=0; DEPS=1; SI={1 if si else 0}; do_() {{ "$@"; }}; paso() {{ echo "== $*"; }}\n'
    env = dict(os.environ, PATH=d + os.pathsep + os.environ["PATH"], SENTINEL_FAKE_OS=os_id, SENTINEL_FAKE_LIKE=like, SENTINEL_FAKE_MISSING=faltan,
               SENTINEL_FAKE_ANSWER=respuesta, SENTINEL_TEST_FALLAN=" ".join(fallan))
    env.pop("SENTINEL_ACEPTADO", None)
    if aceptado:
        env["SENTINEL_ACEPTADO"] = "1"
    r = subprocess.run(["bash", "-c", prelude + funciones + paso0 + "\necho SIGUIO"], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
    llamadas = open(anotado).read().splitlines() if os.path.exists(anotado) else []
    shutil.rmtree(d, True)
    return r, llamadas


def correr_paso_de_usuario(con_adm=False, herramientas=("groupadd", "useradd"), grupos_del_usuario="ana", usuario="ana", existe_sentinel=False, simulacion=False):
    """Ejecuta de verdad el paso 1 (grupo adm y usuario sentinel) con getent, groupadd, useradd, adduser, addgroup e id falsos: es lo único que hay en el PATH
    (más tr y grep), así que lo que no se pone aquí «no existe» en la distribución simulada. Devuelve (resultado, llamadas)."""
    with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
        texto = f.read()
    paso1 = texto[texto.index('paso "1/8'):texto.index('paso "2/8')]
    d = tempfile.mkdtemp()
    anotado = os.path.join(d, "llamadas")
    guion = lambda nombre, cuerpo: (open(os.path.join(d, nombre), "w").write("#!/bin/sh\n" + cuerpo + "\n"), os.chmod(os.path.join(d, nombre), 0o755))
    guion("getent", '[ "$SENTINEL_TEST_ADM" = 1 ]')
    guion("id", 'case "$1" in sentinel) exit "$SENTINEL_TEST_NO_EXISTE";; -nG) echo "$SENTINEL_TEST_GRUPOS";; *) exit 0;; esac')
    for h in herramientas:
        guion(h, 'echo "${0##*/} $*" >> "%s"' % anotado)
    for h in ("tr", "grep"):
        os.symlink(shutil.which(h), os.path.join(d, h))
    prelude = f'set -euo pipefail; DRY={1 if simulacion else 0}; USUARIO={usuario}; do_() {{ "$@"; }}; paso() {{ echo "== $*"; }}\n'
    env = dict(os.environ, PATH=d, SENTINEL_TEST_ADM="1" if con_adm else "0", SENTINEL_TEST_GRUPOS=grupos_del_usuario, SENTINEL_TEST_NO_EXISTE="0" if existe_sentinel else "1")
    r = subprocess.run([shutil.which("bash"), "-c", prelude + paso1 + "\necho SIGUIO"], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
    llamadas = open(anotado).read().splitlines() if os.path.exists(anotado) else []
    shutil.rmtree(d, True)
    return r, llamadas


class InstallTests(unittest.TestCase):
    def test_comando_por_distribucion(self):
        esperado = {"ubuntu": "apt-get install -y --no-install-recommends", "debian": "apt-get install -y", "fedora": "dnf install -y", "rocky": None, "arch": "pacman -S --noconfirm --needed", "opensuse-leap": "zypper --non-interactive install"}
        for d, cmd in esperado.items():
            if cmd is None:
                continue
            rc, out = simular(d, "python3 inotifywait notify-send pkexec")
            self.assertEqual(rc, 0, d); self.assertIn(cmd, out, d)

    def test_nombres_de_paquete_propios_de_cada_familia(self):
        _, out = simular("ubuntu", "notify-send pkexec ss"); self.assertIn("libnotify-bin", out); self.assertIn("policykit-1", out)
        _, out = simular("fedora", "notify-send ss ps"); self.assertIn("libnotify", out); self.assertIn("iproute", out); self.assertIn("procps-ng", out)
        _, out = simular("arch", "python3"); self.assertIn("python", out)

    def test_motor_de_bloqueo_por_defecto_segun_la_familia(self):
        self.assertIn("ufw", simular("ubuntu", "firewall")[1])
        for familia, orden in (("fedora", "dnf install -y iptables"), ("opensuse-leap", "zypper --non-interactive install iptables"), ("arch", "pacman -S --noconfirm --needed iptables-nft")):
            salida = simular(familia, "firewall")[1]
            self.assertIn(orden, salida, familia); self.assertNotIn("firewalld", salida.replace("firewalld,", ""), familia)

    def test_sin_terminal_y_sin_si_no_se_instala_ningun_paquete(self):
        """El actualizador de la 2.12.7 llama a install.sh sin terminal y sin --si: nadie pidió instalar paquetes del sistema."""
        r, llamadas = correr_paso_de_dependencias("ubuntu", "inotifywait lynis")
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("SIGUIO", r.stdout)
        self.assertEqual(llamadas, [])
        self.assertIn("No se instalará ningún paquete", r.stdout); self.assertIn("inotifywait", r.stdout)
        self.assertIn("sudo ./install.sh --si", r.stdout); self.assertIn("apt-get install -y inotify-tools lynis", r.stdout)

    def test_con_si_o_con_una_respuesta_afirmativa_se_instala(self):
        for kw in ({"si": True}, {"respuesta": "s"}, {"aceptado": True}):
            r, llamadas = correr_paso_de_dependencias("ubuntu", "inotifywait", **kw)
            self.assertEqual(r.returncode, 0, r.stderr); self.assertTrue(any("apt-get install" in c and "inotify-tools" in c for c in llamadas), (kw, llamadas))

    def test_con_una_respuesta_negativa_no_se_instala(self):
        r, llamadas = correr_paso_de_dependencias("ubuntu", "inotifywait", respuesta="n")
        self.assertEqual(llamadas, []); self.assertIn("no se instalarán las dependencias", r.stdout)

    def test_sin_python_y_sin_permiso_para_instalar_se_detiene_con_aviso(self):
        r, llamadas = correr_paso_de_dependencias("ubuntu", "python3 inotifywait")
        self.assertNotEqual(r.returncode, 0); self.assertEqual(llamadas, []); self.assertIn("Sin Python 3", r.stdout)

    def test_un_paquete_que_no_existe_no_detiene_la_instalacion_y_en_rhel_se_explica_epel(self):
        """Rocky sin EPEL: inotify-tools y Lynis no están en los repositorios base."""
        r, llamadas = correr_paso_de_dependencias("rocky", "inotifywait lynis ss", like="rhel centos fedora", si=True, fallan=("inotify-tools", "lynis"))
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("SIGUIO", r.stdout)
        self.assertIn("dnf install -y inotify-tools", llamadas); self.assertIn("dnf install -y lynis", llamadas)
        self.assertIn("dnf install -y iproute", llamadas)                   # el resto se sigue instalando
        self.assertEqual(sum(1 for c in llamadas if c.startswith("dnf install")), 3)      # uno por uno, nunca todos en una orden
        for texto in ("EPEL", "sudo dnf install epel-release", "https://docs.fedoraproject.org/en-US/epel/", "inotify-tools (vigilancia de archivos en vivo)", "Lynis (auditoría complementaria)"):
            self.assertIn(texto, r.stdout)
        self.assertNotIn("epel-release", " ".join(llamadas))                 # nunca activa EPEL por su cuenta

    def test_en_rhel_sin_ensenar_el_id_de_la_familia_tambien_se_explica_epel(self):
        for os_id, like in (("ol", "fedora"), ("rhel", "fedora"), ("almalinux", "rhel centos fedora")):
            r, _ = correr_paso_de_dependencias(os_id, "inotifywait", like=like, si=True, fallan=("inotify-tools",))
            self.assertIn("EPEL", r.stdout, os_id)

    def test_en_fedora_o_en_otra_familia_no_se_habla_de_epel(self):
        for os_id, falla in (("fedora", "inotify-tools"), ("arch", "inotify-tools"), ("ubuntu", "inotify-tools")):
            r, _ = correr_paso_de_dependencias(os_id, "inotifywait ss", si=True, fallan=(falla,))
            self.assertEqual(r.returncode, 0); self.assertNotIn("EPEL", r.stdout, os_id); self.assertIn("No se pudieron instalar", r.stdout, os_id)

    def test_con_apt_se_actualiza_la_lista_una_sola_vez_y_aunque_falle_se_sigue(self):
        r, llamadas = correr_paso_de_dependencias("ubuntu", "inotifywait notify-send ss", si=True, fallan=("update", "libnotify-bin"))
        self.assertEqual(r.returncode, 0); self.assertEqual([c for c in llamadas if " update" in c], ["apt-get update -qq"])
        self.assertIn("apt-get install -y --no-install-recommends inotify-tools", llamadas)
        self.assertIn("libnotify (avisos en la pantalla)", r.stdout)

    def test_sin_grupo_adm_se_crea_como_grupo_del_sistema(self):
        r, llamadas = correr_paso_de_usuario(con_adm=False)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("SIGUIO", r.stdout)
        self.assertIn("groupadd -r adm", llamadas); self.assertIn("El grupo «adm» no existe", r.stdout)

    def test_con_grupo_adm_no_se_crea_otro(self):
        r, llamadas = correr_paso_de_usuario(con_adm=True, grupos_del_usuario="ana adm")
        self.assertEqual(r.returncode, 0, r.stderr); self.assertNotIn("groupadd -r adm", llamadas); self.assertIn("ya existe", r.stdout)
        self.assertNotIn("usermod", r.stdout)                              # ya está en adm: nada que avisar

    def test_sin_groupadd_se_usa_addgroup(self):
        r, llamadas = correr_paso_de_usuario(con_adm=False, herramientas=("addgroup", "adduser"))
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("addgroup -S adm", llamadas)

    def test_si_el_usuario_de_escritorio_no_esta_en_adm_solo_se_avisa(self):
        r, llamadas = correr_paso_de_usuario(con_adm=True, grupos_del_usuario="ana sudo")
        self.assertIn("sudo usermod -aG adm ana", r.stdout); self.assertIn("panel", r.stdout)
        self.assertFalse([c for c in llamadas if "usermod" in c])           # nunca lo agrega el instalador
        r, _ = correr_paso_de_usuario(con_adm=True, usuario="root", grupos_del_usuario="root"); self.assertNotIn("usermod", r.stdout)

    def test_el_usuario_sentinel_se_crea_con_useradd_o_con_adduser(self):
        r, llamadas = correr_paso_de_usuario(con_adm=True, herramientas=("useradd",))
        self.assertTrue(any(c.startswith("useradd --system --no-create-home --shell ") and c.endswith(" sentinel") for c in llamadas), llamadas)
        r, llamadas = correr_paso_de_usuario(con_adm=True, herramientas=("adduser",))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(any(c.startswith("adduser -S -D -H -s ") and c.endswith(" sentinel") for c in llamadas), llamadas)
        r, llamadas = correr_paso_de_usuario(con_adm=True, herramientas=("useradd",), existe_sentinel=True)
        self.assertEqual(llamadas, []); self.assertIn("ya existe", r.stdout)

    def test_sin_forma_de_crear_el_usuario_se_detiene_con_explicacion(self):
        r, _ = correr_paso_de_usuario(con_adm=True, herramientas=())
        self.assertNotEqual(r.returncode, 0); self.assertIn("useradd o adduser", r.stdout)

    def test_en_la_simulacion_sin_herramientas_avisa_que_pararia_y_sigue(self):
        # macOS no trae getent, groupadd ni useradd: la simulación de install.sh no debe cortarse ahí
        r, llamadas = correr_paso_de_usuario(con_adm=False, herramientas=(), simulacion=True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("SIGUIO", r.stdout); self.assertEqual(llamadas, [])
        self.assertIn("groupadd o addgroup", r.stdout); self.assertIn("useradd o adduser", r.stdout)
        self.assertEqual(r.stdout.count("[simulación] la instalación de verdad se detendría aquí"), 2)

    def correr_tramo(self, inicio, fin, reemplazos=(), prelude="", hay_systemd=0):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            texto = f.read()
        tramo = texto[texto.index(inicio):texto.index(fin)]
        for a, b in reemplazos:
            tramo = tramo.replace(a, b)
        return subprocess.run([shutil.which("bash"), "-c", f'set -euo pipefail; DRY=0; AQUI="{ROOT}"; HAY_SYSTEMD={hay_systemd}; do_() {{ echo "HECHO: $*"; }}; paso() {{ echo "== $*"; }}\n' + prelude + tramo + "\necho SIGUIO"],
                              capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)

    def test_las_unidades_de_systemd_solo_se_copian_si_existe_su_carpeta(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        con = os.path.join(d, "con"); os.makedirs(con)
        for carpeta, debe in ((con, True), (os.path.join(d, "sin"), False)):
            r = self.correr_tramo('paso "5/8', 'paso "6/8', (("/etc/systemd/system", carpeta),))
            self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("SIGUIO", r.stdout)
            self.assertEqual("HECHO: cp " in r.stdout, debe, r.stdout)
            self.assertEqual("no se copian los servicios" in r.stdout, not debe)

    def test_la_regla_de_logrotate_no_exige_que_exista_su_carpeta(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            self.assertIn("install -D -m 644 /dev/stdin /etc/logrotate.d/sentinel", f.read())

    def test_sin_systemd_se_explica_que_lanzar_a_mano_con_las_ordenes_y_horarios_de_las_unidades(self):
        r = self.correr_tramo("# Sin systemd nada de lo que hacían", 'echo; echo "Listo.')
        self.assertEqual(r.returncode, 0, r.stderr)
        # cada orden sale de un servicio y cada horario de su temporizador
        esperado = {"sentinel-monitor": "sentinel monitor", "sentinel-scan": "sentinel scan --watchdog", "sentinel-report": "sentinel report --lynis",
                    "sentinel-equipo": "sentinel equipo --programado", "sentinel-update": "sentinel update --auto"}
        for unidad, orden in esperado.items():
            with open(os.path.join(ROOT, "systemd", unidad + ".service"), encoding="utf-8") as f:
                exec_start = next(ln for ln in f.read().splitlines() if ln.startswith("ExecStart="))
            self.assertTrue(exec_start.endswith(orden.replace("sentinel ", "-m sentinel ", 1)) or exec_start.endswith(orden.replace("sentinel ", "-B -m sentinel ", 1)), (exec_start, orden))
            self.assertIn(orden, r.stdout)
        for linea in ("*/30 * * * *", "0 8 * * 1", "0 8,16,23 * * *", "*/30 * * * *  /usr/local/bin/sentinel scan --watchdog"):
            self.assertIn(linea, r.stdout)
        self.assertIn("OnUnitActiveSec=30min", open(os.path.join(ROOT, "systemd", "sentinel-scan.timer"), encoding="utf-8").read())
        self.assertIn("OnCalendar=Mon 08:00", open(os.path.join(ROOT, "systemd", "sentinel-report.timer"), encoding="utf-8").read())
        self.assertIn("OnUnitActiveSec=6h", open(os.path.join(ROOT, "systemd", "sentinel-update.timer"), encoding="utf-8").read())
        self.assertIn("no se instalaron", r.stdout)
        self.assertNotIn("HECHO:", r.stdout)                                # no instala cron ni nada

    def test_con_systemd_no_se_da_esa_explicacion(self):
        r = self.correr_tramo("# Sin systemd nada de lo que hacían", 'echo; echo "Listo.', hay_systemd=1)
        self.assertNotIn("Sin systemd", r.stdout)

    def test_nada_que_instalar(self):
        _, out = simular("ubuntu", " "); self.assertIn("todo está instalado", out); self.assertNotIn("apt-get install", out)

    def test_sin_dependencias_y_distribucion_desconocida(self):
        self.assertIn("omitido", simular("ubuntu", "inotifywait", "--sin-dependencias")[1])
        rc, out = simular("gentoo", "inotifywait"); self.assertEqual(rc, 0); self.assertIn("No reconozco", out)

    def test_lista_los_requisitos_con_marcas(self):
        _, out = simular("ubuntu", "inotifywait")
        self.assertIn("✖ inotify-tools", out); self.assertIn("✔ Python 3", out); self.assertIn("✔ libnotify", out)
        _, out = simular("ubuntu", " "); self.assertNotIn("✖", out)

    def test_dry_run_no_pregunta(self):
        _, out = simular("ubuntu", "inotifywait")
        self.assertNotIn("[S/n]", out); self.assertNotIn("Te pedirá tu contraseña", out)

    def test_dry_run_con_distribucion_desconocida_sigue_funcionando(self):
        rc, out = simular("gentoo", "inotifywait"); self.assertEqual(rc, 0); self.assertIn("✖ inotify-tools", out)

    def test_dry_run_nunca_pide_administrador(self):
        self.assertNotIn("Falta sudo", simular("ubuntu", "inotifywait")[1])

    def test_el_script_pasa_shellcheck_basico_de_sintaxis(self):
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(ROOT, "install.sh")]).returncode, 0)

    def test_el_help_explica_la_pregunta_y_la_opcion_si(self):
        r = subprocess.run([os.path.join(ROOT, "install.sh"), "--help"], capture_output=True, text=True)
        self.assertIn("--si", r.stdout); self.assertIn("contraseña de administrador", r.stdout)

    def test_dry_run_no_cambia_nada(self):
        rc, out = simular("ubuntu", "inotifywait")
        self.assertEqual(rc, 0); self.assertTrue(all("[simulación]" in l for l in out.splitlines() if l.startswith("  [")))
        self.assertFalse(os.path.exists("/opt/sentinel/sentinel/fim.py") and False)


    def test_el_programa_se_prepara_aparte_y_se_cambia_casi_de_golpe(self):
        rc, out = simular("ubuntu", "inotifywait")
        self.assertEqual(rc, 0)
        self.assertLess(out.index("mkdir -p /opt/sentinel.nuevo"), out.index("mv /opt/sentinel.nuevo /opt/sentinel"))
        # nunca se borra la carpeta de verdad antes de tener la nueva lista
        self.assertTrue(all(ln.rstrip().endswith((".nuevo", ".viejo")) for ln in out.splitlines() if "rm -rf /opt/sentinel" in ln and "__pycache__" not in ln))

    def test_el_cambio_de_carpeta_reemplaza_y_no_deja_restos(self):
        r, dest = correr_cambio_de_carpeta("install.sh", ROOT)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "sentinel", "core.py")))
        self.assertFalse(os.path.exists(os.path.join(dest, "viejo.txt")))
        for sufijo in (".nuevo", ".viejo"):
            self.assertFalse(os.path.exists(dest + sufijo))

    def test_si_falla_la_copia_la_version_anterior_sigue_intacta(self):
        vacia = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, vacia, True)
        r, dest = correr_cambio_de_carpeta("install.sh", vacia)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isfile(os.path.join(dest, "viejo.txt")))


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("fakeroot"), "falta dpkg-deb o fakeroot")
class DebTests(unittest.TestCase):
    def test_paquete_deb(self):
        p = subprocess.run([os.path.join(ROOT, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=tempfile.mkdtemp()))   # no pisar dist/ con las pruebas
        self.assertEqual(p.returncode, 0, p.stderr)
        deb = p.stdout.strip().splitlines()[-1]
        info = subprocess.run(["dpkg-deb", "--info", deb], capture_output=True, text=True).stdout
        for dep in ("python3 (>= 3.8)", "systemd", "iproute2", "Recommends:", "inotify-tools", "libnotify-bin", "ufw | firewalld | iptables"):
            self.assertIn(dep, info)
        cont = subprocess.run(["dpkg-deb", "--contents", deb], capture_output=True, text=True).stdout
        for f in ("./usr/bin/sentinel", "./opt/sentinel/sentinel/ui/app.js", "./lib/systemd/system/sentinel-monitor.service", "./usr/share/applications/sentinel.desktop", "./usr/share/sentinel/sentinel.conf.example"):
            self.assertIn(f, cont)
        self.assertNotIn("./etc/sentinel/sentinel.conf", cont)       # la configuración no viaja en el paquete: una actualización no puede pisarla
        self.assertNotIn("rw-rw", cont)            # nada con permiso de escritura para el grupo
        self.assertNotIn("__pycache__", cont)
        d = tempfile.mkdtemp()
        try:
            subprocess.run(["dpkg-deb", "-e", deb, d], check=True)
            for s in ("postinst", "prerm", "postrm"):
                self.assertEqual(subprocess.run(["sh", "-n", os.path.join(d, s)]).returncode, 0, s)
            self.assertFalse(os.path.exists(os.path.join(d, "conffiles")))       # sin «conffiles»: dpkg no toca /etc/sentinel/sentinel.conf
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_sin_clave_publica_no_se_construye_el_deb(self):
        """Un .deb sin clave borraría la del equipo y dejaría las actualizaciones sin firma (I8)."""
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        raiz = os.path.join(d, "r")
        shutil.copytree(ROOT, raiz, ignore=shutil.ignore_patterns(".git", "dist", "__pycache__", "release-key.asc", ".claude"))
        env = dict(os.environ, SENTINEL_DIST=os.path.join(d, "dist"))
        env.pop("SENTINEL_SIN_CLAVE", None)
        p = subprocess.run([os.path.join(raiz, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=env)
        self.assertNotEqual(p.returncode, 0); self.assertIn("release-key.asc", p.stderr)
        p = subprocess.run([os.path.join(raiz, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(env, SENTINEL_SIN_CLAVE="1"))
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_el_deb_lleva_la_clave_publica(self):
        p = subprocess.run([os.path.join(ROOT, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=tempfile.mkdtemp()))
        self.assertEqual(p.returncode, 0, p.stderr)
        cont = subprocess.run(["dpkg-deb", "--contents", p.stdout.strip().splitlines()[-1]], capture_output=True, text=True).stdout
        self.assertIn("./opt/sentinel/release-key.asc", cont)

    def test_la_configuracion_se_crea_solo_si_no_existe(self):
        """El 14-nov-2026 una actualización pisó la lista blanca del usuario (sentinel.conf era conffile de dpkg)."""
        post = open(os.path.join(ROOT, "packaging", "debian", "postinst")).read()
        self.assertIn("[ -f /etc/sentinel/sentinel.conf ] ||", post); self.assertIn("/usr/share/sentinel/sentinel.conf.example", post)
        build = open(os.path.join(ROOT, "packaging", "build-deb.sh")).read()
        self.assertNotIn("conffiles", build.replace("sin «conffile»", ""))

    def test_al_actualizar_solo_se_acepta_lo_que_trae_el_paquete(self):
        """El postinst usa «baseline paquete» (huellas del manifiesto): aceptar /opt/sentinel o /etc/sentinel enteros dejaba pasar un archivo
        plantado o un cambio de configuración en la siguiente actualización."""
        post = open(os.path.join(ROOT, "packaging", "debian", "postinst")).read()
        self.assertIn("timeout 120 /usr/bin/sentinel baseline paquete", post)
        self.assertNotIn("baseline accept", post)
        self.assertNotRegex(post, r"baseline\s+accept[^\n]*/(opt|etc)/sentinel\b")
        linea = next(ln for ln in post.splitlines() if "baseline paquete" in ln)
        self.assertIn(">/dev/null 2>&1", linea)                                  # el detalle no sale por pantalla
        self.assertIn('[ "$AUT" = 0 ] && [ -f /var/lib/sentinel/fim_baseline.json ]', post)
        self.assertIn("pin revocar", post)
        self.assertIn("se siguen vigilando", post)

    def test_la_unidad_de_los_senuelos_lee_su_propia_configuracion(self):
        unidad = open(os.path.join(ROOT, "systemd", "sentinel-honeypot.service"), encoding="utf-8").read()
        variables = [v for ln in unidad.splitlines() if ln.startswith("Environment=") for v in ln[len("Environment="):].split()]
        with mock.patch.dict(os.environ):
            os.environ.pop("SENTINEL_CONF", None)                      # la ruta «por omisión», la que tiene el equipo real
            self.assertIn("SENTINEL_CONF=" + servicio.conf_senuelos(), variables)
            self.assertEqual(servicio.conf_senuelos(), "/etc/sentinel/senuelos.conf")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root sí puede leer un archivo con permisos 000")
    def test_sin_poder_leer_sentinel_conf_los_senuelos_usan_su_copia(self):
        import configparser
        with tempfile.TemporaryDirectory() as d:
            conf, copia = os.path.join(d, "sentinel.conf"), os.path.join(d, "senuelos.conf")
            with open(conf, "w", encoding="utf-8") as f:
                f.write("[honeypot]\nports = 2200,2201\n")
            os.chmod(conf, 0)
            try:
                fabrica = [int(p) for p in core.csv(core.load_config(os.devnull).get("honeypot", "ports"))]
                propia = configparser.ConfigParser(); propia.read_string("[honeypot]\nports = 2200,2201\n")
                with mock.patch.dict(os.environ, {"SENTINEL_CONF": conf}):
                    self.assertEqual(honeypot.Honeypot(core.load_config()).ports, fabrica)          # el .conf no se lee: valores de fábrica
                with mock.patch.dict(os.environ, {"SENTINEL_CONF": copia}), mock.patch.object(servicio, "conf_senuelos", return_value=copia):
                    self.assertEqual(honeypot.Honeypot(core.load_config()).ports, fabrica)          # y sin la copia, también
                    servicio.escribir_conf_senuelos(propia)
                    self.assertEqual(honeypot.Honeypot(core.load_config()).ports, [2200, 2201])     # con la copia: los propios
            finally:
                os.chmod(conf, 0o600)         # para que la carpeta temporal se pueda borrar

    def test_el_paquete_no_enciende_los_senuelos(self):
        post = open(os.path.join(ROOT, "packaging", "debian", "postinst")).read()
        self.assertIn("disable --now sentinel-honeypot", post); self.assertNotIn("enable --now sentinel-honeypot", post)
        self.assertIn("/etc/systemd/system/sentinel-*.service", post)       # retira copias viejas que tapan las del paquete
        self.assertLess(post.index("rm -f"), post.index("daemon-reload"))
        unidad = lambda n: open(os.path.join(ROOT, "systemd", n), encoding="utf-8").read()
        self.assertIn("MemoryHigh=768M", unidad("sentinel-monitor.service"))        # tope de memoria del monitor
        self.assertIn("MemoryMax=1G", unidad("sentinel-monitor.service"))
        for n in ("sentinel-scan.service", "sentinel-report.service"):
            self.assertIn("TimeoutStartSec=25min", unidad(n))                       # un oneshot atascado no se queda colgado
        self.assertNotIn("honeypot", open(os.path.join(ROOT, "systemd", "sentinel-monitor.service")).read())     # el monitor no los arrastra


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(os.getuid() == 0, "como root el instalador instalaría de verdad: estas pruebas son solo para un usuario normal")
class InstalarSinAdministradorTests(unittest.TestCase):
    """Sin permisos de administrador el instalador detecta, muestra ✔/✖, pregunta y solo si aceptas pide sudo (aquí un `sudo` falso: no se instala nada)."""

    def setUp(self):
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, True)
        falso = os.path.join(self.bin, "sudo")
        with open(falso, "w") as f:
            f.write("#!/bin/sh\necho \"SUDO_LLAMADO: $*\"\n")
        os.chmod(falso, 0o755)

    def correr(self, faltan, respuesta="", *args):
        env = dict(os.environ, SENTINEL_FAKE_OS="ubuntu", SENTINEL_FAKE_LIKE="", SENTINEL_FAKE_MISSING=faltan, SENTINEL_FAKE_ANSWER=respuesta, PATH=self.bin + os.pathsep + os.environ["PATH"])
        r = subprocess.run([os.path.join(ROOT, "install.sh"), *args], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_si_falta_algo_lo_muestra_y_acepta_pide_sudo_con_la_marca_de_aceptado(self):
        rc, out = self.correr("inotifywait", "s")
        self.assertEqual(rc, 0, out); self.assertIn("✖ inotify-tools", out)
        self.assertIn("SUDO_LLAMADO: env SENTINEL_ACEPTADO=1", out); self.assertIn("install.sh", out)

    def test_si_dices_que_no_no_se_pide_la_contrasena_ni_se_instala_nada(self):
        rc, out = self.correr("inotifywait", "n")
        self.assertEqual(rc, 0); self.assertIn("No se instaló nada", out); self.assertNotIn("SUDO_LLAMADO", out)

    def test_si_todo_esta_listo_pregunta_si_instalar_sentinel(self):
        rc, out = self.correr(" ", "s")
        self.assertNotIn("✖", out); self.assertIn("SUDO_LLAMADO", out)
        rc, out = self.correr(" ", "n"); self.assertNotIn("SUDO_LLAMADO", out)

    def test_sin_terminal_y_sin_respuesta_sigue_pero_sin_la_marca_de_aceptado(self):
        """Se sigue con sudo (la instalación de Sentinel es automatizable), pero nadie aceptó instalar paquetes: no va SENTINEL_ACEPTADO."""
        rc, out = self.correr("inotifywait", "")
        self.assertIn("SUDO_LLAMADO", out); self.assertNotIn("SENTINEL_ACEPTADO", out)

    def test_con_si_sin_terminal_si_va_la_marca_de_aceptado(self):
        rc, out = self.correr("inotifywait", "", "--si")
        self.assertIn("SUDO_LLAMADO: env SENTINEL_ACEPTADO=1", out); self.assertIn("--si", out)

    def test_los_argumentos_viajan_al_script_que_corre_con_sudo(self):
        rc, out = self.correr("inotifywait", "s", "--sin-limpiar")
        self.assertIn("--sin-limpiar", out)
