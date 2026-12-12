import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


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


class InstalarMacTests(unittest.TestCase):
    def correr(self, uname, *args):
        return subprocess.run(["bash", os.path.join(ROOT, "install-mac.sh"), *args], capture_output=True, text=True, timeout=30, env=dict(os.environ, SENTINEL_FAKE_UNAME=uname))

    def test_en_linux_no_hace_nada(self):
        r = self.correr("Linux", "--dry-run")
        self.assertEqual(r.returncode, 1); self.assertIn("install.sh", r.stdout)

    def test_simulacion_muestra_los_pasos_en_orden(self):
        r = self.correr("Darwin", "--dry-run")
        self.assertEqual(r.returncode, 0, r.stderr)
        s = r.stdout
        # las tareas se escriben antes de la referencia: así Sentinel no se reporta a sí mismo como programa de arranque nuevo
        ref = s.index("bin/sentinel baseline ")                                  # «init» o «accept», según haya ya una referencia en este equipo
        self.assertLess(s.index("servicio.instalar"), ref); self.assertLess(ref, s.index("servicio.iniciar"))
        self.assertTrue(all("[simulación]" in ln for ln in s.splitlines() if "rm -rf" in ln))

    def test_deja_el_desinstalador_junto_al_programa(self):
        s = self.correr("Darwin", "--dry-run").stdout
        copia = next(ln for ln in s.splitlines() if "cp -R" in ln)
        self.assertIn("uninstall-mac.sh", copia); self.assertTrue(copia.endswith("/opt/sentinel.nuevo/"))
        self.assertIn("sudo /opt/sentinel/uninstall-mac.sh", s)                      # y dice cómo usarlo
        self.assertTrue(os.access(os.path.join(ROOT, "uninstall-mac.sh"), os.X_OK))

    def test_deja_el_panel_en_aplicaciones(self):
        r = self.correr("Darwin", "--dry-run")
        self.assertIn("/Applications/Sentinel.app/Contents/MacOS/Sentinel", r.stdout)
        with open(os.path.join(ROOT, "packaging", "macos", "Info.plist"), "rb") as f:
            d = plistlib.load(f)
        self.assertEqual(d["CFBundleExecutable"], "Sentinel")
        self.assertTrue(os.access(os.path.join(ROOT, "packaging", "macos", "abrir-panel"), os.X_OK))
        self.assertEqual(d["LSArchitecturePriority"][0], "arm64")                      # en Apple Silicon no se abre en modo Intel: el Python de Apple no carga con Rosetta
        with open(os.path.join(ROOT, "packaging", "macos", "abrir-panel"), encoding="utf-8") as f:
            self.assertIn("arch -arm64", f.read())

    def test_icono_de_la_barra_de_menu_antes_de_la_referencia(self):
        s = self.correr("Darwin", "--dry-run").stdout
        self.assertLess(s.index("sentinel-barra"), s.index("bin/sentinel baseline "))     # así su arranque no sale como programa nuevo
        with open(os.path.join(ROOT, "packaging", "macos", "barra.plist"), "rb") as f:
            d = plistlib.load(f)
        self.assertEqual(d["ProgramArguments"], ["/opt/sentinel/bin/sentinel-barra"]); self.assertEqual(d["LimitLoadToSessionType"], "Aqua"); self.assertNotIn("UserName", d)

    def test_con_python_incluido_no_hacen_falta_las_herramientas_de_apple(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(ROOT, "install-mac.sh"), d)
            os.makedirs(os.path.join(d, "runtime"))
            open(os.path.join(d, "runtime", os.uname().machine + ".tar.gz"), "w").close()
            r = subprocess.run(["bash", os.path.join(d, "install-mac.sh"), "--dry-run"], capture_output=True, text=True, timeout=30, env=dict(os.environ, SENTINEL_FAKE_UNAME="Darwin"))
        self.assertEqual(r.returncode, 0, r.stderr); s = r.stdout
        self.assertIn("Python: /opt/sentinel/runtime/bin/python3", s); self.assertNotIn("/usr/bin/python3", s)
        self.assertLess(s.index("instalar el Python incluido"), s.index("precompilar")); self.assertLess(s.index("precompilar"), s.index("bin/sentinel baseline "))
        self.assertLess(s.index("rm -rf /opt/sentinel"), s.index("instalar el Python incluido"))      # no se borra después de copiarlo

    def test_con_el_icono_ya_compilado_no_se_compila(self):
        with tempfile.TemporaryDirectory() as d:
            shutil.copy(os.path.join(ROOT, "install-mac.sh"), d)
            os.makedirs(os.path.join(d, "prebuilt"))
            open(os.path.join(d, "prebuilt", "sentinel-barra"), "w").close()
            s = subprocess.run(["bash", os.path.join(d, "install-mac.sh"), "--dry-run"], capture_output=True, text=True, timeout=30, env=dict(os.environ, SENTINEL_FAKE_UNAME="Darwin")).stdout
        self.assertIn("copiar el icono ya compilado", s)
        self.assertIn("compilar sentinel-barra", self.correr("Darwin", "--dry-run").stdout)       # desde el código se sigue compilando

    def test_el_programa_se_prepara_aparte_y_se_cambia_casi_de_golpe(self):
        s = self.correr("Darwin", "--dry-run").stdout
        self.assertLess(s.index("mkdir -p /opt/sentinel.nuevo"), s.index("mv /opt/sentinel.nuevo /opt/sentinel"))
        self.assertTrue(all(ln.rstrip().endswith((".nuevo", ".viejo")) for ln in s.splitlines() if "rm -rf /opt/sentinel" in ln and "__pycache__" not in ln))
        self.assertIn("precompilar /opt/sentinel", s)

    def test_el_cambio_de_carpeta_reemplaza_y_no_deja_restos(self):
        r, dest = correr_cambio_de_carpeta("install-mac.sh", ROOT)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "sentinel", "core.py")))
        self.assertFalse(os.path.exists(os.path.join(dest, "viejo.txt")))
        with open(os.path.join(dest, "python")) as f:
            self.assertEqual(f.read().strip(), sys.executable)
        for sufijo in (".nuevo", ".viejo"):
            self.assertFalse(os.path.exists(dest + sufijo))

    def test_si_falla_la_copia_la_version_anterior_sigue_intacta(self):
        vacia = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, vacia, True)
        r, dest = correr_cambio_de_carpeta("install-mac.sh", vacia)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(os.path.isfile(os.path.join(dest, "viejo.txt")))

    def test_quita_los_permisos_extendidos_antes_de_poner_el_programa_en_su_lugar(self):
        s = self.correr("Darwin", "--dry-run").stdout
        self.assertLess(s.index("chmod -R go-w /opt/sentinel.nuevo"), s.index("chmod -R -N /opt/sentinel.nuevo"))
        self.assertLess(s.index("chmod -R -N /opt/sentinel.nuevo"), s.index("mv /opt/sentinel.nuevo /opt/sentinel"))

    def test_el_cambio_de_carpeta_quita_las_acl_de_la_carpeta_nueva(self):
        registro = os.path.join(tempfile.mkdtemp(), "ordenes"); self.addCleanup(shutil.rmtree, os.path.dirname(registro), True)
        falso = f'chmod() {{ echo "chmod $*" >> "{registro}"; if [ "$1 $2" = "-R -N" ]; then return 0; fi; command chmod "$@"; }}; '      # en Linux no hay «chmod -N»
        r, dest = correr_cambio_de_carpeta("install-mac.sh", ROOT, falso)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertNotIn("Aviso", r.stderr)
        with open(registro) as f:
            self.assertIn(f"chmod -R -N {dest}.nuevo", f.read().splitlines())
        self.assertTrue(os.path.isfile(os.path.join(dest, "sentinel", "core.py")))

    def test_si_no_se_pueden_quitar_las_acl_avisa_y_sigue(self):
        falso = 'chmod() { if [ "$1 $2" = "-R -N" ]; then return 1; fi; command chmod "$@"; }; '
        r, dest = correr_cambio_de_carpeta("install-mac.sh", ROOT, falso)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True)
        self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("no se pudieron quitar los permisos extendidos (ACL)", r.stderr); self.assertIn("sentinel doctor", r.stderr)
        self.assertTrue(os.path.isfile(os.path.join(dest, "sentinel", "core.py")))

    def cargar_barra(self, sigue_cargado, fallos_al_cargar):
        """Ejecuta de verdad cargar_barra de install-mac.sh con un launchctl falso: «print» dice que el icono viejo sigue cargado las primeras
        `sigue_cargado` veces y «bootstrap» falla las primeras `fallos_al_cargar`. Devuelve (código, órdenes en el orden en que se dieron)."""
        with open(os.path.join(ROOT, "install-mac.sh"), encoding="utf-8") as f:
            s = f.read()
        inicio = s.index("cargar_barra() {")
        funcion = s[inicio:s.index("\n}\n", inicio) + 3]
        registro = os.path.join(tempfile.mkdtemp(), "ordenes"); self.addCleanup(shutil.rmtree, os.path.dirname(registro), True)
        falso = (f'BARRA=/Library/LaunchAgents/io.github.saraivaruas.sentinel.barra.plist; R="{registro}"; QUEDA={sigue_cargado}; FALLA={fallos_al_cargar}\n'
                 'sleep() { echo "sleep $*" >> "$R"; }\n'
                 'launchctl() { echo "launchctl $*" >> "$R"; case "$1" in\n'
                 '  print) if [ "$QUEDA" -gt 0 ]; then QUEDA=$((QUEDA-1)); return 0; fi; return 113;;\n'
                 '  bootstrap) if [ "$FALLA" -gt 0 ]; then FALLA=$((FALLA-1)); return 5; fi; return 0;;\n'
                 'esac; }\n')
        r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + falso + funcion + "if cargar_barra 501; then echo rc=0; else echo rc=1; fi"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(registro) as f:
            return int(r.stdout.strip().split("=")[1]), f.read().splitlines()

    def test_el_icono_se_carga_cuando_launchd_solto_el_viejo(self):
        rc, ordenes = self.cargar_barra(sigue_cargado=2, fallos_al_cargar=0)
        self.assertEqual(rc, 0)
        e = "gui/501/io.github.saraivaruas.sentinel.barra"
        self.assertEqual(ordenes, [f"launchctl bootout {e}", f"launchctl print {e}", "sleep 0.5", f"launchctl print {e}", "sleep 0.5", f"launchctl print {e}",
                                   "launchctl bootstrap gui/501 /Library/LaunchAgents/io.github.saraivaruas.sentinel.barra.plist"])

    def test_si_cargar_el_icono_falla_se_reintenta(self):
        rc, ordenes = self.cargar_barra(sigue_cargado=0, fallos_al_cargar=2)
        self.assertEqual(rc, 0)
        self.assertEqual(sum(o.startswith("launchctl bootstrap") for o in ordenes), 3)

    def test_si_el_icono_no_se_puede_cargar_se_rinde(self):
        rc, ordenes = self.cargar_barra(sigue_cargado=0, fallos_al_cargar=99)
        self.assertEqual(rc, 1)
        self.assertEqual(sum(o.startswith("launchctl bootstrap") for o in ordenes), 3)

    def test_si_launchd_no_suelta_el_icono_no_espera_para_siempre(self):
        rc, ordenes = self.cargar_barra(sigue_cargado=99, fallos_al_cargar=0)
        self.assertEqual(rc, 0)
        self.assertEqual(sum(o.startswith("launchctl print") for o in ordenes), 20)
        self.assertEqual(ordenes[-1], "launchctl bootstrap gui/501 /Library/LaunchAgents/io.github.saraivaruas.sentinel.barra.plist")

    def test_al_arrancar_el_icono_se_carga_con_espera(self):
        with open(os.path.join(ROOT, "install-mac.sh"), encoding="utf-8") as f:
            s = f.read()
        self.assertEqual(s.count("launchctl bootstrap"), 1)                  # solo dentro de cargar_barra
        self.assertIn('cargar_barra "$(id -u "$USUARIO")" || echo "  El icono de la barra aparecerá cuando vuelvas a iniciar sesión."', s)

    def test_sin_python_incluido_sigue_usando_el_del_sistema(self):
        s = self.correr("Darwin", "--dry-run").stdout
        self.assertNotIn("runtime", s); self.assertIn("precompilar", s)


class DesinstalarMacPermisoTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(ROOT, "uninstall-mac.sh"), encoding="utf-8") as f:
            self.s = f.read()

    def test_solo_resetea_el_permiso_de_sentinel(self):
        resets = [ln for ln in self.s.splitlines() if "tccutil" in ln and not ln.lstrip().startswith("#")]
        self.assertEqual(len(resets), 1)
        self.assertIn("tccutil reset SystemPolicyAllFiles io.github.saraivaruas.sentinel ", resets[0])
        self.assertNotIn("org.python", self.s)
        with open(os.path.join(ROOT, "packaging", "macos", "Info.plist"), "rb") as f:
            self.assertEqual(plistlib.load(f)["CFBundleIdentifier"], "io.github.saraivaruas.sentinel")      # el identificador del reset es el de Sentinel.app

    def test_lee_el_python_antes_de_borrar_el_programa(self):
        self.assertLess(self.s.index('PY_ANOTADO="$(head'), self.s.index('rm -rf "$DEST"'))
        self.assertLess(self.s.index('rm -rf "$DEST"'), self.s.index("tccutil reset"))
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(ROOT, "uninstall-mac.sh")]).returncode, 0)

    def mensaje(self, anotado):
        tramo = self.s[self.s.index("echo\necho \"Falta un paso"):]
        r = subprocess.run(["bash", "-c", f'DEST=/opt/sentinel; PY_ANOTADO="{anotado}"\n' + tramo], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_explica_que_quitar_a_mano(self):
        propio = self.mensaje("/opt/sentinel/runtime/bin/python3")
        self.assertIn("Acceso total al disco", propio); self.assertIn("«−»", propio); self.assertIn("ya apunta a un programa borrado", propio)
        sistema = self.mensaje("/usr/bin/python3")
        self.assertIn("/usr/bin/python3", sistema); self.assertIn("salvo que lo uses para otra cosa", sistema); self.assertNotIn("borrado", sistema)
        general = self.mensaje("")
        self.assertIn("Acceso total al disco", general); self.assertNotIn("Era ", general)


if __name__ == "__main__":
    unittest.main()
