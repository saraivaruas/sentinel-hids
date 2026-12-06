"""tests/paquete/probar.sh (la CI de paquetes, dentro de contenedores): la despedida se prueba con el paquete real al quitar y al purgar.

Se comprueba el texto del script y se ejecutan de verdad dos piezas con sustitutos: la bandeja falsa que cierra el pkill de prerm, y las copias que deja
«sentinel despedida» en una carpeta temporal."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "paquete", "probar.sh")


def texto():
    with open(SCRIPT, encoding="utf-8") as f:
        return f.read()


class PaqueteCITests(unittest.TestCase):
    def test_la_sintaxis_es_valida(self):
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)

    def test_la_despedida_se_prepara_antes_de_quitar(self):
        t = texto()
        previo = t[:t.index('echo "== quitar"')]
        self.assertIn("sentinel bans ban \"$BLOQUEO\" --horas 2 --motivo prueba", previo)
        self.assertIn("203.0.113.77", previo)
        self.assertIn("""echo '{"aplicado": {"ping": {}}}' > /var/lib/sentinel/discrecion.json""", previo)
        self.assertIn("sentinel tray", previo)
        # sin cortafuegos usable el bloqueo solo se simula: la prueba no falla por eso y lo dice
        self.assertIn("solo se simuló", previo)

    def test_al_quitar_se_comprueban_copias_bloqueo_y_bandeja(self):
        t = texto()
        quitar = t[t.index('echo "== quitar"'):t.index('echo "== purgar"')]
        for pieza in ("/var/backups/sentinel-cambios-*/discrecion.json", "/var/lib/sentinel/bans.json", "pgrep -f 'sentinel tray$'"):
            self.assertIn(pieza, quitar)

    def test_al_purgar_las_copias_siguen_ahi(self):
        t = texto()
        purgar = t[t.index('echo "== purgar"'):]
        self.assertIn("/var/backups/sentinel-cambios-*/discrecion.json", purgar)
        self.assertIn("purgar no borró las copias", purgar)

    @unittest.skipUnless(shutil.which("pkill") and shutil.which("pgrep") and shutil.which("ps"), "faltan pkill, pgrep o ps")
    def test_la_bandeja_falsa_la_cierra_el_pkill_de_prerm(self):
        # la línea de probar.sh para la bandeja falsa (dentro del contenedor): su línea de órdenes acaba en «/opt/sentinel tray»
        self.assertIn("python3 - /opt/sentinel tray <<<'import time; time.sleep(600)'", texto())
        with open(os.path.join(ROOT, "packaging", "debian", "prerm"), encoding="utf-8") as f:
            patron = re.search(r"pkill -f '([^']+)'", f.read()).group(1)
        self.assertEqual(patron, "/opt/sentinel tray$")
        # aquí no se usa el patrón tal cual: cerraría el ícono de la bandeja de verdad si Sentinel está instalado en este equipo.
        # La bandeja falsa lleva delante una carpeta única y solo se cierra esa; se comprueba aparte que el patrón del prerm la alcanzaría.
        unica = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, unica, True)
        propio = re.escape(unica) + patron
        p = subprocess.Popen([sys.executable, "-", unica + "/opt/sentinel", "tray"], stdin=subprocess.PIPE)
        self.addCleanup(lambda: p.poll() is None and p.kill())
        p.stdin.write(b"import time; time.sleep(600)"); p.stdin.close()
        for _ in range(50):
            if subprocess.run(["pgrep", "-f", propio], capture_output=True).returncode == 0:
                break
            time.sleep(0.1)
        else:
            self.fail("no arrancó la bandeja falsa")
        linea = subprocess.run(["ps", "-o", "args=", "-p", str(p.pid)], capture_output=True, text=True).stdout.strip()
        self.assertRegex(linea, patron)                                               # el pkill del prerm la cerraría
        subprocess.run(["pkill", "-f", propio], check=False)
        p.wait(timeout=10)
        self.assertNotEqual(subprocess.run(["pgrep", "-f", propio], capture_output=True).returncode, 0)

    def test_la_despedida_deja_la_copia_y_purgar_no_la_toca(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        estado, copias = os.path.join(d, "estado"), os.path.join(d, "backups")
        os.makedirs(estado); os.makedirs(copias)
        with open(os.path.join(estado, "discrecion.json"), "w") as f:
            f.write('{"aplicado": {"ping": {}}}')
        conf = os.path.join(d, "sentinel.conf")
        with open(conf, "w") as f:
            f.write("[general]\nenable_desktop = no\nenable_journal = no\n[ban]\nbackend = none\n")
        env = dict(os.environ, SENTINEL_CONF=conf, SENTINEL_STATE=estado, SENTINEL_LOG=os.path.join(d, "log"), SENTINEL_BACKUPS=copias)
        # «sentinel despedida» exige ser administrador: se llama a la misma función que usa
        orden = f"import sys; sys.path.insert(0, {ROOT!r}); from sentinel import despedida; print('\\n'.join(despedida.guardar_copias()))"
        r = subprocess.run([sys.executable, "-c", orden], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        hechas = [c for c in os.listdir(copias) if c.startswith("sentinel-cambios-")]
        self.assertEqual(len(hechas), 1, r.stdout)
        with open(os.path.join(copias, hechas[0], "discrecion.json")) as f:
            self.assertIn("ping", f.read())
        self.assertTrue(os.path.exists(os.path.join(estado, "discrecion.json")))      # el estado de Sentinel no se toca: lo borra purgar, las copias no


if __name__ == "__main__":
    unittest.main()
