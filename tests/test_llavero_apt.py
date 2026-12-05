"""El .deb lleva el llavero de APT (todas las claves de release-key.asc) y el postinst pone al día el que el usuario copió a /etc/apt/keyrings."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LLAVERO = "./usr/share/keyrings/sentinel-archive-keyring.gpg"


def construir(**extra):
    d = tempfile.mkdtemp()
    p = subprocess.run([os.path.join(ROOT, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=d, **extra))
    return d, p


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("fakeroot"), "falta dpkg-deb o fakeroot")
class LlaveroEnElDebTests(unittest.TestCase):
    def test_el_deb_lleva_el_llavero_binario_con_las_claves_del_archivo(self):
        d, p = construir()
        self.addCleanup(shutil.rmtree, d, True)
        self.assertEqual(p.returncode, 0, p.stderr)
        deb = p.stdout.strip().splitlines()[-1]
        cont = subprocess.run(["dpkg-deb", "--contents", deb], capture_output=True, text=True).stdout
        self.assertIn(LLAVERO, cont); self.assertIn("./opt/sentinel/release-key.asc", cont)
        salida = os.path.join(d, "x"); os.makedirs(salida)
        subprocess.run(["dpkg-deb", "-x", deb, salida], check=True)
        llavero = os.path.join(salida, LLAVERO[2:])
        with open(llavero, "rb") as f:
            self.assertFalse(f.read(30).startswith(b"-----BEGIN"))                  # binario, no «armored»: es el formato de signed-by
        if shutil.which("gpg"):
            with tempfile.TemporaryDirectory() as h:
                os.chmod(h, 0o700)
                huellas = lambda archivo: sorted(ln for ln in subprocess.run(["gpg", "--homedir", h, "--batch", "--show-keys", "--with-colons", archivo], capture_output=True, text=True).stdout.splitlines() if ln.startswith("fpr:"))
                self.assertTrue(huellas(llavero))
                self.assertEqual(huellas(llavero), huellas(os.path.join(ROOT, "packaging", "release-key.asc")))

    def test_con_sin_clave_y_sin_archivo_de_clave_no_hay_llavero(self):
        raiz_d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, raiz_d, True)
        raiz = os.path.join(raiz_d, "r")
        shutil.copytree(ROOT, raiz, ignore=shutil.ignore_patterns(".git", "dist", "__pycache__", "release-key.asc", ".claude"))
        d = os.path.join(raiz_d, "dist")
        p = subprocess.run([os.path.join(raiz, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=d, SENTINEL_SIN_CLAVE="1"))
        self.assertEqual(p.returncode, 0, p.stderr)
        cont = subprocess.run(["dpkg-deb", "--contents", p.stdout.strip().splitlines()[-1]], capture_output=True, text=True).stdout
        self.assertNotIn("sentinel-archive-keyring.gpg", cont)


@unittest.skipIf(sys.platform == "darwin", "el postinst solo corre en Debian y usa «stat -c» de GNU")
class PostinstLlaveroTests(unittest.TestCase):
    """Ejecuta de verdad el bloque del postinst, con rutas temporales."""

    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.nuevo, self.apt = os.path.join(self.d, "paquete.gpg"), os.path.join(self.d, "keyrings", "sentinel-archive-keyring.gpg")
        os.makedirs(os.path.dirname(self.apt))
        with open(os.path.join(ROOT, "packaging", "debian", "postinst"), encoding="utf-8") as f:
            texto = f.read()
        i = texto.index("# --- llavero: inicio ---"); j = texto.index("# --- llavero: fin ---")
        self.bloque = texto[i:j]

    def correr(self, uid_de_root=None):
        bloque = self.bloque.replace("/usr/share/keyrings/sentinel-archive-keyring.gpg", self.nuevo).replace("/etc/apt/keyrings/sentinel-archive-keyring.gpg", self.apt)
        bloque = bloque.replace('= 0 ]', f"= {os.getuid() if uid_de_root is None else uid_de_root} ]")        # aquí «root» es quien ejecuta la prueba
        r = subprocess.run(["sh", "-c", "set -e\n" + bloque], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)

    def escribir(self, ruta, texto):
        with open(ruta, "w") as f:
            f.write(texto)

    def leer(self, ruta):
        with open(ruta) as f:
            return f.read()

    def test_reemplaza_el_llavero_que_el_usuario_ya_tenia(self):
        self.escribir(self.nuevo, "claves nuevas"); self.escribir(self.apt, "claves viejas"); os.chmod(self.apt, 0o600)
        self.correr()
        self.assertEqual(self.leer(self.apt), "claves nuevas")
        self.assertEqual(stat.S_IMODE(os.stat(self.apt).st_mode), 0o644)
        self.assertEqual(os.listdir(os.path.dirname(self.apt)), ["sentinel-archive-keyring.gpg"])            # sin restos temporales

    def test_si_no_lo_tenia_no_lo_crea(self):
        self.escribir(self.nuevo, "claves nuevas")
        self.correr()
        self.assertFalse(os.path.exists(self.apt))

    def test_no_sigue_enlaces(self):
        self.escribir(self.nuevo, "claves nuevas"); otro = os.path.join(self.d, "otro"); self.escribir(otro, "intacto")
        os.symlink(otro, self.apt)
        self.correr()
        self.assertEqual(self.leer(otro), "intacto"); self.assertTrue(os.path.islink(self.apt))

    def test_solo_si_es_de_root(self):
        self.escribir(self.nuevo, "claves nuevas"); self.escribir(self.apt, "claves viejas")
        self.correr(uid_de_root=4242)                                   # el archivo es de otro usuario que no es root
        self.assertEqual(self.leer(self.apt), "claves viejas")

    def test_si_el_paquete_no_trae_llavero_no_toca_nada(self):
        self.escribir(self.apt, "claves viejas")
        self.correr()
        self.assertEqual(self.leer(self.apt), "claves viejas")

    def test_ya_al_dia_no_se_reescribe(self):
        self.escribir(self.nuevo, "iguales"); self.escribir(self.apt, "iguales"); os.utime(self.apt, (1, 1))
        self.correr()
        self.assertEqual(os.stat(self.apt).st_mtime, 1)

    def test_el_bloque_esta_dentro_de_configure_y_antes_de_systemd(self):
        with open(os.path.join(ROOT, "packaging", "debian", "postinst"), encoding="utf-8") as f:
            texto = f.read()
        self.assertGreater(texto.index("# --- llavero: inicio ---"), texto.index('if [ "$1" = "configure" ]'))
        self.assertLess(texto.index("# --- llavero: fin ---"), texto.index("/run/systemd/system"))


if __name__ == "__main__":
    unittest.main()
