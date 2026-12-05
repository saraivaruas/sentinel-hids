"""tools/crear-clave-de-publicacion.sh AÑADE la clave pública nueva a release-key.asc sin borrar la vieja. Se prueba con un GNUPGHOME temporal."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def huellas(archivo, env):
    out = subprocess.run(["gpg", "--batch", "--show-keys", "--with-colons", archivo], env=env, capture_output=True, text=True, check=True).stdout
    return [ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:")]


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class CrearClaveTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(os.path.join(self.repo, "tools")); os.makedirs(os.path.join(self.repo, "packaging"))
        shutil.copy(os.path.join(ROOT, "tools", "crear-clave-de-publicacion.sh"), os.path.join(self.repo, "tools"))
        self.gnupg = os.path.join(self.d, "gnupg"); os.makedirs(self.gnupg); os.chmod(self.gnupg, 0o700)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", self.gnupg, "--kill", "all"], capture_output=True)
        # un «gpg» que pone la frase vacía por la línea de órdenes: la prueba no puede abrir el cuadro de la frase secreta
        falso = os.path.join(self.d, "bin"); os.makedirs(falso)
        real = shutil.which("gpg")
        with open(os.path.join(falso, "gpg"), "w") as f:
            f.write(f'#!/bin/sh\nexec "{real}" --batch --no-tty --pinentry-mode loopback --passphrase "" "$@"\n')
        os.chmod(os.path.join(falso, "gpg"), 0o755)
        self.env = dict(os.environ, GNUPGHOME=self.gnupg, PATH=falso + os.pathsep + os.environ["PATH"])
        self.archivo = os.path.join(self.repo, "packaging", "release-key.asc")

    def ejecutar(self, correo, nombre="Prueba", env=None):
        return subprocess.run([os.path.join(self.repo, "tools", "crear-clave-de-publicacion.sh"), nombre, correo], env=env or self.env, capture_output=True, text=True, timeout=60)

    def crear(self, correo, nombre="Prueba"):
        r = self.ejecutar(correo, nombre)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_la_segunda_clave_se_anade_sin_borrar_la_primera(self):
        self.crear("uno@example.cl")
        primera = huellas(self.archivo, self.env)
        self.assertEqual(len(primera), 1)
        salida = self.crear("dos@example.cl")
        ambas = huellas(self.archivo, self.env)
        self.assertEqual(len(ambas), 2); self.assertEqual(ambas[0], primera[0])
        for h in ambas:
            self.assertIn(h, salida)

    def test_mismo_correo_otra_clave_no_confunde_las_huellas(self):
        self.crear("uno@example.cl"); self.crear("uno@example.cl", nombre="Prueba renovada")
        self.assertEqual(len(set(huellas(self.archivo, self.env))), 2)

    def test_el_mensaje_ya_no_dice_que_no_va_a_git_y_recomienda_copias(self):
        salida = self.crear("uno@example.cl")
        self.assertNotIn("NO va a git", salida); self.assertIn("SÍ va a git", salida)
        for pista in ("export-secret-keys", "gen-revoke", "FUERA de este equipo"):
            self.assertIn(pista, salida)

    def test_la_clave_no_trae_subclaves(self):
        self.crear("uno@example.cl")
        tipos = subprocess.run(["gpg", "--batch", "--show-keys", "--with-colons", self.archivo], env=self.env, capture_output=True, text=True).stdout
        self.assertFalse([ln for ln in tipos.splitlines() if ln.startswith("sub:")])

    def test_la_segunda_clave_queda_certificada_por_la_primera(self):
        self.crear("uno@example.cl"); primera = huellas(self.archivo, self.env)[0]
        self.crear("dos@example.cl"); nueva = huellas(self.archivo, self.env)[1]
        out = subprocess.run(["gpg", "--batch", "--with-colons", "--check-sigs", nueva], env=self.env, capture_output=True, text=True).stdout
        emisores = [ln.split(":")[12] for ln in out.splitlines() if ln.startswith("sig:!")]
        self.assertIn(primera[-16:], [e[-16:] for e in emisores])
        # y la certificación viaja en el archivo público que se publica
        importado = os.path.join(self.d, "importado"); os.makedirs(importado); os.chmod(importado, 0o700)
        env2 = dict(self.env, GNUPGHOME=importado)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", importado, "--kill", "all"], capture_output=True)
        subprocess.run(["gpg", "--batch", "--import", self.archivo], env=env2, capture_output=True, check=True)
        out = subprocess.run(["gpg", "--batch", "--with-colons", "--list-sigs", nueva], env=env2, capture_output=True, text=True).stdout
        self.assertIn(primera[-16:], out.upper())

    def test_sin_la_privada_de_la_primera_falla_y_no_cambia_el_archivo(self):
        self.crear("uno@example.cl")
        antes = open(self.archivo, "rb").read()
        otro = os.path.join(self.d, "otro"); os.makedirs(otro); os.chmod(otro, 0o700)    # un llavero donde la primera no está
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", otro, "--kill", "all"], capture_output=True)
        r = self.ejecutar("dos@example.cl", env=dict(self.env, GNUPGHOME=otro))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("certificar", r.stderr)
        self.assertEqual(open(self.archivo, "rb").read(), antes)


if __name__ == "__main__":
    unittest.main()
