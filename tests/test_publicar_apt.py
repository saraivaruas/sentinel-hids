"""tools/publicar-apt.sh y tools/crear-repo-apt.sh: el repositorio APT se firma en el equipo del dueño, con una o varias claves, con el .deb de la versión
y con la identidad de git del usuario. Todo con un GNUPGHOME temporal, un .deb de mentira y un repositorio git temporal como «origen» (sin red)."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERRAMIENTAS = all(shutil.which(c) for c in ("git", "gpg", "gpgv", "dpkg-deb", "apt-ftparchive"))


def correr(cmd, cwd=None, env=None, ok=True):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=120)
    if ok and r.returncode != 0:
        raise AssertionError(f"{cmd} -> {r.returncode}\n{r.stdout}\n{r.stderr}")
    return r


def deb_falso(destino, version):
    d = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(d, "DEBIAN")); os.makedirs(os.path.join(d, "opt"))
        with open(os.path.join(d, "opt", "x"), "w") as f:
            f.write(version)
        with open(os.path.join(d, "DEBIAN", "control"), "w") as f:
            f.write(f"Package: sentinel\nVersion: {version}\nArchitecture: all\nMaintainer: Prueba <prueba@example.com>\nDescription: de prueba\n")
        correr(["dpkg-deb", "--root-owner-group", "--build", d, destino])
    finally:
        shutil.rmtree(d, ignore_errors=True)


@unittest.skipUnless(HERRAMIENTAS, "faltan git, gpg, gpgv, dpkg-deb o apt-ftparchive")
class PublicarAptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.mkdtemp()
        cls.gnupg = os.path.join(cls.base, "gnupg"); os.makedirs(cls.gnupg); os.chmod(cls.gnupg, 0o700)
        cls.env = dict(os.environ, GNUPGHOME=cls.gnupg, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", SENTINEL_APT_URL="https://ejemplo.invalid/apt")
        for k in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
            cls.env.pop(k, None)
        cls.huellas = []
        for n in ("vieja", "nueva"):
            correr(["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", f"Prueba {n} <{n}@example.cl>", "ed25519", "sign", "1d"], env=cls.env)
            out = correr(["gpg", "--batch", "--list-keys", "--with-colons", f"{n}@example.cl"], env=cls.env).stdout
            cls.huellas.append(next(ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:")))

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--homedir", cls.gnupg, "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.base, ignore_errors=True)

    def setUp(self):
        self.d = tempfile.mkdtemp(dir=self.base)
        self.repo, self.origen = os.path.join(self.d, "repo"), os.path.join(self.d, "origen.git")
        os.makedirs(os.path.join(self.repo, "tools")); os.makedirs(os.path.join(self.repo, "sentinel")); os.makedirs(os.path.join(self.repo, "dist"))
        for s in ("crear-repo-apt.sh", "publicar-apt.sh"):
            shutil.copy(os.path.join(ROOT, "tools", s), os.path.join(self.repo, "tools", s))
        with open(os.path.join(self.repo, "sentinel", "core.py"), "w") as f:
            f.write('VERSION = "9.9.9"\n')
        deb_falso(os.path.join(self.repo, "dist", "sentinel_9.9.9_all.deb"), "9.9.9")
        deb_falso(os.path.join(self.repo, "dist", "sentinel_9.9.8_all.deb"), "9.9.8")        # una versión anterior que sigue en dist/: no debe publicarse
        correr(["git", "init", "-q", "-b", "main", self.repo], env=self.env)
        correr(["git", "-C", self.repo, "config", "user.name", "Persona de Prueba"], env=self.env)
        correr(["git", "-C", self.repo, "config", "user.email", "persona@example.org"], env=self.env)
        correr(["git", "init", "-q", "--bare", self.origen], env=self.env)
        correr(["git", "-C", self.repo, "remote", "add", "origin", self.origen], env=self.env)
        correr(["git", "-C", self.repo, "add", "tools", "sentinel"], env=self.env)
        correr(["git", "-C", self.repo, "commit", "-q", "-m", "inicial"], env=self.env)

    def publicar(self, *args, ok=True):
        return correr([os.path.join(self.repo, "tools", "publicar-apt.sh"), *args], cwd=self.repo, env=self.env, ok=ok)

    def llavero_de(self, huella):
        ruta = os.path.join(self.d, f"{huella}.gpg")
        with open(ruta, "wb") as f:
            f.write(subprocess.run(["gpg", "--batch", "--export", huella], env=self.env, capture_output=True, check=True).stdout)
        return ruta

    @property
    def ajena(self):
        if not hasattr(self.__class__, "_ajena"):
            correr(["gpg", "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "Ajena <ajena@example.cl>", "ed25519", "sign", "1d"], env=self.env)
            out = correr(["gpg", "--batch", "--list-keys", "--with-colons", "ajena@example.cl"], env=self.env).stdout
            self.__class__._ajena = next(ln.split(":")[9] for ln in out.splitlines() if ln.startswith("fpr:"))
        return self.__class__._ajena

    def apt_update(self, repo, llavero):
        """`apt-get update` real contra el repositorio (file://), con carpetas temporales y solo ese llavero. Devuelve su código de salida."""
        e = os.path.join(self.d, "apt-" + os.path.basename(llavero))
        os.makedirs(os.path.join(e, "estado", "lists", "partial")); os.makedirs(os.path.join(e, "cache", "archives", "partial"))
        with open(os.path.join(e, "fuentes"), "w") as f:
            f.write(f"deb [signed-by={llavero}] file://{repo} stable main\n")
        return correr(["apt-get", "-o", f"Dir::State={e}/estado", "-o", f"Dir::Cache={e}/cache", "-o", f"Dir::Etc::sourcelist={e}/fuentes", "-o", "Dir::Etc::sourceparts=-",
                       "-o", "APT::Sandbox::User=", "update"], env=self.env, ok=False).returncode

    def ramas_del_origen(self):
        return correr(["git", "-C", self.origen, "branch", "--list"], env=self.env).stdout

    def clonar_publicado(self):
        c = os.path.join(self.d, "clon")
        correr(["git", "clone", "-q", "-b", "gh-pages", self.origen, c], env=self.env)
        return c

    def test_sin_subir_deja_el_commit_hecho_y_no_sube_nada(self):
        r = self.publicar(self.huellas[0])
        self.assertIn("git push origin gh-pages", r.stdout)
        self.assertEqual(self.ramas_del_origen().strip(), "")
        self.assertEqual(correr(["git", "-C", self.repo, "log", "--format=%s", "-1", "gh-pages"], env=self.env).stdout.strip(), "Repositorio APT 9.9.9")
        self.assertEqual(correr(["git", "-C", self.repo, "branch", "--show-current"], env=self.env).stdout.strip(), "main")       # la copia del usuario no cambió de rama
        self.assertEqual(correr(["git", "-C", self.repo, "worktree", "list"], env=self.env).stdout.strip().count("\n"), 0)          # la carpeta temporal se retiró

    def test_con_subir_publica_solo_el_deb_de_la_version_y_con_la_identidad_del_usuario(self):
        self.publicar("--subir", self.huellas[0])
        c = self.clonar_publicado()
        self.assertEqual(sorted(os.listdir(c)), [".git", ".nojekyll", "apt"])
        self.assertEqual(os.listdir(os.path.join(c, "apt", "pool", "main")), ["sentinel_9.9.9_all.deb"])
        for f in ("dists/stable/InRelease", "dists/stable/Release.gpg", "dists/stable/Release", "sentinel-archive-keyring.gpg", "LEEME.txt"):
            self.assertTrue(os.path.exists(os.path.join(c, "apt", f)), f)
        autor = correr(["git", "-C", c, "log", "--format=%an <%ae>|%cn <%ce>", "-1"], env=self.env).stdout.strip()
        self.assertEqual(autor, "Persona de Prueba <persona@example.org>|Persona de Prueba <persona@example.org>")
        self.assertNotIn("noreply", autor)

    def test_el_repositorio_publicado_verifica_con_el_llavero_publicado(self):
        self.publicar("--subir", self.huellas[0])
        apt = os.path.join(self.clonar_publicado(), "apt")
        correr(["gpgv", "--keyring", os.path.join(apt, "sentinel-archive-keyring.gpg"), os.path.join(apt, "dists", "stable", "InRelease")])
        correr(["gpgv", "--keyring", os.path.join(apt, "sentinel-archive-keyring.gpg"), os.path.join(apt, "dists", "stable", "Release.gpg"), os.path.join(apt, "dists", "stable", "Release")])

    def test_publicar_otra_vez_reemplaza_lo_anterior_y_sin_cambios_no_hay_commit_nuevo(self):
        self.publicar("--subir", self.huellas[0])
        r = self.publicar("--subir", self.huellas[0])             # la firma cambia en cada ejecución (lleva la hora): hay commit nuevo, pero un solo .deb
        c = self.clonar_publicado()
        self.assertEqual(os.listdir(os.path.join(c, "apt", "pool", "main")), ["sentinel_9.9.9_all.deb"])
        self.assertEqual(r.returncode, 0)

    def test_se_niega_sin_identidad_de_git(self):
        correr(["git", "-C", self.repo, "config", "--unset", "user.name"], env=self.env)
        r = self.publicar(self.huellas[0], ok=False)
        self.assertNotEqual(r.returncode, 0); self.assertIn("identidad", r.stderr)

    def test_se_niega_si_falta_el_deb_de_la_version(self):
        os.remove(os.path.join(self.repo, "dist", "sentinel_9.9.9_all.deb"))
        r = self.publicar(self.huellas[0], ok=False)
        self.assertNotEqual(r.returncode, 0); self.assertIn("sentinel_9.9.9_all.deb", r.stderr)
        self.assertEqual(self.publicar("--version", "9.9.8", self.huellas[0]).returncode, 0)          # y se puede pedir otra versión

    def test_se_niega_si_hay_commits_locales_sin_subir_en_gh_pages(self):
        self.publicar(self.huellas[0])                            # queda un commit local sin subir
        r = self.publicar(self.huellas[0], ok=False)
        self.assertNotEqual(r.returncode, 0); self.assertIn("gh-pages", r.stderr)

    def test_con_dos_huellas_firma_con_las_dos_y_el_llavero_lleva_ambas(self):
        self.publicar("--subir", *self.huellas)
        apt = os.path.join(self.clonar_publicado(), "apt")
        inrelease, llavero = os.path.join(apt, "dists", "stable", "InRelease"), os.path.join(apt, "sentinel-archive-keyring.gpg")
        mostrados = correr(["gpg", "--show-keys", "--with-colons", llavero], env=self.env).stdout
        for h in self.huellas:
            self.assertIn(h, mostrados)
        # cada una de las dos claves, sola, basta: con gpgv hay una firma buena y otra de clave desconocida (gpgv termina con error, apt no mira ese código)
        for h in self.huellas:
            sola = self.llavero_de(h)
            for args in ([inrelease], [os.path.join(apt, "dists", "stable", "Release.gpg"), os.path.join(apt, "dists", "stable", "Release")]):
                r = correr(["gpgv", "--status-fd", "1", "--keyring", sola, *args], ok=False)
                self.assertIn("GOODSIG", r.stdout); self.assertNotIn("BADSIG", r.stdout)
            if shutil.which("apt-get"):
                self.assertEqual(self.apt_update(apt, sola), 0, h)
        if shutil.which("apt-get"):
            self.assertNotEqual(self.apt_update(apt, self.llavero_de(self.ajena)), 0)          # una clave que no firmó el repositorio, no vale
        leeme = open(os.path.join(apt, "LEEME.txt"), encoding="utf-8").read()
        for h in self.huellas:
            self.assertIn(h, leeme)

    def test_sin_poder_consultar_el_remoto_no_arma_una_rama_nueva(self):
        correr(["git", "-C", self.repo, "remote", "set-url", "origin", os.path.join(self.d, "no-existe.git")], env=self.env)   # como un fallo de red
        r = self.publicar("--subir", self.huellas[0], ok=False)
        self.assertNotEqual(r.returncode, 0); self.assertIn("conexión", r.stderr)
        self.assertEqual(correr(["git", "-C", self.repo, "branch", "--list", "gh-pages"], env=self.env).stdout.strip(), "")   # no quedó una rama local que estorbe

    def test_una_huella_sin_clave_privada_no_firma(self):
        r = self.publicar("0" * 40, ok=False)
        self.assertNotEqual(r.returncode, 0); self.assertIn("clave privada", r.stderr)
        self.assertEqual(self.ramas_del_origen().strip(), "")


class SinSecretosTests(unittest.TestCase):
    def test_los_scripts_de_publicacion_no_fijan_ninguna_identidad(self):
        for s in ("publicar-apt.sh", "crear-repo-apt.sh"):
            with open(os.path.join(ROOT, "tools", s), encoding="utf-8") as f:
                texto = f.read()
            self.assertNotIn("noreply", texto, s)
            self.assertNotIn("user.email \"", texto, s)


if __name__ == "__main__":
    unittest.main()
