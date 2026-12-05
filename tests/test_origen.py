"""Cada instalador anota de qué forma instaló Sentinel (/opt/sentinel/origen) y `update.origen()` lo lee o lo deduce."""
import contextlib
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import update

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cambio_de_carpeta(script, aqui):
    """Ejecuta de verdad el tramo «Programa en $DEST» de un instalador sobre una carpeta de prueba. Devuelve (resultado, DEST)."""
    with open(os.path.join(ROOT, script), encoding="utf-8") as f:
        s = f.read()
    tramo = s[s.index("# Todo se prepara en"):s.index('do_ ln -sf "$DEST/bin/sentinel"')]
    d = tempfile.mkdtemp()
    dest = os.path.join(d, "opt", "sentinel")
    guardado = os.path.join(d, "guardado"); os.makedirs(guardado)
    prelude = (f'set -euo pipefail; DRY=0; AQUI="{aqui}"; DEST="{dest}"; GUARDADO="{guardado}"; CLAVE="{guardado}/clave"; : > "$CLAVE"; PY=/usr/bin/python3; TMPPY=""; '
               'do_() { "$@"; }; chown() { :; }; ')
    r = subprocess.run(["bash", "-c", prelude + tramo], capture_output=True, text=True, timeout=60)
    return r, dest


def arbol_falso(con_git):
    d = tempfile.mkdtemp()
    for sub in ("sentinel", "bin", "yara"):
        os.makedirs(os.path.join(d, sub))
    open(os.path.join(d, "README.md"), "w").close(); open(os.path.join(d, "uninstall-mac.sh"), "w").close()
    if con_git:
        os.makedirs(os.path.join(d, ".git"))
    return d


class InstaladoresAnotanElOrigenTests(unittest.TestCase):
    def comprobar(self, script, aqui, esperado):
        r, dest = cambio_de_carpeta(script, aqui)
        self.addCleanup(shutil.rmtree, os.path.dirname(os.path.dirname(dest)), True); self.addCleanup(shutil.rmtree, aqui, True)
        self.assertEqual(r.returncode, 0, r.stderr)
        ruta = os.path.join(dest, "origen")
        with open(ruta) as f:
            self.assertEqual(f.read(), esperado + "\n")
        self.assertEqual(os.stat(ruta).st_mode & 0o777, 0o644)

    def test_install_sh_tarball(self):
        self.comprobar("install.sh", arbol_falso(False), "tarball")

    def test_install_sh_git_si_la_carpeta_tiene_git(self):
        self.comprobar("install.sh", arbol_falso(True), "git")

    def test_install_mac(self):
        self.comprobar("install-mac.sh", arbol_falso(False), "mac")

    def test_simulacion_no_escribe_nada_pero_lo_dice(self):
        env = dict(os.environ, SENTINEL_FAKE_OS="ubuntu", SENTINEL_FAKE_LIKE="", SENTINEL_FAKE_MISSING=" ", SENTINEL_FAKE_UNAME="Darwin")
        for script in ("install.sh", "install-mac.sh"):
            r = subprocess.run(["bash", os.path.join(ROOT, script), "--dry-run"], capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("/opt/sentinel.nuevo/origen", r.stdout)

    @unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("fakeroot"), "falta dpkg-deb o fakeroot")
    def test_el_deb_trae_el_archivo_origen_con_deb(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([os.path.join(ROOT, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=d))
        self.assertEqual(p.returncode, 0, p.stderr)
        deb = p.stdout.strip().splitlines()[-1]
        cont = subprocess.run(["dpkg-deb", "--contents", deb], capture_output=True, text=True).stdout
        linea = next(ln for ln in cont.splitlines() if ln.endswith("./opt/sentinel/origen"))
        self.assertTrue(linea.startswith("-rw-r--r-- root/root"), linea)
        x = os.path.join(d, "x"); os.makedirs(x)
        subprocess.run(["dpkg-deb", "-x", deb, x], check=True)
        with open(os.path.join(x, "opt", "sentinel", "origen")) as f:
            self.assertEqual(f.read(), "deb\n")


class OrigenTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.run = mock.Mock(return_value=(1, "no hay ningún paquete"))
        p = mock.patch.dict(os.environ, {"SNAP": ""}); p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(update.plataforma, "ES_MAC", False); p.start(); self.addCleanup(p.stop)

    def escribir(self, texto):
        with open(os.path.join(self.d, "origen"), "w") as f:
            f.write(texto)

    def test_lee_el_archivo(self):
        for o in ("deb", "tarball", "git", "mac"):
            self.escribir(o + "\n"); self.assertEqual(update.origen(self.run, self.d), o)
        self.run.assert_not_called()                              # con el archivo no se ejecuta nada

    def test_palabra_desconocida_o_vacia_se_deduce(self):
        for t in ("", "otra cosa\n", "deb; rm -rf /"):
            self.escribir(t); self.assertEqual(update.origen(self.run, self.d), "tarball")

    def test_deduce_snap_deb_mac_y_tarball(self):
        self.assertEqual(update.origen(self.run, self.d), "tarball")
        with mock.patch.dict(os.environ, {"SNAP": "/snap/sentinel/1"}):
            self.assertEqual(update.origen(self.run, self.d), "snap")
        self.assertEqual(update.origen(mock.Mock(return_value=(0, "sentinel: /opt/sentinel/bin/sentinel")), self.d), "deb")
        with mock.patch.object(update.plataforma, "ES_MAC", True):
            self.assertEqual(update.origen(self.run, self.d), "mac")
        orden = self.run.call_args[0][0]
        self.assertEqual(orden[:2], ["dpkg-query", "-S"]); self.assertEqual(orden[2], os.path.join(self.d, "bin", "sentinel"))

    def test_textos_llanos(self):
        self.assertEqual([update.origen_texto(o) for o in ("deb", "tarball", "git", "mac", "snap")],
                         ["paquete .deb", "instalador del .tar.gz", "código de git", "Mac", "Snap"])

    def test_status_muestra_instalado_desde(self):
        from sentinel import cli, servicio
        e = Env(); self.addCleanup(e.close)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), mock.patch.object(servicio, "estado", return_value="active"), mock.patch.object(update, "origen", return_value="git"):
            cli.cmd_status(None)
        lin = [ln for ln in buf.getvalue().splitlines() if "instalado desde" in ln]
        self.assertEqual(len(lin), 1); self.assertIn("código de git", lin[0])


if __name__ == "__main__":
    unittest.main()
