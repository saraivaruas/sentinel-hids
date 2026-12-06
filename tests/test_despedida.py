"""Desinstalar no puede dejar bloqueos puestos ni borrar lo necesario para deshacer los cambios."""
import io
import os
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import cli, pin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class DespedidaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.copias = os.path.join(self.e.dir, "copias")
        for p in (mock.patch.dict(os.environ, {"SENTINEL_BACKUPS": self.copias}), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", return_value=(0, "")),
                  mock.patch.object(pin, "required", return_value=False)):
            p.start(); self.addCleanup(p.stop)

    def correr(self):
        salida = io.StringIO()
        with redirect_stdout(salida), redirect_stderr(salida):
            return cli.main(["despedida"]), salida.getvalue()

    def test_quita_los_bloqueos_y_guarda_las_copias(self):
        estado = core.state_dir()
        core.atomic_write_json(os.path.join(estado, "bans.json"), {"203.0.113.9": {"until": core.now() + 3600, "backend": "iptables"}})
        core.atomic_write_json(os.path.join(estado, "endurecer", "20261201-100000", "manifiesto.json"), {"medidas": []})
        core.atomic_write_json(os.path.join(estado, "discrecion.json"), {"aplicado": {"ping": {}}})
        os.makedirs(os.path.join(estado, "firewall-copia-1"))
        rc, texto = self.correr()
        self.assertEqual(rc, 0, texto); self.assertEqual(core.read_json(os.path.join(estado, "bans.json")), {})
        (carpeta,) = os.listdir(self.copias)
        self.assertEqual(sorted(os.listdir(os.path.join(self.copias, carpeta))), ["discrecion.json", "endurecer", "firewall-copia-1"])
        for parte in ("1 bloqueo", "endurecer revertir", "discrecion revertir", "firewall restaurar", carpeta):
            self.assertIn(parte, texto)
        self.assertNotIn("identidad restaurar", texto)

    def test_sin_cambios_no_crea_copias(self):
        core.atomic_write_json(os.path.join(core.state_dir(), "discrecion.json"), {"aplicado": {}})
        rc, texto = self.correr()
        self.assertEqual(rc, 0); self.assertIn("no dejó cambios", texto); self.assertFalse(os.path.exists(self.copias))

    def test_con_pin_hace_falta_haberlo_demostrado(self):
        with mock.patch.object(pin, "required", return_value=True), mock.patch.object(pin, "ask", return_value=None):
            self.assertEqual(self.correr()[0], 2)
            with mock.patch.object(pin, "stop_authorized", return_value=True):
                self.assertEqual(self.correr()[0], 0)

    def test_solo_copias_no_pide_pin_ni_quita_bloqueos(self):
        estado = core.state_dir()
        core.atomic_write_json(os.path.join(estado, "bans.json"), {"203.0.113.9": {"until": core.now() + 3600, "backend": "iptables"}})
        core.atomic_write_json(os.path.join(estado, "discrecion.json"), {"aplicado": {"ping": {}}})
        salida = io.StringIO()
        with mock.patch.object(pin, "required", return_value=True), mock.patch.object(pin, "ask", return_value=None), mock.patch.object(pin, "stop_authorized", return_value=False), \
                redirect_stdout(salida), redirect_stderr(salida):
            rc = cli.main(["despedida", "--solo-copias"])
        self.assertEqual(rc, 0, salida.getvalue())
        self.assertIn("203.0.113.9", core.read_json(os.path.join(estado, "bans.json")))       # el bloqueo sigue puesto
        (carpeta,) = os.listdir(self.copias)
        self.assertEqual(os.listdir(os.path.join(self.copias, carpeta)), ["discrecion.json"])
        self.assertIn("siguen puestos", salida.getvalue()); self.assertIn("Los bloqueos de Sentinel", salida.getvalue())

    def test_despedida_completa_sigue_exigiendo_el_pin(self):
        with mock.patch.object(pin, "required", return_value=True), mock.patch.object(pin, "ask", return_value=None), mock.patch.object(pin, "stop_authorized", return_value=False):
            rc, texto = self.correr()
        self.assertEqual(rc, 2, texto); self.assertIn("PIN", texto)

    def test_gancho_remove_del_snap(self):
        import stat
        import subprocess
        import tempfile
        gancho = os.path.join(ROOT, "snap", "hooks", "remove")
        modo = stat.S_IMODE(os.stat(gancho).st_mode)       # en git es 755; en disco depende de la umask de quien lo descargó (002 deja 775)
        self.assertEqual(modo & 0o111, 0o111); self.assertFalse(modo & 0o002)
        self.assertEqual(subprocess.run(["sh", "-n", gancho]).returncode, 0)
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "bin"))
        registro = os.path.join(d, "llamadas")
        stub = os.path.join(d, "bin", "sentinel-snap")
        with open(stub, "w") as f:       # falla en la primera llamada (como una despedida con PIN y sin terminal)
            f.write('#!/bin/sh\necho "$*" >> "%s"\n[ "$(wc -l < "%s")" -gt 1 ]\n' % (registro, registro))
        os.chmod(stub, 0o755)
        p = subprocess.run(["sh", gancho], env=dict(os.environ, SNAP=d), capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(registro) as f:
            self.assertEqual(f.read().splitlines(), ["despedida", "despedida --solo-copias", "pin revocar"])
        # aunque todo falle, nunca hace fallar la desinstalación
        with open(stub, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        self.assertEqual(subprocess.run(["sh", gancho], env=dict(os.environ, SNAP=d), capture_output=True).returncode, 0)

    def test_los_tres_desinstaladores_lo_llaman(self):
        for archivo in ("uninstall.sh", "uninstall-mac.sh", "packaging/debian/prerm"):
            with open(os.path.join(ROOT, archivo), encoding="utf-8") as f:
                self.assertIn("despedida", f.read(), archivo)

    def test_los_desinstaladores_de_linux_quitan_la_bandeja_el_autoarranque_y_polkit(self):
        def leer(archivo):
            with open(os.path.join(ROOT, archivo), encoding="utf-8") as f:
                return f.read()
        todo = leer("uninstall.sh")
        for resto in ("/etc/xdg/autostart/sentinel-tray.desktop", "/usr/share/polkit-1/actions/org.sentinel.policy"):
            self.assertIn(resto, todo)       # en el .deb los borra dpkg (sin conffiles); aquí hay que borrarlos
        for archivo in ("uninstall.sh", "packaging/debian/prerm"):
            self.assertIn("pkill -f '/opt/sentinel tray$'", leer(archivo), archivo)
        prerm = leer("packaging/debian/prerm")
        self.assertEqual(prerm.count("pkill"), 1)
        bloque = prerm.split('if [ "$1" = "remove" ]')[-1]      # el último bloque, el de remove/purge: nunca en upgrade
        self.assertIn("pkill", bloque)
        self.assertNotIn("upgrade", prerm)

    def test_los_scripts_de_shell_son_validos(self):
        import subprocess
        for archivo in ("uninstall.sh", "packaging/debian/prerm"):
            self.assertEqual(subprocess.run(["bash", "-n", os.path.join(ROOT, archivo)]).returncode, 0, archivo)


if __name__ == "__main__":
    unittest.main()
