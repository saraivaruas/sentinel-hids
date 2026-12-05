"""Procesos en macOS: la ruta real sale del sistema (libproc), no del argv[0] que declara el proceso."""
import os
import sys
import unittest
from unittest import mock

from helpers import core
from sentinel import excepciones, hostcheck, plataforma, procmac

# en macOS /tmp es /private/tmp (proc_scan agrega la forma real); aquí se listan las dos para simularlo en Linux
EXEC_DIRS = ["/tmp", "/private/tmp", "/var/tmp", "/dev/shm", "/run/user"]


def _ps(comms, cmds=None):
    """Simula `ps`: comms {pid: argv0}, cmds {pid: línea de comandos}."""
    cmds = cmds or {}

    def run(cmd, timeout=15):
        if "pid=,comm=" in cmd:
            return 0, "\n".join(f"{p} {c}" for p, c in comms.items())
        return 0, "\n".join(f"{p} {cmds.get(p, c)}" for p, c in comms.items())
    return run


class ProcesosMac(unittest.TestCase):
    def escanear(self, comms, reales, mineros=("xmrig",)):
        with mock.patch.object(plataforma, "tiene_proc", return_value=False), mock.patch.object(plataforma, "ES_MAC", True), \
             mock.patch.object(core, "run", _ps(comms)), mock.patch.object(procmac, "ruta_real", lambda pid: reales.get(pid)), \
             mock.patch("os.path.exists", return_value=True):          # los programas de estas pruebas existen (no están borrados)
            return {x["pid"]: x for x in hostcheck.proc_scan(EXEC_DIRS, list(mineros), set())}

    def test_argv0_relativo_con_ruta_real_en_temporal(self):
        r = self.escanear({"500": "./xmrig"}, {500: "/private/tmp/xmrig"})
        self.assertEqual(r[500]["kind"], "minero")
        # sin nombre de minero, la ruta real en carpeta temporal también avisa
        r = self.escanear({"501": "./cosa"}, {501: "/private/tmp/cosa"})
        self.assertEqual(r[501]["kind"], "ejecuta_desde_temporal")

    def test_argv0_falso_de_sistema_con_ruta_real_en_tmp(self):
        r = self.escanear({"502": "/usr/libexec/trustd"}, {502: "/tmp/falso"})
        self.assertEqual(r[502]["kind"], "ejecuta_desde_temporal")
        self.assertEqual(r[502]["exe"], "/tmp/falso")

    def test_argv0_no_sirve_para_la_lista_blanca(self):
        with mock.patch.object(plataforma, "tiene_proc", return_value=False), mock.patch.object(core, "run", _ps({"503": "/usr/libexec/trustd"})), \
             mock.patch.object(procmac, "ruta_real", lambda pid: "/tmp/falso"), mock.patch("os.path.exists", return_value=True):
            r = hostcheck.proc_scan(EXEC_DIRS, [], {"trustd"})
        self.assertEqual([x["pid"] for x in r], [503])

    def test_sin_ruta_real_se_revisa_por_nombre(self):
        r = self.escanear({"504": "xmrig", "505": "./xmrig", "506": "/usr/sbin/cfprefsd"}, {})
        self.assertEqual(r[504]["kind"], "minero")
        self.assertEqual(r[505]["kind"], "minero")
        self.assertNotIn(506, r)

    def test_proceso_normal_con_ruta_real_no_avisa(self):
        self.assertEqual(self.escanear({"507": "/usr/libexec/trustd"}, {507: "/usr/libexec/trustd"}), {})

    def test_exe_de_no_se_deja_enganar_por_argv0(self):
        falso = "/Applications/Claude.app/Contents/MacOS/Claude"
        with mock.patch.object(plataforma, "tiene_proc", return_value=False), mock.patch.object(core, "run", _ps({"600": falso})), \
             mock.patch.object(procmac, "ruta_real", lambda pid: "/tmp/falso"):
            self.assertEqual(excepciones.exe_de(600), "/tmp/falso")
        with mock.patch.object(plataforma, "tiene_proc", return_value=False), mock.patch.object(core, "run", _ps({"601": falso})), \
             mock.patch.object(procmac, "ruta_real", lambda pid: None):
            self.assertEqual(excepciones.exe_de(601), "")

    @unittest.skipIf(sys.platform == "darwin", "en macOS sí hay libproc")
    def test_fuera_de_mac_no_carga_nada(self):
        self.assertIsNone(procmac.ruta_real(os.getpid()))


@unittest.skipUnless(sys.platform == "darwin", "solo en macOS")
class RutaRealMac(unittest.TestCase):
    def test_propio_proceso(self):
        def quitar(p):
            return p[len("/private"):] if p.startswith("/private/") else p
        real = procmac.ruta_real(os.getpid())
        self.assertIsNotNone(real)
        validas = {quitar(os.path.realpath(sys.executable))}
        # el Python de python.org (Python.framework) arranca bin/python3.x, que ejecuta el programa de verdad dentro de Python.app
        validas.add(quitar(os.path.realpath(os.path.join(sys.base_prefix, "Resources", "Python.app", "Contents", "MacOS", "Python"))))
        self.assertIn(quitar(os.path.realpath(real)), validas)


if __name__ == "__main__":
    unittest.main()
