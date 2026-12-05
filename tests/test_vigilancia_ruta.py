import subprocess
import sys
import unittest
from unittest import mock

from sentinel import monitor


class RutaDelEventoTests(unittest.TestCase):
    def test_la_barra_final_de_una_carpeta_se_quita(self):
        self.assertEqual(monitor.ruta_del_evento("/etc/sudoers.d/\n"), "/etc/sudoers.d")
        self.assertEqual(monitor.ruta_del_evento("/etc/sudoers.d/ops\n"), "/etc/sudoers.d/ops")
        self.assertEqual(monitor.ruta_del_evento("/\n"), "/")
        self.assertEqual(monitor.ruta_del_evento("\n"), "")

    def test_el_vigilante_entrega_la_ruta_sin_barra(self):
        m = monitor.Monitor.__new__(monitor.Monitor)
        m.procs, vistos = [], []
        m.q = mock.Mock(put=vistos.append)
        real = subprocess.Popen

        def falso(cmd, **k):
            return real([sys.executable, "-c", "import sys; sys.stdout.write('/etc/sudoers.d/\\n/etc/sudoers.d/ops\\n\\n')"], **k)

        with mock.patch.object(monitor.subprocess, "Popen", falso):
            m._lanzar_inotify(["/etc/sudoers.d"], lambda ruta: True).fin.wait(10)
        self.assertEqual(vistos, ["/etc/sudoers.d", "/etc/sudoers.d/ops"])


if __name__ == "__main__":
    unittest.main()
