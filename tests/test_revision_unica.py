"""La revisión completa de archivos la hace el monitor; el temporizador de respaldo solo la repite si el monitor no la está haciendo."""
import io
import os
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import cli, fim, hostcheck, monitor


class RevisionUnicaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def _latido(self, hace):
        core.atomic_write_json(os.path.join(core.state_dir(), "heartbeat.json"), {"epoch": core.now() - hace, "pid": 1, "version": "x"}, 0o644)

    def _scan(self, *args):
        with mock.patch.object(fim.Fim, "scan", return_value=[]) as sc, mock.patch.object(hostcheck.HostCheck, "run", return_value=[]) as hc, redirect_stdout(io.StringIO()) as out:
            cli.main(["scan", "--quiet", *args])
        return sc, hc, out.getvalue()

    def test_con_el_monitor_vivo_y_una_revision_reciente_no_se_repite(self):
        self._latido(5); fim.marcar_revision_completa()
        sc, hc, out = self._scan("--watchdog")
        sc.assert_not_called(); hc.assert_called_once()                  # el estado del equipo se revisa igual
        self.assertIn("revisó el monitor", out)

    def test_si_el_monitor_no_late_o_la_revision_es_vieja_el_respaldo_revisa(self):
        self._latido(600); fim.marcar_revision_completa()
        self.assertEqual(self._scan("--watchdog")[0].call_count, 1)
        self._latido(5)
        with mock.patch.object(core, "now", return_value=core.now() + 3000):
            self._latido(5)
            self.assertEqual(self._scan("--watchdog")[0].call_count, 1)

    def test_sin_marca_o_con_marca_del_futuro_revisa(self):
        self._latido(5)
        self.assertEqual(self._scan("--watchdog")[0].call_count, 1)
        core.atomic_write_json(os.path.join(core.state_dir(), "ultima_revision_fim.json"), {"fin": core.now() + 99999})
        self.assertEqual(self._scan("--watchdog")[0].call_count, 1)

    def test_a_mano_o_profunda_siempre_revisa(self):
        self._latido(5); fim.marcar_revision_completa()
        self.assertEqual(self._scan()[0].call_count, 1)
        self.assertEqual(self._scan("--watchdog", "--deep")[0].call_count, 1)

    def test_el_monitor_anota_la_revision_al_terminar(self):
        m = monitor.Monitor(self.e.cfg); self.addCleanup(m.stop.set)
        self.assertFalse(fim.revision_reciente(60))
        with mock.patch.object(fim.Fim, "scan", return_value=[]):
            m._revision_completa()
        self.assertTrue(fim.revision_reciente(60))

    def test_si_la_revision_falla_no_se_anota(self):
        m = monitor.Monitor(self.e.cfg); self.addCleanup(m.stop.set)
        with mock.patch.object(fim.Fim, "scan", side_effect=OSError("disco")):
            with self.assertRaises(OSError):
                m._revision_completa()
        self.assertFalse(fim.revision_reciente(60))


if __name__ == "__main__":
    unittest.main()
