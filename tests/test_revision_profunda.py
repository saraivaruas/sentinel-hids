import os
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import monitor


class RevisionProfundaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)

    def test_sin_fecha_guardada_corre_pronto_pero_con_margen(self):
        t = 1_000_000.0
        self.assertEqual(self.m._primera_profunda(t), t + monitor.PROFUNDA_MARGEN - monitor.PROFUNDA_CADA)      # vence dentro de PROFUNDA_MARGEN

    def test_fecha_vieja_corre_pronto_con_margen(self):
        self.m._guardar_profunda(1_000_000.0 - 3 * 86400)
        self.assertEqual(self.m._primera_profunda(1_000_000.0), 1_000_000.0 + monitor.PROFUNDA_MARGEN - monitor.PROFUNDA_CADA)

    def test_fecha_reciente_se_respeta_tras_reiniciar(self):
        self.m._guardar_profunda(1_000_000.0 - 3600)
        self.assertEqual(self.m._primera_profunda(1_000_000.0), 1_000_000.0 - 3600)

    def test_fecha_ilegible_o_del_futuro_se_trata_como_nunca(self):
        for contenido in ("no es json", '{"fin": "ayer"}', '{"fin": 9999999999}'):
            with open(self.m._ruta_profunda(), "w") as fh:
                fh.write(contenido)
            self.assertEqual(self.m._primera_profunda(1_000_000.0), 1_000_000.0 + monitor.PROFUNDA_MARGEN - monitor.PROFUNDA_CADA)

    def _vuelta(self, falla=False):
        self.m.heartbeat = mock.Mock(); self.m.banner = mock.Mock(); self.m.host = mock.Mock(); self.m.fim = mock.Mock()
        if falla:
            self.m.fim.scan.side_effect = lambda *a, **k: (_ for _ in ()).throw(OSError("x")) if k.get("deep") else []
        with mock.patch.object(monitor.update, "check", return_value={"available": False}), \
             mock.patch.object(monitor.firewall, "watch"), mock.patch.object(monitor.endurecer, "anotar_estado"), mock.patch("sys.stderr"):
            self.m._vuelta()

    def test_la_fecha_se_guarda_solo_si_la_revision_termina(self):
        self.m._ult = {"host": 0.0, "fim": 0.0, "fw": 0.0, "deep": 0.0}
        self._vuelta(falla=True)
        self.assertFalse(os.path.exists(self.m._ruta_profunda()))
        self.assertGreater(self.m._ult["deep"], core.now() - monitor.PROFUNDA_CADA)       # y se reintenta antes de un día
        self.m._ult["deep"] = 0.0
        self._vuelta()
        self.assertTrue(os.path.exists(self.m._ruta_profunda()))
        self.assertAlmostEqual(core.read_json(self.m._ruta_profunda())["fin"], core.now(), delta=60)


if __name__ == "__main__":
    unittest.main()
