"""El latido del monitor se revisa lo primero en «scan --watchdog», y un latido que falta o está dañado también acaba avisando."""
import io
import os
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import cli, fim, hostcheck


class LatidoTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.hb = os.path.join(core.state_dir(), "heartbeat.json")
        self.nota = os.path.join(core.state_dir(), "vigilante.json")
        os.makedirs(core.state_dir(), exist_ok=True)

    def _scan(self):
        with mock.patch.object(fim.Fim, "scan", return_value=[]), mock.patch.object(hostcheck.HostCheck, "run", return_value=[]), redirect_stdout(io.StringIO()):
            return cli.main(["scan", "--quiet", "--watchdog"])

    def _avisos(self):
        return [x for x in self.e.events() if x["kind"] == "sin_latido"]

    def _nota_antigua(self, hace):
        core.atomic_write_json(self.nota, {"sin_latido_desde": core.now() - hace})

    def test_latido_viejo_avisa(self):
        core.atomic_write_json(self.hb, {"epoch": core.now() - 3600}, 0o644)
        self.assertEqual(self._scan(), 2)
        self.assertEqual(len(self._avisos()), 1)

    def test_latido_que_falta_en_la_primera_pasada_no_avisa_pero_anota(self):
        self.assertEqual(self._scan(), 0)
        self.assertFalse(self._avisos())
        self.assertIsInstance(core.read_json(self.nota)["sin_latido_desde"], (int, float))

    def test_latido_que_sigue_faltando_pasados_10_minutos_avisa(self):
        self._nota_antigua(601)
        self.assertEqual(self._scan(), 2)                       # cuenta como silencio para el código de salida
        ev = self._avisos()
        self.assertEqual(len(ev), 1)
        self.assertIn("sudo sentinel doctor", ev[0]["msg"])

    def test_antes_de_10_minutos_no_avisa_ni_mueve_la_fecha(self):
        self._nota_antigua(300)
        antes = core.read_json(self.nota)
        self.assertEqual(self._scan(), 0)
        self.assertFalse(self._avisos())
        self.assertEqual(core.read_json(self.nota), antes)

    def test_latido_danado_se_trata_como_si_faltara(self):
        for contenido in ("{no es json", "[1, 2]", '{"epoch": "ayer"}', '{"epoch": null}', '{"pid": 1}', '{"epoch": true}'):
            with self.subTest(contenido=contenido):
                if os.path.exists(self.nota):
                    os.unlink(self.nota)
                with open(self.hb, "w", encoding="utf-8") as f:
                    f.write(contenido)
                self.assertEqual(self._scan(), 0)               # primera pasada: sin aviso, y sin caerse
                self.assertTrue(os.path.exists(self.nota))
                self._nota_antigua(700)
                self.assertEqual(self._scan(), 2)
                self.assertTrue(self._avisos())

    def test_latido_valido_borra_la_anotacion(self):
        self._nota_antigua(700)
        core.atomic_write_json(self.hb, {"epoch": core.now()}, 0o644)
        self.assertEqual(self._scan(), 0)
        self.assertFalse(os.path.exists(self.nota))
        self.assertFalse(self._avisos())

    def test_un_error_con_los_archivos_no_tumba_el_scan(self):
        with mock.patch.object(core, "atomic_write_json", side_effect=OSError("disco lleno")):
            self.assertEqual(self._scan(), 0)

    def test_el_latido_se_revisa_antes_de_crear_fim(self):
        core.atomic_write_json(self.hb, {"epoch": core.now() - 3600}, 0o644)
        with mock.patch.object(fim, "Fim", side_effect=RuntimeError("no arranca")), self.assertRaises(RuntimeError):
            cli.main(["scan", "--quiet", "--watchdog"])
        self.assertTrue(self._avisos())

    def test_el_latido_que_falta_tambien_avisa_aunque_fim_falle(self):
        self._nota_antigua(700)
        with mock.patch.object(fim, "Fim", side_effect=RuntimeError("no arranca")), self.assertRaises(RuntimeError):
            cli.main(["scan", "--quiet", "--watchdog"])
        self.assertTrue(self._avisos())


if __name__ == "__main__":
    unittest.main()
