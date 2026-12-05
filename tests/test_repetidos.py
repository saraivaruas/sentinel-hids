import json
import os
import unittest

from helpers import Env
from sentinel import core


class RepetidosCriticos(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.a = self.e.alerter

    def tearDown(self):
        self.e.close()

    def _retrasar(self, key, seg):
        """Hace como si el último aviso y la última vez vista fueran de hace `seg` segundos."""
        ent = self.a.dedupe[key]
        ent[0] -= seg
        ent[3] -= seg

    def test_critica_repetida_espera_una_hora_luego_seis_luego_un_dia(self):
        a = self.a
        self.assertIsNotNone(a.emit("critical", "fim", "cambio", "x", key="c"))
        for _ in range(3):
            self.assertIsNone(a.emit("critical", "fim", "cambio", "x", key="c"))      # callada
        self._retrasar("c", 3700)
        ev = a.emit("critical", "fim", "cambio", "x", key="c")                         # a la hora
        self.assertIsNotNone(ev)
        self.assertEqual(ev.data["repeticiones_calladas"], 3)
        self.assertIn("se repitió 3 veces", ev.msg)
        self._retrasar("c", 3700)
        self.assertIsNone(a.emit("critical", "fim", "cambio", "x", key="c"))          # ahora piden 6 horas
        self._retrasar("c", 6 * 3600)
        self.assertIsNotNone(a.emit("critical", "fim", "cambio", "x", key="c"))
        self._retrasar("c", 7 * 3600)
        self.assertIsNone(a.emit("critical", "fim", "cambio", "x", key="c"))          # ahora, 24 horas
        self._retrasar("c", 25 * 3600)
        self.assertIsNotNone(a.emit("critical", "fim", "cambio", "x", key="c"))
        self._retrasar("c", 25 * 3600)
        self.assertIsNotNone(a.emit("critical", "fim", "cambio", "x", key="c"))        # y después cada 24 h
        self.assertEqual(len(self.e.events("critical")), 5)

    def test_si_dejo_de_verse_empieza_de_nuevo(self):
        a = self.a
        a.emit("critical", "t", "k", "m", key="c")
        self._retrasar("c", 3700)
        a.emit("critical", "t", "k", "m", key="c")                                     # nivel 2 (próximo a las 6 h)
        self._retrasar("c", 6 * 3600 * 3)                                              # no se vio en mucho tiempo
        self.assertIsNotNone(a.emit("critical", "t", "k", "m", key="c"))
        self._retrasar("c", 3700)
        self.assertIsNotNone(a.emit("critical", "t", "k", "m", key="c"))              # otra vez a la hora

    def test_la_memoria_poda_primero_lo_vencido(self):
        a = self.a
        t = core.now()
        for i in range(core.TOPE_DEDUPE):
            a.dedupe[f"viejo{i}"] = [t - 7200, 1, 0, t - 7200, 3600]                   # vencidos
        a.dedupe["vigente"] = [t - 100, 1, 0, t - 100, 3600]
        a.emit("high", "t", "k", "nuevo", key="nuevo")
        self.assertIn("vigente", a.dedupe)
        self.assertIn("nuevo", a.dedupe)
        self.assertEqual(len(a.dedupe), 2)

    def test_si_nada_vence_se_tira_solo_lo_mas_viejo(self):
        a = self.a
        t = core.now()
        for i in range(core.TOPE_DEDUPE):
            a.dedupe[f"k{i}"] = [t - 3000 + i * 0.01, 1, 0, t, 3600]
        a.emit("high", "t", "k", "nuevo", key="nuevo")
        self.assertLessEqual(len(a.dedupe), core.TOPE_DEDUPE)
        self.assertGreater(len(a.dedupe), core.TOPE_DEDUPE * 8 // 10)
        self.assertNotIn("k0", a.dedupe)
        self.assertIn(f"k{core.TOPE_DEDUPE - 1}", a.dedupe)

    def test_dos_procesos_se_fusionan_y_gana_la_fecha_mas_nueva(self):
        otro = core.Alerter(self.e.cfg, quiet=True)                                    # como la CLI o el temporizador
        self.a.emit("high", "t", "k", "uno", key="a")
        otro.emit("high", "t", "k", "dos", key="b")                                    # escribe sin conocer "a"
        en_disco = json.load(open(os.path.join(core.state_dir(), "dedupe.json")))
        self.assertIn("a", en_disco)
        self.assertIn("b", en_disco)
        # misma clave con fechas distintas: gana la más nueva
        self.a.dedupe["z"] = [100.0, 1, 0, 100.0, 3600]
        otro.dedupe["z"] = [200.0, 5, 0, 200.0, 3600]
        otro._save_dedupe()
        self.a._save_dedupe()
        en_disco = json.load(open(os.path.join(core.state_dir(), "dedupe.json")))
        self.assertEqual(en_disco["z"][0], 200.0)

    def test_olvidar_no_resucita_claves_desde_el_disco(self):
        self.a.emit("high", "t", "k", "uno", key="a")
        self.a.olvidar(lambda k: k == "a")
        en_disco = json.load(open(os.path.join(core.state_dir(), "dedupe.json")))
        self.assertNotIn("a", en_disco)
        self.assertNotIn("a", self.a.dedupe)


if __name__ == "__main__":
    unittest.main()
