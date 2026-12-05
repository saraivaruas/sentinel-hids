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


if __name__ == "__main__":
    unittest.main()
