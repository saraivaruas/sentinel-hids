import json
import os
import unittest

from helpers import Env
from sentinel import core


class LeerEventos(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.p = os.path.join(core.log_dir(), "events.jsonl")
        os.makedirs(os.path.dirname(self.p), exist_ok=True)

    def tearDown(self):
        self.e.close()

    def _escribir(self, n, relleno=0):
        with open(self.p, "w", encoding="utf-8") as f:
            for i in range(n):
                f.write(json.dumps({"epoch": i, "sev": "high" if i % 2 else "low", "n": i, "r": "ñ" * relleno}, ensure_ascii=False) + "\n")
            f.write("basura sin cerrar {\n")

    def test_limit_devuelve_los_ultimos_en_orden(self):
        self._escribir(500, relleno=300)                                   # varios trozos de lectura
        self.assertEqual([e["n"] for e in core.read_events(limit=3)], [497, 498, 499])
        self.assertEqual([e["n"] for e in core.read_events(min_sev="high", limit=2)], [497, 499])
        self.assertEqual([e["n"] for e in core.read_events(since=498, limit=10)], [498, 499])

    def test_limit_igual_que_leer_todo(self):
        self._escribir(200, relleno=100)
        todo = core.read_events()
        for lim in (1, 7, 199, 200, 500):
            self.assertEqual(core.read_events(limit=lim), todo[-lim:])

    def test_archivo_inexistente_o_vacio(self):
        self.assertEqual(core.read_events(limit=5), [])
        open(self.p, "w").close()
        self.assertEqual(core.read_events(limit=5), [])


if __name__ == "__main__":
    unittest.main()
