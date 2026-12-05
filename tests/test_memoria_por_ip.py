"""La memoria por IP no crece sin fin: se olvida lo vencido y hay un tope duro que descarta lo más viejo."""
from __future__ import annotations

import unittest

from helpers import Env
from sentinel import packets

def ip_n(i: int, base: str = "203.0") -> str:
    return f"{base}.{i // 250 + 1}.{i % 250 + 1}"


class PodarTests(unittest.TestCase):
    def test_quita_lo_vencido_y_respeta_el_tope(self):
        tabla = {i: float(i) for i in range(1000)}
        quitadas = packets.podar(tabla, lambda k, v: v < 100, lambda v: v, 500)
        self.assertEqual(quitadas, 1000 - len(tabla)); self.assertLessEqual(len(tabla), 500)
        self.assertEqual(max(tabla), 999)                      # se quedan los más recientes

    def test_no_toca_lo_que_cabe(self):
        tabla = {1: 5.0, 2: 6.0}
        self.assertEqual(packets.podar(tabla, lambda k, v: False, lambda v: v, 10), 0); self.assertEqual(len(tabla), 2)


class DetectorTests(unittest.TestCase):
    def test_tope_y_vencimiento_de_origenes(self):
        e = Env(extra="[packets]\nmax_sources = 100")
        try:
            d = packets.Detector(e.cfg)
            p = {"proto": "tcp", "dport": 22, "flags": "SYN", "size": 40}
            for i in range(500):
                d.feed(ip_n(i), "toc_toc", p, 1000.0 + i * 0.01)
            self.assertLessEqual(len(d.src), 100)
            d.feed("198.51.100.9", "toc_toc", p, 1000.0 + 600)
            self.assertEqual(list(d.src), ["198.51.100.9"])
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
