"""La memoria por IP no crece sin fin: se olvida lo vencido y hay un tope duro que descarta lo más viejo."""
from __future__ import annotations

import unittest
import unittest.mock as m

from helpers import Env
from sentinel import authwatch, packets, weblogs

SSH = "Failed password for root from {ip} port 22 ssh2"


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


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(extra="[auth]\nmax_ips = 100\nfail_threshold = 50")
        self.banner = m.Mock()
        self.w = authwatch.AuthWatch(self.e.cfg, self.e.alerter, self.e.allow, self.banner)

    def tearDown(self):
        self.e.close()

    def test_lo_vencido_se_libera_con_el_tiempo(self):
        for i in range(60):
            self.w.handle("sshd", SSH.format(ip=f"203.0.113.{i}"), t=1000.0)
        self.assertEqual(len(self.w.fails), 60)
        self.w.handle("sshd", SSH.format(ip="198.51.100.1"), t=1000.0 + self.w.win + 120)
        self.assertEqual(list(self.w.fails), ["198.51.100.1"])

    def test_tope_duro_de_fallos(self):
        for i in range(500):
            self.w.handle("sshd", SSH.format(ip=ip_n(i)), t=1000.0 + i * 0.01)
        self.assertLessEqual(len(self.w.fails), 100)
        self.assertIn(ip_n(499), self.w.fails)                 # lo último sigue ahí

    def test_tope_duro_de_puertos_y_vencimiento(self):
        for i in range(400):
            self.w._portscan(ip_n(i, "198.51"), 22, 2000.0 + i * 0.01)
        self.assertLessEqual(len(self.w.ports), 100)
        self.w._portscan("192.0.2.1", 80, 2000.0 + 3 * self.w.scan_win)
        self.assertEqual(list(self.w.ports), ["192.0.2.1"])

    def test_el_conteo_sigue_funcionando_con_la_purga(self):
        for i in range(50):
            self.w.handle("sshd", SSH.format(ip="203.0.113.7"), t=1000.0 + i)
        self.assertTrue(self.banner.ban.called)


class WebTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(extra="[weblog]\nmax_ips = 100")
        self.w = weblogs.WebWatch(self.e.cfg, self.e.alerter, self.e.allow, m.Mock())

    def tearDown(self):
        self.e.close()

    @staticmethod
    def linea(ip):
        return f'{ip} - - [01/Nov/2026:15:00:00 -0300] "GET /no-existe HTTP/1.1" 404 5 "-" "Mozilla/5.0"'

    def test_tope_duro_y_vencimiento(self):
        for i in range(500):
            self.w.feed(self.linea(ip_n(i)), 1000.0 + i * 0.01)
        self.assertLessEqual(len(self.w.hits), 100)
        self.w.feed(self.linea("198.51.100.9"), 1000.0 + 2 * self.w.win)
        self.assertEqual([k[0] for k in self.w.hits], ["198.51.100.9"])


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
