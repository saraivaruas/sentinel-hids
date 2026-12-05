import unittest
from unittest import mock

from helpers import Env, core
from sentinel.firewall import iptables


class IptablesFalso:
    """Un INPUT con memoria: guarda las reglas en orden y entiende -I n, -D, -S y -C, sin ejecutar nada real."""

    def __init__(self, reglas=()):
        self.input = list(reglas)
        self.llamadas = []

    def __call__(self, c, t=20):
        self.llamadas.append(c)
        if c[0] not in ("iptables", "ip6tables"):
            return 0, ""
        if c[1:3] == ["-S", "INPUT"]:
            return 0, "-P INPUT ACCEPT\n" + "".join(f"-A INPUT {r}\n" for r in self.input)
        if c[1:3] == ["-I", "INPUT"]:
            self.input.insert(int(c[3]) - 1, self._regla(c[4:])); return 0, ""
        if c[1:3] == ["-D", "INPUT"]:
            r = self._regla(c[3:])
            if r in self.input:
                self.input.remove(r); return 0, ""
            return 1, "no existe"
        if c[1:3] == ["-C", "INPUT"]:
            return (0 if self._regla(c[3:]) in self.input else 1), ""
        return 0, ""

    @staticmethod
    def _regla(t):
        return " ".join(t)


def posicion(f, buscado):
    return next(n for n, r in enumerate(f.input) if buscado in r)


class OrdenDeReglasTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.e.cfg.set("ban", "backend", "iptables")
        self.f = IptablesFalso(["-i lo -j ACCEPT"])
        for p in (mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=self.f),
                  mock.patch.object(iptables.shutil, "which", side_effect=lambda n: "/sbin/iptables" if n == "iptables" else None),
                  mock.patch.object(core.shutil, "which", side_effect=lambda n: "/sbin/iptables" if n == "iptables" else None)):
            p.start(); self.addCleanup(p.stop)
        self.banner = core.Banner(self.e.cfg, self.e.alerter, self.e.allow)

    def test_bloquear_y_luego_aplicar_el_plan_deja_el_drop_delante(self):
        self.banner.ban("203.0.113.9", "prueba", 3600)
        self.banner.ban("203.0.113.10", "prueba", 3600)
        iptables.allow(22); iptables.allow(80); iptables.allow(9200, src="10.0.0.0/8")
        self.assertEqual(posicion(self.f, "203.0.113.9") + posicion(self.f, "203.0.113.10"), 1)          # los dos bloqueos son los dos primeros
        self.assertLess(max(posicion(self.f, "203.0.113.9"), posicion(self.f, "203.0.113.10")), min(posicion(self.f, "--dport 22"), posicion(self.f, "--dport 80"), posicion(self.f, "--dport 9200")))

    def test_aplicar_el_plan_y_luego_bloquear_deja_el_drop_delante(self):
        iptables.allow(22); iptables.allow(80)
        self.banner.ban("203.0.113.9", "prueba", 3600)
        self.assertEqual(self.f.input[0].split()[:2], ["-s", "203.0.113.9"])
        self.assertLess(posicion(self.f, "203.0.113.9"), posicion(self.f, "--dport 80"))

    def test_el_permiso_va_justo_tras_el_ultimo_bloqueo_y_no_al_final(self):
        self.banner.ban("203.0.113.9", "prueba", 3600)
        iptables.allow(80)
        self.assertEqual([posicion(self.f, "203.0.113.9"), posicion(self.f, "--dport 80"), posicion(self.f, "-i lo")], [0, 1, 2])
        self.assertLess(posicion(self.f, "203.0.113.9"), posicion(self.f, "--dport 80"))

    def test_harden_pone_sus_permisos_tras_los_bloqueos(self):
        self.banner.ban("203.0.113.9", "prueba", 3600)
        with mock.patch.object(iptables, "policy", return_value="ACCEPT"):
            iptables.harden()
        self.assertLess(posicion(self.f, "203.0.113.9"), posicion(self.f, "ctstate"))

    def test_quitar_el_bloqueo_funciona_y_no_toca_los_permisos(self):
        self.banner.ban("203.0.113.9", "prueba", 3600)
        iptables.allow(80)
        self.assertTrue(self.banner.unban("203.0.113.9"))
        self.assertFalse(any("203.0.113.9" in r for r in self.f.input))
        self.assertTrue(any("--dport 80" in r for r in self.f.input))

    def test_al_caducar_el_bloqueo_se_quita(self):
        self.banner.ban("203.0.113.9", "prueba", 3600)
        iptables.allow(80)
        self.banner.bans["203.0.113.9"]["until"] = 0
        self.assertEqual(self.banner.expire(), ["203.0.113.9"])
        self.assertFalse(any("203.0.113.9" in r for r in self.f.input))

    def test_sin_bloqueos_el_permiso_va_en_la_posicion_1(self):
        iptables.allow(80)
        self.assertEqual(posicion(self.f, "--dport 80"), 0)


if __name__ == "__main__":
    unittest.main()
