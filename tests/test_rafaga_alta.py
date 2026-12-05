import os
import unittest
from unittest import mock

from helpers import Env
from sentinel import fim, normal


class RafagaAltaTests(unittest.TestCase):
    def setUp(self):
        self.env = Env(); self.addCleanup(self.env.close)
        self.v = fim.Fim(self.env.cfg, self.env.alerter, self.env.allow)

    def _avisos(self):
        return [e for e in self.env.events() if e["source"] == "fim"]

    def _cambiar(self, rutas, nivel):
        for p in rutas:
            os.chmod(p, 0o600)
        with mock.patch.object(fim, "classify", lambda p, w: nivel), mock.patch.object(fim, "carpeta_de_rafaga", os.path.dirname):          # la ruta temporal de las pruebas puede ser profunda
            self.v.scan()

    def test_una_tanda_de_avisos_altos_sale_como_un_solo_aviso_con_la_lista(self):
        rutas = [self.env.write(f"ssh/{i}.conf", "x") for i in range(8)]
        self.v.init()
        self._cambiar(rutas, "high")
        avisos = self._avisos()
        self.assertEqual([e["kind"] for e in avisos], ["rafaga_alta"])
        self.assertEqual(avisos[0]["sev"], "high")
        self.assertEqual(sorted(avisos[0]["data"]["paths"]), sorted(rutas))
        self.assertEqual(avisos[0]["data"]["total"], 8)
        self.assertIsNone(normal.args_for(avisos[0]))                    # lo alto se revisa a mano: no hay botón de «normal»

    def test_hasta_el_tope_se_avisa_uno_por_uno(self):
        rutas = [self.env.write(f"ssh/{i}.conf", "x") for i in range(5)]
        self.v.init()
        self._cambiar(rutas, "high")
        self.assertEqual([e["kind"] for e in self._avisos()], ["perm"] * 5)

    def test_lo_critico_sigue_saliendo_de_a_uno(self):
        rutas = [self.env.write(f"pam/{i}.conf", "x") for i in range(12)]
        self.v.init()
        self._cambiar(rutas, "critical")
        self.assertEqual([e["kind"] for e in self._avisos()], ["perm"] * 12)

    def test_carpetas_distintas_no_se_mezclan_y_el_resto_sigue_suelto(self):
        a = [self.env.write(f"a/{i}.conf", "x") for i in range(7)]
        b = [self.env.write(f"b/{i}.conf", "x") for i in range(3)]
        self.v.init()
        with mock.patch.object(fim, "carpeta_de_rafaga", os.path.dirname):          # la ruta temporal de las pruebas puede ser profunda
            self._cambiar(a + b, "high")
        tipos = sorted(e["kind"] for e in self._avisos())
        self.assertEqual(tipos, ["perm"] * 3 + ["rafaga_alta"])

    def test_no_se_repite_con_lo_mismo_se_repite_si_se_deshizo_y_se_puede_apagar(self):
        rutas = [self.env.write(f"ssh/{i}.conf", "x") for i in range(8)]
        self.v.init(); modo = os.stat(rutas[0]).st_mode & 0o777
        self._cambiar(rutas, "high")
        with mock.patch.object(fim, "classify", lambda p, w: "high"):
            self.v.scan()
        self.assertEqual(len(self._avisos()), 1)                          # la misma tanda no se repite
        for p in rutas:
            os.chmod(p, modo)
        with mock.patch.object(fim, "classify", lambda p, w: "high"):
            self.v.scan()                                                 # se deshizo
        self._cambiar(rutas, "high")                                      # y vuelve a pasar: es un aviso nuevo
        self.assertEqual([e["kind"] for e in self._avisos()], ["rafaga_alta", "rafaga_alta"])
        self.env.cfg.add_section("ruido") if not self.env.cfg.has_section("ruido") else None
        self.env.cfg.set("ruido", "agrupar_altos_desde", "0")
        for p in rutas:
            os.chmod(p, modo)
        with mock.patch.object(fim, "classify", lambda p, w: "high"):
            self.v.scan()
        self._cambiar(rutas, "high")
        self.assertEqual([e["kind"] for e in self._avisos()].count("perm"), 8)


if __name__ == "__main__":
    unittest.main()
