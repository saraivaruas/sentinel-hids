"""El tope de tiempo de las revisiones programadas avisa y se cierra antes de que systemd corte en silencio. NUNCA se llama a os._exit aquí."""
import argparse
import contextlib
import os
import re
import threading
import time
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import cli, report, tope

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def segundos_de(valor: str) -> int:
    """«25min» → 1500, «900» → 900, «30s» → 30."""
    m = re.fullmatch(r"\s*(\d+)\s*(min|s)?\s*", valor)
    assert m, valor
    return int(m.group(1)) * (60 if m.group(2) == "min" else 1)


class SalidaFalsa:
    def __init__(self):
        self.codigos = []
        self.hecho = threading.Event()

    def __call__(self, codigo):
        self.codigos.append(codigo)
        self.hecho.set()


class ConTopeTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def _avisos(self):
        return [x for x in self.e.events() if x["kind"] == "tiempo_agotado"]

    def test_un_bloque_que_termina_a_tiempo_no_avisa_ni_sale(self):
        salir = SalidaFalsa()
        with tope.con_tope("scan", 0.3, "high", salir=salir):
            pass
        time.sleep(0.6)
        self.assertEqual(salir.codigos, [])
        self.assertFalse(self._avisos())

    def test_un_bloque_que_se_pasa_avisa_y_sale_con_124(self):
        salir = SalidaFalsa()
        with tope.con_tope("equipo", 0.1, "medium", salir=salir):
            self.assertTrue(salir.hecho.wait(10))
        self.assertEqual(salir.codigos, [124])
        ev = self._avisos()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["key"], "tope:equipo")
        self.assertIn("sudo sentinel doctor", ev[0]["msg"])

    def test_si_el_aviso_se_cuelga_igual_sale(self):
        salir = SalidaFalsa()
        parar = threading.Event()
        self.addCleanup(parar.set)
        with mock.patch.object(tope, "_avisar", side_effect=lambda *a: parar.wait(30)):
            with tope.con_tope("scan", 0.1, "high", salir=salir, espera_aviso=0.2):
                self.assertTrue(salir.hecho.wait(10))
        self.assertEqual(salir.codigos, [124])

    def test_si_el_aviso_lanza_una_excepcion_igual_sale(self):
        salir = SalidaFalsa()
        with mock.patch.object(tope, "_avisar", side_effect=RuntimeError("sin correo")):
            with tope.con_tope("scan", 0.1, "high", salir=salir, espera_aviso=1):
                self.assertTrue(salir.hecho.wait(10))
        self.assertEqual(salir.codigos, [124])


class UsoDelTopeTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def test_los_topes_son_menores_que_el_de_systemd(self):
        unidades = {"scan": "sentinel-scan.service", "report": "sentinel-report.service", "equipo": "sentinel-equipo.service"}
        for nombre, unidad in unidades.items():
            with open(os.path.join(RAIZ, "systemd", unidad), encoding="utf-8") as f:
                m = re.search(r"^TimeoutStartSec=(\S+)", f.read(), re.M)
            self.assertTrue(m, unidad)
            self.assertLess(tope.TOPES[nombre], segundos_de(m.group(1)), unidad)

    def test_el_lector_de_tiempos_entiende_las_formas_de_las_unidades(self):
        self.assertEqual((segundos_de("25min"), segundos_de("900"), segundos_de("20min"), segundos_de("30s")), (1500, 900, 1200, 30))

    def _espiar(self):
        usos = []

        @contextlib.contextmanager
        def falso(nombre, segundos, gravedad, *a, **k):
            usos.append((nombre, segundos, gravedad))
            yield
        return usos, mock.patch.object(tope, "con_tope", falso)

    def test_scan_con_watchdog_usa_el_tope_despues_del_latido(self):
        usos, p = self._espiar()
        orden = []
        with p, mock.patch.object(cli, "revisar_latido", side_effect=lambda al: orden.append("latido") or (None, False)), \
                mock.patch.object(cli, "_scan_resto", side_effect=lambda *a: orden.append("resto") or 0):
            cli.cmd_scan(argparse.Namespace(quiet=True, watchdog=True))
        self.assertEqual(usos, [("scan", 1200, "high")])
        self.assertEqual(orden, ["latido", "resto"])

    def test_scan_sin_watchdog_no_usa_tope(self):
        usos, p = self._espiar()
        with p, mock.patch.object(cli, "_scan_resto", return_value=0):
            cli.cmd_scan(argparse.Namespace(quiet=True, watchdog=False))
        self.assertEqual(usos, [])

    def test_report_usa_el_tope(self):
        usos, p = self._espiar()
        with p, mock.patch.object(report, "save", return_value="ok"), mock.patch("builtins.print"):
            cli.cmd_report(argparse.Namespace(dias=7, lynis=False))
        self.assertEqual(usos, [("report", 1200, "medium")])

    def test_equipo_programado_usa_el_tope_y_a_mano_no(self):
        for programado, esperado in ((True, [("equipo", 720, "medium")]), (False, [])):
            usos, p = self._espiar()
            with p, mock.patch.object(cli, "_equipo", return_value=0):
                cli.cmd_equipo(argparse.Namespace(programado=programado))
            self.assertEqual(usos, esperado)


if __name__ == "__main__":
    unittest.main()
