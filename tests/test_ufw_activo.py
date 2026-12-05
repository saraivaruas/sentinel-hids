import unittest
from unittest import mock

from sentinel import core
from sentinel.firewall import ufw


class UfwActivoTests(unittest.TestCase):
    def _activo(self, rc, salida):
        with mock.patch.object(core, "run", return_value=(rc, salida)):
            return ufw.active()

    def test_encendido_en_ingles_y_en_espanol(self):
        self.assertTrue(self._activo(0, "Status: active\n\nTo   Action  From\n"))
        self.assertTrue(self._activo(0, "Estado: activo\n\nHasta  Acción  Desde\n"))

    def test_apagado_no_se_toma_por_encendido(self):
        # «inactive» contiene «active»: era el estado de fábrica de Ubuntu y se leía como encendido
        self.assertFalse(self._activo(0, "Status: inactive\n"))
        self.assertFalse(self._activo(0, "Estado: inactivo\n"))

    def test_salida_vacia_o_error(self):
        self.assertFalse(self._activo(0, ""))
        self.assertFalse(self._activo(1, "ERROR: You need to be root to run this script\n"))
        self.assertFalse(self._activo(1, "Status: active\n"))          # con error no se fía de la salida
        self.assertFalse(self._activo(0, "WARN: algo\nStatus: active\n"))          # solo cuenta la primera línea


if __name__ == "__main__":
    unittest.main()
