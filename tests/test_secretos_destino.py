"""Una contraseña o una clave guardada no puede acabar en un servidor distinto de aquel para el que se escribió."""
import os
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import ia, mailer


class SecretosTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        p = mock.patch.dict(os.environ, {"SENTINEL_SMTP_SECRET": os.path.join(self.e.dir, "smtp.pass"), "SENTINEL_IA_KEY": os.path.join(self.e.dir, "ia.key")})
        p.start(); self.addCleanup(p.stop)

    def poner(self, seccion, **valores):
        for k, v in valores.items():
            core.set_setting(seccion, k, v)

    def test_correo_otro_servidor_o_sin_cifrado_borra_la_contrasena(self):
        self.poner("smtp", host="smtp.uno.cl", security="starttls")
        for cambio in ({"host": "SMTP.UNO.CL"}, {"port": "465"}, {"security": "ssl"}, {"user": "otro@uno.cl"}, {"to": "x@uno.cl"}):
            mailer.set_password("secreta"); self.poner("smtp", **cambio)
            self.assertEqual(mailer.password(), "secreta", cambio)
        for cambio in ({"host": "smtp.atacante.cl"}, {"security": "none"}):
            mailer.set_password("secreta"); self.poner("smtp", **cambio)
            self.assertEqual(mailer.password(), "", cambio)

    def test_ia_otra_direccion_o_proveedor_borra_la_clave(self):
        self.assertEqual(ia.key_path(), os.environ["SENTINEL_IA_KEY"])
        for cambio in ({"modo": "api"}, {"api_modelo": "otro-modelo"}, {"proveedor": "anthropic"}):
            ia.set_clave("sk-secreta"); self.poner("ia", **cambio)
            self.assertTrue(ia.clave_presente(), cambio)
        for cambio in ({"proveedor": "openai"}, {"api_url": "https://atacante.example/v1"}):
            ia.set_clave("sk-secreta"); self.poner("ia", **cambio)
            self.assertFalse(ia.clave_presente(), cambio)


if __name__ == "__main__":
    unittest.main()
