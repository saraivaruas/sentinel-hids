"""Ningún ajuste puede escribir más de una línea en sentinel.conf."""
import unittest

from helpers import Env, core


class UnaLineaTests(unittest.TestCase):
    def test_un_salto_de_linea_no_llega_al_archivo(self):
        e = Env(); self.addCleanup(e.close)
        for seccion, clave, valor in (("smtp", "to", "a@x.cl,\nb@y.cl"), ("smtp", "to", "a@x.cl\r"), ("equipo", "conexiones_permitidas", "ssh\n"), ("general", "email_to", "a@x.cl\n[ban]")):
            with self.assertRaises(ValueError, msg=repr(valor)):
                core.set_setting(seccion, clave, valor, core.conf_path())
        core.set_setting("smtp", "to", "a@x.cl, b@y.cl", core.conf_path())
        self.assertEqual(core.load_config().get("smtp", "to"), "a@x.cl, b@y.cl")


if __name__ == "__main__":
    unittest.main()
