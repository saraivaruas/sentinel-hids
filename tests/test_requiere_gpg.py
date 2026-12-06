"""El ayudante requiere_gpg: sin gpg salta la prueba, y con SENTINEL_EXIGIR_GPG=1 (la CI de Ubuntu) la hace fallar."""
import os
import unittest
import unittest.mock as mock

from helpers import requiere_gpg


def correr(sin_gpg, exigir):
    """Ejecuta una clase de prueba decorada con un «gpg» simulado y devuelve el resultado."""
    with mock.patch("helpers.shutil.which", return_value=None if sin_gpg else "/usr/bin/gpg"), mock.patch.dict(os.environ):
        os.environ.pop("SENTINEL_EXIGIR_GPG", None)
        if exigir:
            os.environ["SENTINEL_EXIGIR_GPG"] = "1"

        @requiere_gpg
        class Ejemplo(unittest.TestCase):
            def test_algo(self):
                pass

        with open(os.devnull, "w") as nada:
            return unittest.TextTestRunner(stream=nada, verbosity=0).run(unittest.defaultTestLoader.loadTestsFromTestCase(Ejemplo))


class RequiereGpgTests(unittest.TestCase):
    def test_con_gpg_la_prueba_corre(self):
        r = correr(sin_gpg=False, exigir=True)
        self.assertEqual((r.testsRun, len(r.skipped), len(r.failures) + len(r.errors)), (1, 0, 0))

    def test_sin_gpg_y_sin_la_variable_se_salta(self):
        r = correr(sin_gpg=True, exigir=False)
        self.assertEqual((len(r.skipped), len(r.failures) + len(r.errors)), (1, 0))

    def test_sin_gpg_y_con_la_variable_falla(self):
        r = correr(sin_gpg=True, exigir=True)
        self.assertEqual(len(r.skipped), 0)
        self.assertGreaterEqual(len(r.failures) + len(r.errors), 1)

    def test_tambien_en_una_funcion_suelta(self):
        def funcion(self):
            pass
        with mock.patch("helpers.shutil.which", return_value=None), mock.patch.dict(os.environ, {"SENTINEL_EXIGIR_GPG": "1"}):
            with self.assertRaises(AssertionError):
                requiere_gpg(funcion)(self)
        with mock.patch("helpers.shutil.which", return_value=None), mock.patch.dict(os.environ):
            os.environ.pop("SENTINEL_EXIGIR_GPG", None)
            with self.assertRaises(unittest.SkipTest):
                requiere_gpg(funcion)(self)


if __name__ == "__main__":
    unittest.main()
