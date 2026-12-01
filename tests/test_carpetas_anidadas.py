"""Cualquiera puede anidar miles de carpetas donde puede escribir: las revisiones tienen que seguir funcionando."""
import os
import sys
import unittest

from helpers import Env, core
from sentinel import fim, hostcheck

NIVELES = 1200


@unittest.skipUnless(sys.platform.startswith("linux"), "macOS limita las rutas a 1024 caracteres: no caben tantos niveles")
class CarpetasAnidadasTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.torre = [os.path.join(self.e.tree, "torre")]
        os.mkdir(self.torre[0])
        for _ in range(NIVELES):
            self.torre.append(self.torre[-1] + "/a"); os.mkdir(self.torre[-1])
        self.addCleanup(self.desmontar)          # shutil.rmtree también es recursivo: se quita desde abajo

    def desmontar(self):
        for d in reversed(self.torre):
            for n in os.listdir(d):
                os.remove(os.path.join(d, n))
            os.rmdir(d)

    def test_la_revision_de_integridad_llega_al_fondo(self):
        vigia = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow); vigia.init()
        fondo = self.torre[-1] + "/escondido.sh"
        with open(fondo, "w") as f:
            f.write("x")
        self.assertIn(fondo, [h["path"] for h in vigia.scan()])

    def test_el_recorrido_comun_llega_al_fondo_y_permite_podar(self):
        self.assertEqual(sum(1 for _ in core.recorrer(self.torre[0])), NIVELES + 1)
        vistas = []
        for actual, dirs, _ in core.recorrer(self.torre[0]):
            vistas.append(actual); dirs[:] = [] if len(vistas) == 3 else dirs
        self.assertEqual(len(vistas), 3)
        self.assertEqual(hostcheck.suid_files([self.torre[0]]), [])


if __name__ == "__main__":
    unittest.main()
