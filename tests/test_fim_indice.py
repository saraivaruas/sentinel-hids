import os
import random
import time
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import fim


def a_mano(archivos, rutas):
    return {p: v for p, v in archivos.items() if any(p == r or p.startswith(r.rstrip("/") + "/") for r in rutas)}


class IndiceDeReferenciaTests(unittest.TestCase):
    def test_entradas_bajo_da_lo_mismo_que_recorrer_todo(self):
        nombres = ["/a", "/a/b", "/a/b/c", "/a/b0", "/a/b-x", "/a/b/", "/a b", "/a/ñ/é", "/ab", "/a/b/c/d", "/z", "/a.b", "/a/b/c0"]
        archivos = {n: {"n": n} for n in nombres}
        claves = sorted(archivos)
        for rutas in (["/a"], ["/a/b"], ["/a/b/"], ["/a/b/c"], ["/z"], ["/nada"], ["/"], ["/a", "/a/b"], ["/a/b", "/z", "/ab"], []):
            self.assertEqual(sorted(fim.entradas_bajo(archivos, claves, rutas)), sorted(a_mano(archivos, rutas)), rutas)

    def test_al_azar(self):
        rnd = random.Random(7)
        piezas = ["a", "b", "c", "a0", "b-", "ñ", "a b"]
        archivos = {}
        for _ in range(400):
            archivos["/" + "/".join(rnd.choice(piezas) for _ in range(rnd.randint(1, 4)))] = {}
        claves = sorted(archivos)
        for _ in range(100):
            rutas = ["/" + "/".join(rnd.choice(piezas) for _ in range(rnd.randint(0, 3))) for _ in range(3)]
            self.assertEqual(sorted(fim.entradas_bajo(archivos, claves, rutas)), sorted(a_mano(archivos, rutas)), rutas)


class ReferenciaEnMemoriaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def _lecturas(self, leer):
        return sum(1 for c in leer.call_args_list if c.args and c.args[0] == self.f.path)

    def test_se_lee_una_vez_y_se_rehace_si_la_referencia_cambia(self):
        a = self.e.write("a.txt", "uno")
        self.f.init()
        with mock.patch.object(fim.core, "read_json", wraps=core.read_json) as leer:
            self.f.scan(paths=[a]); self.f.scan(paths=[a]); self.f.scan(paths=[a])
            self.assertEqual(self._lecturas(leer), 1)
        open(a, "w").write("dos")
        self.assertEqual([r["kind"] for r in self.f.scan(paths=[a])], ["modified"])
        self.f.accept([a])                                                # la referencia cambió: el índice se rehace y ya no hay aviso
        self.assertEqual(self.f.scan(paths=[a]), [])
        b = self.e.write("sub/b.txt", "x")
        self.assertEqual([r["path"] for r in self.f.scan(paths=[b])], [b])        # lo nuevo se ve con el índice vigente
        self.f.accept([b])
        os.remove(b)
        self.assertEqual([r["kind"] for r in self.f.scan(paths=[b])], ["removed"])

    def test_un_cambio_hecho_por_otro_proceso_se_ve(self):
        a = self.e.write("a.txt", "uno"); b = self.e.write("b.txt", "dos")
        self.f.init()
        self.assertEqual(self.f.scan(paths=[a]), [])
        base = self.f.load(); del base["files"][b]
        core.atomic_write_json(self.f.path, base)                         # otro proceso la escribe
        self.assertEqual([r["kind"] for r in self.f.scan(paths=[b])], ["added"])

    def test_caduca_si_no_se_usa(self):
        a = self.e.write("a.txt", "uno")
        self.f.init()
        self.f.scan(paths=[a])
        with mock.patch.object(fim.core, "read_json", wraps=core.read_json) as leer, mock.patch.object(fim, "CACHE_REFERENCIA", -1):
            self.f.scan(paths=[a])
            self.assertEqual(self._lecturas(leer), 1)

    def test_medida_tanda_grande(self):
        n = int(os.environ.get("SENTINEL_PRUEBA_ENTRADAS", "30000"))
        for i in range(200):
            self.e.write(f"vivo/d{i % 10}/f{i}.txt", f"x{i}")
        self.f.init()
        base = self.f.load()
        molde = next(iter(base["files"].values()))
        for i in range(n):
            base["files"][f"/srv/falso/d{i % 500}/f{i}"] = dict(molde)
        core.atomic_write_json(self.f.path, base)
        rutas = [os.path.join(self.e.tree, f"vivo/d{i % 10}/f{i}.txt") for i in range(200)]
        t0 = time.process_time(); self.f.scan(paths=rutas); t1 = time.process_time(); self.f.scan(paths=rutas); t2 = time.process_time()
        print(f"\n[medida] {len(base['files'])} entradas, {len(rutas)} rutas: primera tanda {t1 - t0:.2f} s de CPU, segunda {t2 - t1:.2f} s")
        self.assertLess(t2 - t1, 2.0)


if __name__ == "__main__":
    unittest.main()
