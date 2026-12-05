"""El .deb trae un manifiesto con la huella de cada archivo (sirve para aceptar solo el paquete al actualizar)."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest

import helpers  # noqa: F401  (pone el paquete en sys.path)
from sentinel import manifiesto

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha(ruta):
    with open(ruta, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ArmarTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "opt", "sentinel", "bin"))
        os.makedirs(os.path.join(self.d, "DEBIAN"))
        os.makedirs(os.path.join(self.d, "usr", "bin"))
        with open(os.path.join(self.d, "opt", "sentinel", "bin", "sentinel"), "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(os.path.join(self.d, "opt", "sentinel", "bin", "sentinel"), 0o755)
        with open(os.path.join(self.d, "opt", "sentinel", "origen"), "w") as f:
            f.write("deb\n")
        os.chmod(os.path.join(self.d, "opt", "sentinel", "origen"), 0o644)
        with open(os.path.join(self.d, "DEBIAN", "control"), "w") as f:
            f.write("Package: x\n")
        os.symlink("/opt/sentinel/bin/sentinel", os.path.join(self.d, "usr", "bin", "sentinel"))

    def test_anota_carpetas_archivos_y_enlaces_con_rutas_absolutas(self):
        man = manifiesto.armar(self.d, "9.9.9")
        self.assertEqual(man["version"], "9.9.9")
        e = man["entradas"]
        self.assertEqual(e["/opt/sentinel"]["tipo"], "d")
        self.assertNotIn("sha", e["/opt/sentinel"])
        self.assertEqual(e["/opt/sentinel/bin/sentinel"], {"tipo": "f", "modo": 0o755, "sha": sha(os.path.join(self.d, "opt/sentinel/bin/sentinel"))})
        self.assertEqual(e["/opt/sentinel/origen"]["modo"], 0o644)
        self.assertEqual(e["/usr/bin/sentinel"]["tipo"], "l")
        self.assertEqual(e["/usr/bin/sentinel"]["destino"], "/opt/sentinel/bin/sentinel")
        self.assertNotIn("sha", e["/usr/bin/sentinel"])

    def test_no_incluye_debian_ni_el_propio_manifiesto(self):
        os.makedirs(os.path.join(self.d, "usr", "share", "sentinel"))
        with open(os.path.join(self.d, "usr", "share", "sentinel", "paquete.json"), "w") as f:
            f.write("{}")
        e = manifiesto.armar(self.d, "1")["entradas"]
        self.assertFalse([p for p in e if p.startswith("/DEBIAN")])
        self.assertNotIn("/usr/share/sentinel/paquete.json", e)
        self.assertIn("/usr/share/sentinel", e)

    def test_no_sigue_enlaces_a_carpetas(self):
        os.symlink("/etc", os.path.join(self.d, "usr", "enlace"))
        e = manifiesto.armar(self.d, "1")["entradas"]
        self.assertEqual(e["/usr/enlace"], {"tipo": "l", "modo": stat.S_IMODE(os.lstat(os.path.join(self.d, "usr", "enlace")).st_mode), "destino": "/etc"})
        self.assertFalse([p for p in e if p.startswith("/usr/enlace/")])

    def test_la_escritura_es_determinista_y_se_lee_de_vuelta(self):
        fuera = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, fuera, True)
        a = os.path.join(fuera, "a.json"); b = os.path.join(fuera, "b.json")
        manifiesto.escribir(manifiesto.armar(self.d, "1.2.3"), a)
        manifiesto.escribir(manifiesto.armar(self.d, "1.2.3"), b)
        with open(a, "rb") as fa, open(b, "rb") as fb:
            ba = fa.read(); self.assertEqual(ba, fb.read())
        claves = list(json.loads(ba)["entradas"])
        self.assertEqual(claves, sorted(claves))
        self.assertEqual(manifiesto.leer(a), manifiesto.armar(self.d, "1.2.3"))


class LeerTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.ruta = os.path.join(self.d, "m.json")

    def con(self, obj):
        with open(self.ruta, "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        return manifiesto.leer(self.ruta)

    def test_falta_o_roto_da_none(self):
        self.assertIsNone(manifiesto.leer(os.path.join(self.d, "no-existe.json")))
        for malo in ("{no es json", "[]", "null", {"version": 2, "entradas": {}}, {"version": "1"}, {"version": "1", "entradas": []},
                     {"version": "1", "entradas": {"relativa": {"tipo": "d", "modo": 493}}},
                     {"version": "1", "entradas": {"/a": {"tipo": "x", "modo": 1}}},
                     {"version": "1", "entradas": {"/a": {"tipo": "d", "modo": "755"}}},
                     {"version": "1", "entradas": {"/a": {"tipo": "f", "modo": 420}}},
                     {"version": "1", "entradas": {"/a": {"tipo": "f", "modo": 420, "sha": "corto"}}},
                     {"version": "1", "entradas": {"/a": {"tipo": "l", "modo": 511}}}):
            self.assertIsNone(self.con(malo), malo)

    def test_uno_valido_se_devuelve(self):
        man = {"version": "1", "entradas": {"/a": {"tipo": "d", "modo": 493}, "/b": {"tipo": "l", "modo": 511, "destino": "/a"}, "/c": {"tipo": "f", "modo": 420, "sha": "0" * 64}}}
        self.assertEqual(self.con(man), man)


@unittest.skipUnless(shutil.which("dpkg-deb") and shutil.which("fakeroot"), "falta dpkg-deb o fakeroot")
class ManifiestoEnElDebTests(unittest.TestCase):
    def test_cada_entrada_coincide_con_lo_extraido_y_no_falta_nada(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        p = subprocess.run([os.path.join(ROOT, "packaging", "build-deb.sh")], capture_output=True, text=True, timeout=120, env=dict(os.environ, SENTINEL_DIST=d))
        self.assertEqual(p.returncode, 0, p.stderr)
        deb = p.stdout.strip().splitlines()[-1]
        x = os.path.join(d, "x"); os.makedirs(x)
        subprocess.run(["dpkg-deb", "-x", deb, x], check=True)
        cont = subprocess.run(["dpkg-deb", "--contents", deb], capture_output=True, text=True).stdout
        self.assertRegex(next(ln for ln in cont.splitlines() if ln.endswith("./usr/share/sentinel/paquete.json")), r"^-rw-r--r-- root/root")
        ruta = os.path.join(x, "usr", "share", "sentinel", "paquete.json")
        man = manifiesto.leer(ruta)
        self.assertIsNotNone(man)
        from sentinel import core
        self.assertEqual(man["version"], core.VERSION)
        for r, e in man["entradas"].items():
            f = os.path.join(x, r.lstrip("/"))
            st = os.lstat(f)
            self.assertEqual(stat.S_IMODE(st.st_mode), e["modo"], r)
            if e["tipo"] == "f":
                self.assertTrue(stat.S_ISREG(st.st_mode), r); self.assertEqual(sha(f), e["sha"], r)
            elif e["tipo"] == "l":
                self.assertTrue(stat.S_ISLNK(st.st_mode), r); self.assertEqual(os.readlink(f), e["destino"], r)
            else:
                self.assertTrue(stat.S_ISDIR(st.st_mode), r)
        # lo contrario: todo lo que trae el paquete (salvo el propio manifiesto) está en el manifiesto
        for raiz, carpetas, archivos in os.walk(x):
            for n in carpetas + archivos:
                r = "/" + os.path.relpath(os.path.join(raiz, n), x)
                if r != "/usr/share/sentinel/paquete.json":
                    self.assertIn(r, man["entradas"])
        self.assertIn("/opt/sentinel/bin/sentinel", man["entradas"])
        self.assertIn("/lib/systemd/system/sentinel-monitor.service", man["entradas"])


if __name__ == "__main__":
    unittest.main()
