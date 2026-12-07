"""Al instalar o actualizar el .deb, en /opt/sentinel solo puede escribir root (su código lo ejecuta root).

La CI encontró el caso: tras pasar de una instalación con el .tar.gz al .deb, un usuario normal reescribió una caché de Python
(/opt/sentinel/sentinel/__pycache__/toast.cpython-312.pyc). El postinst ahora borra las cachés que quedaron, deja todo de root:root sin
escritura para el grupo ni para otros y quita los permisos extendidos (ACL). Aquí se prueba ese bloque con sustitutos de chown, chmod y setfacl."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POSTINST = os.path.join(ROOT, "packaging", "debian", "postinst")


def postinst():
    with open(POSTINST, encoding="utf-8") as f:
        return f.read()


def bloque():
    t = postinst()
    return t[t.index("# --- programa solo de root: inicio ---"):t.index("# --- programa solo de root: fin ---")]


class ProgramaSoloRootTests(unittest.TestCase):
    def test_el_bloque_esta_al_configurar_y_antes_de_ejecutar_sentinel(self):
        t = postinst()
        i = t.index("# --- programa solo de root: inicio ---")
        self.assertLess(t.index('if [ "$1" = "configure" ]; then'), i)
        self.assertLess(i, t.index("/usr/bin/sentinel"))           # antes de que root vuelva a crear las cachés
        b = bloque()
        for pieza in ("[ ! -L /opt/sentinel ]", "-name __pycache__", "chown -R root:root /opt/sentinel", "chmod -R go-w /opt/sentinel",
                      "setfacl -R -b /opt/sentinel"):
            self.assertIn(pieza, b)

    def correr(self, preparar):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        prog, bin_, registro = os.path.join(d, "opt", "sentinel"), os.path.join(d, "bin"), os.path.join(d, "ordenes.log")
        os.makedirs(bin_)
        for orden in ("chown", "chmod", "setfacl"):       # como usuario normal no se puede cambiar el dueño: se anota la orden
            ruta = os.path.join(bin_, orden)
            with open(ruta, "w") as f:
                f.write(f'#!/bin/sh\necho "{orden} $*" >> "{registro}"\n')
            os.chmod(ruta, 0o755)
        preparar(d, prog)
        codigo = bloque().replace("/opt/sentinel", prog)
        r = subprocess.run(["sh", "-ec", codigo], env=dict(os.environ, PATH=bin_ + os.pathsep + os.environ["PATH"]),
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        ordenes = open(registro).read() if os.path.exists(registro) else ""
        return prog, ordenes

    def test_borra_las_caches_y_deja_todo_de_root(self):
        def preparar(d, prog):
            for sub in ("sentinel/__pycache__", "sentinel/ui/__pycache__"):
                os.makedirs(os.path.join(prog, sub))
                with open(os.path.join(prog, sub, "toast.cpython-312.pyc"), "wb") as f:
                    f.write(b"x")
            with open(os.path.join(prog, "sentinel", "toast.py"), "w") as f:
                f.write("pass\n")
        prog, ordenes = self.correr(preparar)
        self.assertFalse(os.path.exists(os.path.join(prog, "sentinel", "__pycache__")))
        self.assertFalse(os.path.exists(os.path.join(prog, "sentinel", "ui", "__pycache__")))
        self.assertTrue(os.path.exists(os.path.join(prog, "sentinel", "toast.py")))       # el código no se toca
        self.assertIn(f"chown -R root:root {prog}", ordenes)
        self.assertIn(f"chmod -R go-w {prog}", ordenes)
        self.assertIn(f"setfacl -R -b {prog}", ordenes)

    def test_un_enlace_en_lugar_de_la_carpeta_no_se_sigue(self):
        def preparar(d, prog):
            otra = os.path.join(d, "otra"); os.makedirs(os.path.join(otra, "__pycache__"))
            os.makedirs(os.path.dirname(prog)); os.symlink(otra, prog)
        prog, ordenes = self.correr(preparar)
        self.assertTrue(os.path.isdir(os.path.join(os.path.realpath(prog), "__pycache__")))
        self.assertEqual(ordenes, "")

    def test_la_prueba_de_la_ci_exige_que_solo_root_escriba(self):
        with open(os.path.join(ROOT, "tests", "actualizar", "probar.sh"), encoding="utf-8") as f:
            t = f.read()
        self.assertIn(r"find /opt/sentinel -xdev ! -type l \( ! -user root -o ! -group root -o -perm /022 \)", t)
        despues = t[t.index('paso "5. comprobar el resultado"'):]
        self.assertIn('fallo "en /opt/sentinel puede escribir alguien más que root', despues)
        self.assertLess(despues.index("ajenos_en_el_programa"), despues.index("sentinel scan --json"))
        self.assertTrue(re.search(r"getfacl -R -s -p /opt/sentinel", t))


    def test_el_instalador_del_tar_gz_tambien_quita_los_permisos_extendidos(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            t = f.read()
        i = t.index('do_ chown -R root:root "$DEST.nuevo"; do_ chmod -R go-w "$DEST.nuevo"')
        self.assertLess(i, t.index('setfacl -R -b "$DEST.nuevo"'))
        self.assertLess(t.index('setfacl -R -b "$DEST.nuevo"'), t.index('do_ mv "$DEST.nuevo" "$DEST"'))

    def test_el_instalador_de_mac_tambien_quita_los_permisos_extendidos(self):
        """En macOS una ACL no se ve en los permisos normales: sin quitarla, otro usuario podría escribir en el código aunque todo diga 755."""
        with open(os.path.join(ROOT, "install-mac.sh"), encoding="utf-8") as f:
            t = f.read()
        i = t.index('do_ chown -R root:wheel "$DEST.nuevo"; do_ chmod -R go-w "$DEST.nuevo"')
        self.assertLess(i, t.index('do_ chmod -R -N "$DEST.nuevo"'))
        self.assertLess(t.index('do_ chmod -R -N "$DEST.nuevo"'), t.index('do_ mv "$DEST.nuevo" "$DEST"'))
        with open(os.path.join(ROOT, "tools", "prueba-mac-instalar.sh"), encoding="utf-8") as f:
            prueba = f.read()
        self.assertLess(prueba.index("chmod +a"), prueba.index('echo "== instalar"'))           # la prueba real en un Mac lo comprueba con /opt heredando una ACL
        self.assertIn("el programa no hereda los permisos extendidos (ACL) de /opt", prueba)


if __name__ == "__main__":
    unittest.main()
