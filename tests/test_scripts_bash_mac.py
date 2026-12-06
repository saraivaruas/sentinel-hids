"""Los scripts de shell también corren con el bash 3.2 de macOS.

Ese bash, con el idioma del sistema en UTF-8, toma como parte del nombre de una variable los bytes de una letra no ASCII que vaya pegada
a ella: en «$USUARIO» lee la variable «USUARIO\\xc2», y con «set -u» se detiene con «unbound variable» (y un mensaje con UTF-8 roto).
Con llaves, «${USUARIO}», el nombre queda cerrado. Aquí se buscan variables sin llaves pegadas a un carácter no ASCII fuera de los comentarios."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PEGADA = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*[^\x00-\x7f]")
COMENTARIO = re.compile(r"(^|\s)#(\s|$)")      # «# …» al empezar la línea o tras un espacio (no «$#» ni «${0##*/}»)


def scripts_de_shell():
    for carpeta, subcarpetas, archivos in os.walk(ROOT):
        subcarpetas[:] = [d for d in subcarpetas if not d.startswith(".") and d not in ("dist", "copia-ci", "node_modules")]
        for nombre in archivos:
            ruta = os.path.join(carpeta, nombre)
            try:
                with open(ruta, "rb") as f:
                    primera = f.readline()
            except OSError:
                continue
            if primera.startswith(b"#!") and re.search(rb"\b(ba)?sh\b", primera):
                yield ruta


class BashDeMacTests(unittest.TestCase):
    def test_se_encuentran_los_scripts(self):
        nombres = {os.path.relpath(r, ROOT) for r in scripts_de_shell()}
        for esperado in ("install.sh", "install-mac.sh", "uninstall.sh", "uninstall-mac.sh"):
            self.assertIn(esperado, nombres)

    def test_ninguna_variable_sin_llaves_va_pegada_a_una_letra_no_ascii(self):
        malas = []
        for ruta in scripts_de_shell():
            with open(ruta, encoding="utf-8", errors="replace") as f:
                for n, linea in enumerate(f, 1):
                    codigo = COMENTARIO.split(linea, 1)[0]
                    if PEGADA.search(codigo):
                        malas.append(f"{os.path.relpath(ruta, ROOT)}:{n}: {linea.strip()[:120]}")
        self.assertEqual(malas, [], "usa ${VARIABLE} cuando le sigue una letra no ASCII (el bash 3.2 de macOS la toma como parte del nombre)")

    def test_nada_que_el_bash_3_2_no_entienda(self):
        # bash 4 o posterior; los instaladores de macOS corren con /bin/bash 3.2, y las pruebas ejecutan allí también los de Linux
        nuevas = {"arreglos asociativos": r"\b(declare|local|typeset)\s+-[a-zA-Z]*A", "mapfile/readarray/coproc": r"\b(mapfile|readarray|coproc)\b",
                  "mayúsculas o minúsculas con ${x,,} o ${x^^}": r"\$\{[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?(,,?|\^\^?)\}", "|& y &>>": r"\|&|&>>",
                  ";;& en case": r";;&", "[[ -v ]]": r"\[\[\s+-v\s", "${x@Q} y similares": r"\$\{[A-Za-z_][A-Za-z0-9_]*@[QEPAaKku]\}", "wait -n": r"\bwait\s+-n\b"}
        malas = []
        for ruta in scripts_de_shell():
            with open(ruta, encoding="utf-8", errors="replace") as f:
                for n, linea in enumerate(f, 1):
                    codigo = COMENTARIO.split(linea, 1)[0]
                    malas += [f"{os.path.relpath(ruta, ROOT)}:{n}: {que}" for que, patron in nuevas.items() if re.search(patron, codigo)]
        self.assertEqual(malas, [], "el bash 3.2 de macOS no lo entiende")
        for ejemplo in ("declare -A mapa", 'echo "${nombre,,}"', "cmd |& tee", "mapfile -t lineas", '[[ -v VAR ]]'):
            self.assertTrue(any(re.search(p, ejemplo) for p in nuevas.values()), ejemplo)

    def test_la_comprobacion_detecta_el_caso(self):
        self.assertTrue(PEGADA.search('echo "Aviso: «$USUARIO» no está"'))
        self.assertFalse(PEGADA.search('echo "Aviso: «${USUARIO}» no está"'))
        self.assertEqual(COMENTARIO.split('PY="$PY"   # «$PY» es el de antes', 1)[0].strip(), 'PY="$PY"')
        self.assertEqual(COMENTARIO.split('echo "${0##*/} $#"', 1)[0], 'echo "${0##*/} $#"')


if __name__ == "__main__":
    unittest.main()
