from __future__ import annotations

import base64
import time
import tracemalloc
import unittest
import zlib

from helpers import core  # noqa: F401
from sentinel import webshell


def hit(code: str) -> list[str]:
    return webshell.analyze(code.encode())


class ArchivosPreparadosTests(unittest.TestCase):
    """Un PHP escrito para atascar el análisis no puede colgarlo ni agotar la memoria."""

    def test_no_se_atasca(self):
        n = 150_000
        for nombre, datos in (("líneas vacías", b"<?php " + b"\n" * n), ("comillas y espacios", b"<?php 'abc'" + b" " * n), ("include", b"<?php include" + b" " * n),
                              ("comentarios sin cerrar", b"<?php " + b"/*" * n), ("comentarios y líneas", b"//" + b" \n" * n), ("socket", b"socket.socket(" * (n // 14))):
            t = time.time(); webshell.analyze(datos)
            self.assertLess(time.time() - t, 6, nombre)

    def test_una_bomba_comprimida_no_agota_la_memoria(self):
        bomba = base64.b64encode(zlib.compress(b"A" * 80_000_000, 9))
        tracemalloc.start(); self.addCleanup(tracemalloc.stop)
        webshell.analyze(b"<?php eval(gzuncompress(base64_decode('" + bomba + b"')));")
        self.assertLess(tracemalloc.get_traced_memory()[1], 40_000_000)

    def test_lo_oculto_al_principio_de_un_bloque_enorme_se_sigue_viendo(self):
        oculto = base64.b64encode(zlib.compress(b"<?php system($_GET['c']);\n" + b"A" * 5_000_000, 9))
        self.assertTrue(any("oculto en base64" in x for x in webshell.analyze(b"<?php $a='" + oculto + b"';")))

    def test_las_firmas_ajustadas_siguen_detectando(self):
        for codigo in ("<?php include($_GET['p']);", "<?php require_once $_POST['p'];", "<?php include ( $_GET['p'] );", "<?php ('system') ($_GET['c']);", "<?php 'system'($_GET['c']);"):
            self.assertTrue(hit(codigo), codigo)
        self.assertEqual(webshell.normalize(b"ev/**/al/* x\ny */(1);"), b"eval(1);")


class WebshellTests(unittest.TestCase):
    def test_firmas_directas_siguen_funcionando(self):
        self.assertTrue(hit("<?php eval(base64_decode($_POST['x']));"))
        self.assertTrue(hit("<?php system($_GET['c']);"))

    def test_texto_partido_en_pedazos(self):
        self.assertTrue(hit("<?php $f='ev'.'al'; $f($_POST['x']);"))                      # función elegida por una variable
        r = hit("<?php ('ev'.'al')($_POST['q']);")
        self.assertTrue(any("tras desofuscar" in x for x in r), r)
        r = hit("<?php ev/**/al($_POST['z']);")                                            # comentario dentro de la palabra
        self.assertTrue(any("tras desofuscar" in x for x in r), r)

    def test_chr_y_hex(self):
        self.assertTrue(hit("<?php $a = chr(101).chr(118).chr(97).chr(108); $a($_REQUEST['p']);"))
        self.assertTrue(hit("<?php $x = \"\\x73\\x79\\x73\\x74\\x65\\x6d\"; $x($_GET['c']);"))

    def test_funcion_elegida_por_la_peticion(self):
        self.assertIn("php: función elegida por la petición", hit("<?php $_GET['f']($_GET['a']);"))
        self.assertTrue(hit("<?php @$_POST['cmd']($_POST['arg']);"))

    def test_base64_y_gzip_anidados(self):
        interno = b"<?php system($_GET['c']); ?>"
        capa = base64.b64encode(zlib.compress(interno, 9)).decode()
        r = hit(f"<?php $d = '{capa}'; // algo\n$x = 1;")
        self.assertTrue(any("oculto en base64/gzip" in x for x in r), r)
        doble = base64.b64encode(base64.b64encode(interno)).decode()
        self.assertTrue(any("oculto en base64/gzip" in x for x in hit(f"<?php $d = '{doble}';")))

    def test_decodificadores_anidados(self):
        self.assertTrue(hit("<?php $z = gzinflate(base64_decode(str_rot13(strrev($d))));"))

    def test_el_mismo_decodificador_repetido_no_es_ofuscacion(self):
        # PhpSpreadsheet (NumberFormatter.php) invierte texto varias veces dentro de un formato numérico
        legit = "<?php $r = strrev(self::mascara(strrev($n[1]), strrev($n[2])));"
        self.assertEqual(hit(legit), [])
        self.assertTrue(hit("<?php $z = strrev(base64_decode(strrev($d)));"))

    def test_bytes_binarios_no_cuentan_como_texto_escondido(self):
        # phpseclib (Crypt/RSA.php) escribe identificadores de clave como \\x2a\\x86\\x48… y arma bytes con chr(0), chr(0xFF)…
        oid = "'\\x2a\\x86\\x48\\x86\\xf7\\x0d\\x01\\x01\\x01'"
        rsa = "<?php $a = " + oid + "; $b = " + oid + ";\n" + "".join(f"$x{i} = chr({i % 4}) . chr(0xFF);\n" for i in range(20)) + "include $f; $g($h);\n"
        self.assertEqual(hit(rsa), [])
        self.assertEqual(hit("<?php $a = '\\777\\777\\777\\777\\777\\777\\777\\777'; include $f;"), [])
        mal = "<?php $a = '" + "".join(f"\\x{c:02x}" for c in b"system_exec") + "'; $b = '" + "".join(f"\\x{c:02x}" for c in b"base64_decode") + "'; $a($_GET[1]);"
        self.assertTrue(hit(mal))

    def test_callbacks_y_preg_replace_e(self):
        self.assertTrue(hit("<?php array_map('assert', array($_POST['a']));"))
        self.assertTrue(hit("<?php preg_replace('/.*/e', $_POST['c'], '');"))
        self.assertTrue(hit("<?php include($_GET['page']);"))

    def test_puntaje_de_ofuscacion(self):
        mal = "<?php $O0O0O0 = '" + "A1b2C3d4" * 40 + "'; " + "".join(f"$x{i} = chr({65 + i % 20}); " for i in range(20)) + "eval($O0O0O0);"
        r = hit(mal)
        self.assertTrue(any("ofuscación avanzada" in x for x in r), r)

    def test_codigo_legitimo_no_se_marca(self):
        legit = [
            "<?php\nclass Usuario { public function nombre() { return $this->nombre; } }\n$u = new Usuario(); echo htmlspecialchars($u->nombre());\n",
            "<?php\nforeach ($items as $i) { echo '<li>' . $i['name'] . '</li>'; }\ninclude 'cabecera.php';\nrequire_once __DIR__ . '/vendor/autoload.php';\n",
            "<?php\n$json = json_decode(file_get_contents('php://input'), true);\n$id = (int) $_GET['id'];\necho json_encode(['id' => $id]);\n",
            "<?php\n$img = '" + base64.b64encode(bytes(range(256)) * 4).decode() + "';\necho '<img src=\"data:image/png;base64,' . $img . '\">';\n",       # imagen embebida: mucho base64 pero nada se ejecuta
            "<?php\nfunction t($s) { return str_replace(['a', 'b'], ['1', '2'], $s); }\necho t($_GET['q'] ?? '');\n",
        ]
        for code in legit:
            self.assertEqual(hit(code), [], code[:60])

    def test_normalizar(self):
        self.assertEqual(webshell.normalize(b"'ev'.'al'"), b"'eval'")
        self.assertIn(b"'e'", webshell.normalize(b"chr(101)")); self.assertIn(b"system", webshell.normalize(b'"\\x73ystem"'))


if __name__ == "__main__":
    unittest.main()
