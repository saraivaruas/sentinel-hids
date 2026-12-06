"""Sentinel guarda el token de «pfctl -E» y lo suelta al desinstalar, para no dejar pf encendido por su culpa (solo los del arranque actual)."""
import json
import os
import stat
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import despedida, pf, plataforma

PRINCIPAL = 'anchor "com.apple/*" all\n'


class PfTokensTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.carpeta = core.state_dir(); os.makedirs(self.carpeta, exist_ok=True)
        self.ruta = os.path.join(self.carpeta, "pf-tokens.json")
        self.uuid = "5B3F1C2E-1111-2222-3333-444455556666"
        self.arranque = "kern.bootsessionuuid:" + self.uuid
        self.token = "1234567890123"
        self.sysctl_rc = 0
        self.calls = []

    def ejecutar(self, c, t=20):
        self.calls.append(c)
        if c == ["pfctl", "-sr"]:
            return 0, PRINCIPAL
        if c[:3] == ["pfctl", "-a", pf.ANCLA] and c[3] == "-sr":
            return 0, "block drop in quick from <sentinel> to any\n"
        if c == ["pfctl", "-s", "info"]:
            return 0, "Status: Disabled"
        if c == ["pfctl", "-E"]:
            return 0, ("pf enabled\nToken : %s\n" % self.token) if self.token else "pf enabled\n"
        if c == ["sysctl", "-n", "kern.bootsessionuuid"]:
            return self.sysctl_rc, self.uuid + "\n"
        if c == ["sysctl", "-n", "kern.boottime"]:
            return self.sysctl_rc, "{ sec = 1700000000, usec = 5 } Mon Nov 13 10:00:00 2026\n"
        return 0, ""

    def leer(self):
        with open(self.ruta, encoding="utf-8") as f:
            return json.load(f)

    def test_preparar_guarda_el_token_con_modo_0600(self):
        self.assertEqual(pf.preparar(self.ejecutar, self.carpeta), "")
        self.assertEqual(self.leer(), {"arranque": self.arranque, "tokens": [self.token]})
        self.assertEqual(stat.S_IMODE(os.stat(self.ruta).st_mode), 0o600)
        self.assertFalse(os.path.exists(self.ruta + ".tmp"))
        self.token = "42"
        pf.preparar(self.ejecutar, self.carpeta)
        self.assertEqual(self.leer()["tokens"], ["1234567890123", "42"])      # cada «-E» suma una referencia: cada una se suelta

    def test_otro_arranque_empieza_la_lista_de_cero(self):
        with open(self.ruta, "w") as f:
            json.dump({"arranque": "otro arranque", "tokens": ["999"]}, f)
        pf.preparar(self.ejecutar, self.carpeta)
        self.assertEqual(self.leer(), {"arranque": self.arranque, "tokens": [self.token]})

    def test_soltar_ejecuta_x_con_cada_token_y_borra_el_archivo(self):
        with open(self.ruta, "w") as f:
            json.dump({"arranque": self.arranque, "tokens": ["11", "22"]}, f)
        lineas = pf.soltar(self.ejecutar, self.carpeta)
        self.assertIn(["pfctl", "-X", "11"], self.calls); self.assertIn(["pfctl", "-X", "22"], self.calls)
        self.assertFalse(os.path.exists(self.ruta))
        self.assertEqual(len(lineas), 1); self.assertIn("2 referencia", lineas[0]); self.assertIn("seguirá encendido", lineas[0])

    def test_no_suelta_nada_de_otro_arranque(self):
        with open(self.ruta, "w") as f:
            json.dump({"arranque": "otro arranque", "tokens": ["11"]}, f)
        self.assertEqual(pf.soltar(self.ejecutar, self.carpeta), [])
        self.assertFalse([c for c in self.calls if "-X" in c])
        self.assertFalse(os.path.exists(self.ruta))
        self.assertEqual(pf.soltar(self.ejecutar, self.carpeta), [])       # sin archivo: tampoco ejecuta pfctl
        self.assertFalse([c for c in self.calls if "-X" in c])

    def test_soltar_ignora_errores_y_tokens_raros(self):
        with open(self.ruta, "w") as f:
            json.dump({"arranque": self.arranque, "tokens": ["11", "; rm -rf /", "22"]}, f)
        falla_el_11 = lambda c, t=20: (1, "no") if c == ["pfctl", "-X", "11"] else self.ejecutar(c, t)
        self.assertIn("1 referencia", pf.soltar(falla_el_11, self.carpeta)[0])      # solo cuenta las que pf aceptó soltar
        self.assertFalse([c for c in self.calls if "rm" in " ".join(c)])
        with open(self.ruta, "w") as f:
            json.dump({"arranque": self.arranque, "tokens": ["11"]}, f)
        self.assertEqual(pf.soltar(falla_el_11, self.carpeta), [])
        self.assertFalse(os.path.exists(self.ruta))

    def test_sin_identificador_de_arranque_usa_la_hora_de_arranque(self):
        normal = self.ejecutar
        sin_uuid = lambda c, t=20: (1, "unknown oid") if c == ["sysctl", "-n", "kern.bootsessionuuid"] else normal(c, t)
        self.assertEqual(pf.preparar(sin_uuid, self.carpeta), "")
        self.assertEqual(self.leer()["arranque"], "kern.boottime:sec = 1700000000")
        self.assertEqual(pf.soltar(normal, self.carpeta), [])          # con otro identificador no se suelta nada: puede ser otro arranque
        self.assertFalse([c for c in self.calls if "-X" in c])

    def test_preparar_sigue_igual_sin_token_o_sin_sysctl(self):
        self.token = ""
        self.assertEqual(pf.preparar(self.ejecutar, self.carpeta), "")
        self.assertFalse(os.path.exists(self.ruta))
        self.token = "77"; self.sysctl_rc = 1
        self.assertEqual(pf.preparar(self.ejecutar, self.carpeta), "")
        self.assertFalse(os.path.exists(self.ruta))
        with mock.patch.object(pf.json, "dump", side_effect=OSError("disco lleno")):       # guardar el token nunca hace fallar preparar
            self.sysctl_rc = 0
            self.assertEqual(pf.preparar(self.ejecutar, self.carpeta), "")

    def test_despedida_suelta_en_mac_y_en_linux_no(self):
        banner = mock.Mock(bans={})
        with mock.patch.dict(os.environ, {"SENTINEL_BACKUPS": os.path.join(self.e.dir, "copias")}), mock.patch.object(pf, "soltar", return_value=["Se soltaron 1 referencia(s)"]) as soltar:
            with mock.patch.object(plataforma, "ES_MAC", True):
                self.assertIn("Se soltaron 1 referencia(s)", despedida.despedir(banner))
            soltar.assert_called_once_with(core.run, core.state_dir())
            soltar.reset_mock()
            with mock.patch.object(plataforma, "ES_MAC", False):
                self.assertNotIn("Se soltaron 1 referencia(s)", despedida.despedir(banner))
            soltar.assert_not_called()


if __name__ == "__main__":
    unittest.main()
