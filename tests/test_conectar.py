import json
import os
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401  (pone el proyecto en sys.path)
from sentinel import conectar, core, plataforma


class ConectarTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.casa = d.name
        for p in (mock.patch.dict(os.environ, {"HOME": self.casa, "XDG_CONFIG_HOME": os.path.join(self.casa, ".config")}),
                  mock.patch.object(core, "is_root", lambda: False), mock.patch.object(plataforma, "ES_MAC", False)):
            p.start(); self.addCleanup(p.stop)

    def _desktop(self, texto):
        os.makedirs(os.path.dirname(conectar.archivo_desktop()), exist_ok=True)
        with open(conectar.archivo_desktop(), "w") as f:
            f.write(texto)

    def _json(self):
        with open(conectar.archivo_desktop()) as f:
            return json.load(f)

    def test_desktop_agrega_y_quita_sin_tocar_lo_demas(self):
        self._desktop(json.dumps({"tema": "oscuro", "mcpServers": {"otro": {"command": "x"}}}))
        self.assertTrue(conectar.cambiar("desktop", True)[0])
        j = self._json()
        self.assertEqual(j["tema"], "oscuro"); self.assertEqual(set(j["mcpServers"]), {"otro", "sentinel"}); self.assertEqual(j["mcpServers"]["sentinel"]["args"], ["mcp"])
        self.assertEqual(os.stat(conectar.archivo_desktop()).st_mode & 0o777, 0o600)
        self.assertTrue(os.path.exists(conectar.archivo_desktop() + ".antes-de-sentinel"))
        self.assertTrue(conectar.cambiar("desktop", False)[0])
        self.assertEqual(set(self._json()["mcpServers"]), {"otro"})

    def test_un_archivo_danado_no_se_toca(self):
        self._desktop("{esto no es json")
        self.assertFalse(conectar.cambiar("desktop", True)[0])
        with open(conectar.archivo_desktop()) as f:
            self.assertEqual(f.read(), "{esto no es json")

    def test_sin_claude_instalado_lo_dice(self):
        with mock.patch.object(conectar, "programa_claude", lambda: None):
            self.assertFalse(conectar.cambiar("code", True)[0])
        self.assertFalse(conectar.cambiar("desktop", True)[0])
        self.assertFalse(conectar.cambiar("otra", True)[0])

    def test_claude_code_usa_su_comando_y_un_solo_nombre(self):
        pedidos = []
        def run(c, **k):
            pedidos.append(c)
            return mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(conectar, "programa_claude", lambda: "/opt/x/claude"):
            self.assertTrue(conectar.cambiar("code", True, run)[0])
        self.assertEqual(pedidos[0][:6], ["/opt/x/claude", "mcp", "add", "--scope", "user", "sentinel"])
        self.assertEqual(pedidos[0][-1], "mcp")

    def test_como_administrador_no_cambia_nada(self):
        with mock.patch.object(core, "is_root", lambda: True):
            self.assertFalse(conectar.cambiar("desktop", True)[0])


if __name__ == "__main__":
    unittest.main()
