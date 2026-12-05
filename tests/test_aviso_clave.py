"""Aviso en el equipo antes de que caduque la clave de firma de las publicaciones (update.aviso_caducidad_clave, llamado por update.automatica)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import unittest.mock as mock

from helpers import Env, core  # noqa: F401
from sentinel import doctor, sigcheck, update

DIA = 86400


def gpg(home, *a):
    return subprocess.run(["gpg", "--batch", "--no-tty", "--homedir", home, *a], capture_output=True, check=True)


def clave_publica(home, correo, duracion):
    os.chmod(home, 0o700)
    gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", f"Prueba <{correo}>", "ed25519", "sign", duracion)
    fpr = [ln.split(":")[9] for ln in gpg(home, "--list-keys", "--with-colons", correo).stdout.decode().splitlines() if ln.startswith("fpr:")][0]
    return gpg(home, "--armor", "--export", fpr).stdout


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class AvisoCaducidadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = tempfile.mkdtemp()
        cls.corta = clave_publica(cls.home, "corta@example.cl", "300d")      # caduca en 300 días
        cls.larga = clave_publica(cls.home, "larga@example.cl", "900d")
        cls.creada = time.time()

    @classmethod
    def tearDownClass(cls):
        subprocess.run(["gpgconf", "--homedir", cls.home, "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.home, ignore_errors=True)

    def setUp(self):
        self.env = Env(); self.addCleanup(self.env.close)
        self.ruta = os.environ["SENTINEL_RELEASE_KEY"]
        self.poner(self.corta)

    def poner(self, *claves):
        with open(self.ruta, "wb") as f:
            f.write(b"\n".join(claves))

    def avisos(self):
        return [e for e in self.env.events() if e["source"] == "update" and e["kind"] == "clave"]

    def ejecutar(self, dias):
        return update.aviso_caducidad_clave(self.env.cfg, ahora=self.creada + dias * DIA)

    def test_el_valor_es_uno_solo(self):
        self.assertEqual(doctor.DIAS_AVISO_CLAVE, sigcheck.DIAS_AVISO_CLAVE)
        self.assertEqual(sigcheck.DIAS_AVISO_CLAVE, 180)

    def test_avisa_a_menos_de_180_dias(self):
        self.assertTrue(self.ejecutar(200))
        (ev,) = self.avisos()
        self.assertEqual(ev["sev"], "medium")
        self.assertIn("caduca el", ev["msg"]); self.assertIn("(en 99 días)", ev["msg"]); self.assertIn("Actualiza Sentinel", ev["msg"])

    def test_no_avisa_a_mas_de_180_dias(self):
        self.assertFalse(self.ejecutar(100))
        self.assertEqual(self.avisos(), [])
        self.assertFalse(os.path.exists(os.path.join(core.state_dir(), "clave_aviso.json")))

    def test_a_menos_de_30_dias_el_aviso_es_alto(self):
        self.assertTrue(self.ejecutar(285))
        self.assertEqual(self.avisos()[0]["sev"], "high")

    def test_no_repite_dentro_de_30_dias_y_si_despues(self):
        self.assertTrue(self.ejecutar(200))
        self.assertFalse(self.ejecutar(215))
        self.assertTrue(self.ejecutar(232))
        with open(os.path.join(core.state_dir(), "clave_aviso.json"), encoding="utf-8") as f:
            guardado = json.load(f)
        self.assertEqual(guardado["ts"], self.creada + 232 * DIA)
        self.assertIsInstance(guardado["caduca"], int)

    def test_si_cambia_la_fecha_de_caducidad_vuelve_a_avisar(self):
        self.assertTrue(self.ejecutar(200))
        self.assertFalse(self.ejecutar(205))
        # se «renueva» la clave (otra fecha) pero sigue por debajo del umbral
        corta2 = clave_publica(self.home, "corta2@example.cl", "330d")
        self.poner(corta2)
        self.assertTrue(self.ejecutar(206))

    def test_con_una_clave_que_dura_mucho_no_avisa(self):
        self.poner(self.corta, self.larga)
        self.assertFalse(self.ejecutar(200))
        self.assertEqual(self.avisos(), [])

    def test_con_todas_caducadas_el_aviso_es_alto_y_manda_reinstalar(self):
        self.assertTrue(self.ejecutar(400))
        (ev,) = self.avisos()
        self.assertEqual(ev["sev"], "high")
        self.assertIn("caducó el", ev["msg"]); self.assertIn(sigcheck.GUIA_REINSTALAR, ev["msg"])

    def test_sin_clave_o_ilegible_no_avisa(self):
        os.remove(self.ruta)
        with self.assertRaises(OSError):
            self.ejecutar(200)
        self.poner(b"esto no es una clave")
        with self.assertRaises(Exception):
            self.ejecutar(200)                         # lo atrapa automatica(); aquí solo importa que no avise
        self.assertEqual(self.avisos(), [])

    def test_un_error_leyendo_la_clave_no_rompe_automatica(self):
        os.remove(self.ruta)
        with mock.patch.dict(os.environ, {"SNAP": ""}), mock.patch.object(update.plataforma, "ES_MAC", False), \
                mock.patch.object(update, "check", return_value={"available": False, "current": "2.1.0"}):
            ok, msg = update.automatica(self.env.cfg, log=lambda *a: None)
            self.assertFalse(ok); self.assertEqual(msg, update.SIN_CLAVE)      # el aviso falló al leer la clave y la actualización siguió igual
        # y con un fallo cualquiera dentro del aviso, la actualización sigue su camino
        self.poner(self.corta)
        with mock.patch.dict(os.environ, {"SNAP": ""}), mock.patch.object(update.plataforma, "ES_MAC", False), \
                mock.patch.object(update, "aviso_caducidad_clave", side_effect=RuntimeError("boom")), \
                mock.patch.object(update, "check", return_value={"available": False, "current": "2.1.0"}):
            ok, msg = update.automatica(self.env.cfg, log=lambda *a: None)
        self.assertTrue(ok); self.assertIn("Sin versión nueva", msg)

    def test_automatica_llama_al_aviso_pero_no_con_la_actualizacion_apagada(self):
        with mock.patch.dict(os.environ, {"SNAP": ""}), mock.patch.object(update.plataforma, "ES_MAC", False), \
                mock.patch.object(update, "aviso_caducidad_clave") as av, \
                mock.patch.object(update, "check", return_value={"available": False, "current": "2.1.0"}):
            update.automatica(self.env.cfg, log=lambda *a: None)
            self.assertEqual(av.call_count, 1)
            self.env.cfg.set("update", "auto", "no")
            update.automatica(self.env.cfg, log=lambda *a: None)
            self.assertEqual(av.call_count, 1)


if __name__ == "__main__":
    unittest.main()
