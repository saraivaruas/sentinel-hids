from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock as mock

from helpers import Env, core  # noqa: F401
from sentinel import openpgp, sigcheck, update

SUMS = b"abc123  sentinel_2.2.0_all.deb\n"


def gpg(home, *a, data=None):
    return subprocess.run(["gpg", "--batch", "--no-tty", "--homedir", home, *a], input=data, capture_output=True, check=True)


def nueva_clave(home, correo):
    os.chmod(home, 0o700)
    gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", f"Prueba <{correo}>", "ed25519", "sign", "1d")
    fpr = [ln.split(":")[9] for ln in gpg(home, "--list-keys", "--with-colons", correo).stdout.decode().splitlines() if ln.startswith("fpr:")][0]
    return fpr, gpg(home, "--armor", "--export", fpr).stdout


def firmar(home, fpr, data):
    return gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--armor", "--detach-sign", "--local-user", fpr, data=data).stdout


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class FirmaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.h1, cls.h2 = os.path.join(cls.d, "a"), os.path.join(cls.d, "b")
        os.makedirs(cls.h1); os.makedirs(cls.h2)
        cls.fpr1, cls.pub1 = nueva_clave(cls.h1, "autor@example.cl")
        cls.fpr2, cls.pub2 = nueva_clave(cls.h2, "intruso@example.cl")
        cls.keyfile = os.path.join(cls.d, "release-key.asc"); open(cls.keyfile, "wb").write(cls.pub1)
        cls.sig_ok, cls.sig_otro = firmar(cls.h1, cls.fpr1, SUMS), firmar(cls.h2, cls.fpr2, SUMS)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def test_firma_correcta(self):
        self.assertEqual(sigcheck.verify(SUMS, self.sig_ok, self.keyfile), (True, "firma verificada"))
        self.assertIn(self.fpr1, sigcheck.fingerprints(self.keyfile))

    def test_archivo_alterado_se_rechaza(self):
        self.assertFalse(sigcheck.verify(SUMS + b"extra\n", self.sig_ok, self.keyfile)[0])

    def test_firma_de_otra_clave_se_rechaza(self):
        self.assertFalse(sigcheck.verify(SUMS, self.sig_otro, self.keyfile)[0])                 # firmada bien, pero no por el autor
        self.assertFalse(sigcheck.verify(SUMS, b"basura", self.keyfile)[0])

    def test_sin_clave_instalada_no_se_puede_verificar(self):
        ok, why = sigcheck.verify(SUMS, self.sig_ok, os.path.join(self.d, "no-existe.asc"))
        self.assertFalse(ok); self.assertIn("clave pública", why)

    def test_la_clave_instalada_manda_no_la_de_la_descarga(self):
        # un atacante firma con SU clave y publica la suya: como el equipo solo confía en la del paquete instalado, se rechaza
        self.assertFalse(sigcheck.verify(SUMS, self.sig_otro, self.keyfile)[0])


DATOS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "datos", "firma")


def leer(nombre):
    with open(os.path.join(DATOS, nombre), "rb") as f:
        return f.read()


def armar(binario):
    return b"-----BEGIN PGP SIGNATURE-----\n\n" + base64.encodebytes(binario) + b"-----END PGP SIGNATURE-----\n"


class VerificadorPropioTests(unittest.TestCase):
    """El que se usa donde no hay gpg (macOS). Los archivos de `datos/firma` los firmó gpg con una clave de prueba."""

    def setUp(self):
        self.clave, self.sums, self.firma = leer("clave.asc"), leer("SHA256SUMS"), leer("SHA256SUMS.asc")

    def test_vector_del_rfc_8032(self):
        publica = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        firma = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(openpgp.ed25519_valida(publica, b"", firma))
        self.assertFalse(openpgp.ed25519_valida(publica, b"x", firma))
        mayor = firma[:32] + (int.from_bytes(firma[32:], "little") + openpgp.L).to_bytes(32, "little")
        self.assertFalse(openpgp.ed25519_valida(publica, b"", mayor))                      # la misma firma escrita de otra forma no vale

    def test_acepta_lo_que_firmo_gpg_y_rechaza_lo_alterado(self):
        self.assertEqual(openpgp.verificar(self.sums, self.firma, self.clave), (True, "firma verificada"))
        self.assertFalse(openpgp.verificar(self.sums + b" ", self.firma, self.clave)[0])
        self.assertFalse(openpgp.verificar(b"", self.firma, self.clave)[0])

    def test_nada_danado_se_acepta_ni_rompe_el_programa(self):
        binario = openpgp.desarmar(self.firma)
        for malo in (b"", b"basura", armar(b""), armar(b"\x00" * 40), armar(binario[:20]), self.clave):
            self.assertFalse(openpgp.verificar(self.sums, malo, self.clave)[0], malo[:30])
        for mala in (b"", b"clave", self.firma, armar(b"\xc6\xff\xff\xff\xff\xff")):
            self.assertFalse(openpgp.verificar(self.sums, self.firma, mala)[0], mala[:30])
        for i in range(len(binario)):
            tocada = armar(binario[:i] + bytes([binario[i] ^ 0x41]) + binario[i + 1:])
            self.assertFalse(openpgp.verificar(self.sums + b"x", tocada, self.clave)[0], i)
            openpgp.verificar(self.sums, tocada, self.clave)                                # responde, no lanza errores
        publica = openpgp.desarmar(self.clave)
        for i in range(len(publica)):
            openpgp.verificar(self.sums, self.firma, armar(publica[:i] + bytes([publica[i] ^ 0x41]) + publica[i + 1:]))

    def test_en_mac_no_se_ejecuta_ningun_gpg(self):
        with mock.patch.object(sigcheck.plataforma, "ES_MAC", True), mock.patch.object(sigcheck.subprocess, "run", side_effect=AssertionError("no debe ejecutar nada")):
            ruta = os.path.join(DATOS, "clave.asc")
            self.assertTrue(sigcheck.verify(self.sums, self.firma, ruta)[0])
            self.assertFalse(sigcheck.verify(self.sums + b"x", self.firma, ruta)[0])

    def test_sin_gpg_en_el_equipo_tambien_se_comprueba(self):
        with mock.patch.object(sigcheck.shutil, "which", return_value=None):
            self.assertTrue(sigcheck.verify(self.sums, self.firma, os.path.join(DATOS, "clave.asc"))[0])


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class VerificadorPropioContraGpgTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); os.chmod(self.d, 0o700)
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", self.d, "--kill", "all"], capture_output=True)

    def test_cualquier_contenido_y_resumen(self):
        fpr, publica = nueva_clave(self.d, "autor@example.cl")
        for n in range(24):                                  # entre tantas firmas hay valores que empiezan en cero
            datos = os.urandom(n * 7)
            extra = ["--digest-algo", ("SHA256", "SHA384", "SHA512")[n % 3]]
            firma = gpg(self.d, "--pinentry-mode", "loopback", "--passphrase", "", *extra, "--armor", "--detach-sign", "--local-user", fpr, data=datos).stdout
            self.assertTrue(openpgp.verificar(datos, firma, publica)[0], n)
            self.assertFalse(openpgp.verificar(datos + b"x", firma, publica)[0], n)
        self.assertEqual(openpgp.claves(publica)[0]["huella"].hex().upper(), fpr)

    def test_clave_caducada_o_revocada_se_rechaza(self):
        antes = ["--faked-system-time", "20200101T000000!", "--pinentry-mode", "loopback", "--passphrase", ""]
        gpg(self.d, *antes, "--quick-generate-key", "Vieja <vieja@example.cl>", "ed25519", "sign", "1d")
        fpr = [ln.split(":")[9] for ln in gpg(self.d, "--list-keys", "--with-colons").stdout.decode().splitlines() if ln.startswith("fpr:")][0]
        firma = gpg(self.d, *antes, "--armor", "--detach-sign", "--local-user", fpr, data=SUMS).stdout
        publica = gpg(self.d, "--armor", "--export", fpr).stdout
        self.assertTrue(openpgp.verificar(SUMS, firma, publica, ahora=1577836900)[0])        # vigente entonces
        self.assertFalse(openpgp.verificar(SUMS, firma, publica)[0])                         # hoy está caducada

        otro = os.path.join(self.d, "r"); os.mkdir(otro)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", otro, "--kill", "all"], capture_output=True)
        fpr, publica = nueva_clave(otro, "revocada@example.cl")
        firma = firmar(otro, fpr, SUMS)
        self.assertTrue(openpgp.verificar(SUMS, firma, publica)[0])
        with open(os.path.join(otro, "openpgp-revocs.d", fpr + ".rev"), encoding="utf-8", errors="replace") as f:
            certificado = f.read().replace(":-----BEGIN", "-----BEGIN")
        gpg(otro, "--import", data=certificado[certificado.index("-----BEGIN"):].encode())
        self.assertFalse(openpgp.verificar(SUMS, firma, gpg(otro, "--armor", "--export", fpr).stdout)[0])


class PoliticaDeFirmaEnLaActualizacionTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True,
                     "asset_urls": {n: f"https://github.com/saraivaruas/sentinel-hids/releases/download/v2.2.0/{n}" for n in ("sentinel_2.2.0_all.deb", "SHA256SUMS", "SHA256SUMS.asc")}}
        self.deb = b"deb-de-prueba"
        import hashlib
        self.sums = f"{hashlib.sha256(self.deb).hexdigest()}  sentinel_2.2.0_all.deb\n".encode()

    def tearDown(self):
        self.e.close()

    def instalar(self, firma_ok=None, con_clave=False, requiere="auto", sin_asc=False):
        if sin_asc:
            self.info["asset_urls"].pop("SHA256SUMS.asc")
        if con_clave:
            open(os.environ["SENTINEL_RELEASE_KEY"], "w").write("clave")
        self.e.cfg.set("update", "require_signature", requiere)
        get = lambda url, t=8, limit=0: self.sums if url.endswith("SHA256SUMS") else b"firma" if url.endswith(".asc") else self.deb
        apt = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info), mock.patch.object(update, "_get", side_effect=get), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), mock.patch.object(core, "run", return_value=(0, "Package: sentinel\nVersion: 2.2.0\n")), \
             mock.patch.object(subprocess, "run", apt), mock.patch.object(sigcheck, "verify", return_value=(bool(firma_ok), "x")) as v:
            return update.install(self.e.cfg, log=lambda *a: None), apt, v

    def test_sin_clave_en_el_equipo_auto_y_yes_rechazan(self):
        """La huella SHA-256 de la misma publicación no autentica nada: sin clave no se instala (I2)."""
        for politica in ("auto", "yes"):
            (ok, msg), apt, v = self.instalar(requiere=politica)
            self.assertFalse(ok, politica); self.assertIn("reinstala", msg); self.assertFalse(apt.called); self.assertFalse(v.called)

    def test_sin_clave_y_con_no_explicito_basta_la_huella(self):
        (ok, _), apt, v = self.instalar(requiere="no"); self.assertTrue(ok); self.assertFalse(v.called)

    def test_con_clave_en_el_equipo_la_firma_es_obligatoria(self):
        (ok, msg), apt, _ = self.instalar(firma_ok=True, con_clave=True); self.assertTrue(ok, msg)
        (ok, msg), apt, _ = self.instalar(firma_ok=False, con_clave=True); self.assertFalse(ok); self.assertIn("firma", msg.lower()); self.assertFalse(apt.called)
        (ok, msg), apt, _ = self.instalar(firma_ok=True, con_clave=True, sin_asc=True); self.assertFalse(ok); self.assertIn("no trae la firma", msg); self.assertFalse(apt.called)

    def test_exigir_siempre_o_nunca(self):
        (ok, _), apt, _ = self.instalar(firma_ok=False, requiere="yes"); self.assertFalse(ok); self.assertFalse(apt.called)
        (ok, _), apt, _ = self.instalar(firma_ok=False, con_clave=True, requiere="no"); self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
