from __future__ import annotations

import base64
import hashlib
import io
import os
import shutil
import subprocess
import tarfile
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


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class MismoVeredictoQueGpgTests(unittest.TestCase):
    """En Linux, `sigcheck.verify` exige gpg Y el verificador propio. Aquí se comprueba que en los casos difíciles los dos dicen lo mismo."""

    def setUp(self):
        self.d = tempfile.mkdtemp(); os.chmod(self.d, 0o700)
        self.addCleanup(shutil.rmtree, self.d, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", self.d, "--kill", "all"], capture_output=True)
        self.ruta = os.path.join(self.d, "claves.asc")

    def g(self, *a, hora=None, data=None):
        extra = ["--faked-system-time", hora + "!"] if hora else []
        return gpg(self.d, *extra, "--pinentry-mode", "loopback", "--passphrase", "", *a, data=data).stdout

    def nueva(self, correo="autor@example.cl", hora=None, dura="1d"):
        self.g("--quick-generate-key", f"Prueba <{correo}>", "ed25519", "sign", dura, hora=hora)
        return [ln.split(":")[9] for ln in self.g("--list-keys", "--with-colons", correo).decode().splitlines() if ln.startswith("fpr:")][0]

    def ambos(self, datos, firma, publica):
        """(gpg, propio, verify) con el mismo archivo de claves. gpg y el propio deben coincidir, y verify con ellos."""
        with open(self.ruta, "wb") as f:
            f.write(publica)
        con_gpg, propio, final = sigcheck._verificar_con_gpg(datos, firma, self.ruta)[0], openpgp.verificar(datos, firma, publica)[0], sigcheck.verify(datos, firma, self.ruta)[0]
        self.assertEqual((con_gpg, propio), (final, final), (con_gpg, propio, final))
        return final

    def test_firma_normal(self):
        fpr = self.nueva()
        self.assertTrue(self.ambos(SUMS, self.g("--armor", "--detach-sign", "--local-user", fpr, data=SUMS), self.g("--armor", "--export", fpr)))

    def test_firma_de_una_subclave_no_vale(self):
        fpr = self.nueva()
        self.g("--quick-add-key", fpr, "ed25519", "sign", "1d")
        sub = [ln.split(":")[9] for ln in self.g("--list-keys", "--with-colons", "--with-subkey-fingerprint", fpr).decode().splitlines() if ln.startswith("fpr:")][1]
        firma = self.g("--armor", "--detach-sign", "--local-user", sub + "!", data=SUMS)
        self.assertFalse(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))

    def test_firma_con_sha1_no_vale(self):
        fpr = self.nueva()
        firma = self.g("--digest-algo", "SHA1", "--armor", "--detach-sign", "--local-user", fpr, data=SUMS)
        self.assertFalse(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))

    def test_firma_en_modo_texto_no_vale(self):
        fpr = self.nueva()
        firma = self.g("--textmode", "--armor", "--detach-sign", "--local-user", fpr, data=SUMS)
        self.assertFalse(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))

    def test_clave_caducada_revocada_y_renovada(self):
        fpr = self.nueva("vieja@example.cl", hora="20200101T000000")
        firma = self.g("--armor", "--detach-sign", "--local-user", fpr, hora="20200101T120000", data=SUMS)
        self.assertFalse(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))                      # hoy ya caducó
        self.g("--quick-set-expire", fpr, "10y")
        self.assertTrue(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))                       # renovada: la firma de entonces vuelve a valer
        with open(os.path.join(self.d, "openpgp-revocs.d", fpr + ".rev"), encoding="utf-8", errors="replace") as f:
            cert = f.read().replace(":-----BEGIN", "-----BEGIN")
        self.g("--import", data=cert[cert.index("-----BEGIN"):].encode())
        self.assertFalse(self.ambos(SUMS, firma, self.g("--armor", "--export", fpr)))                      # revocada

    def test_autofirma_alterada(self):
        fpr = self.nueva()
        firma = self.g("--armor", "--detach-sign", "--local-user", fpr, data=SUMS)
        binario = bytearray(openpgp.desarmar(self.g("--armor", "--export", fpr)))
        for pos in (len(binario) - 80, len(binario) - 5):          # dentro de la autofirma del usuario o de la firma de la subclave: la clave deja de valer o sigue igual
            alterada = bytearray(binario); alterada[pos] ^= 0x01
            b64 = base64.b64encode(bytes(alterada)).decode()
            armada = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END PGP PUBLIC KEY BLOCK-----\n").encode()
            with open(self.ruta, "wb") as f:
                f.write(armada)
            self.assertEqual(sigcheck._verificar_con_gpg(SUMS, firma, self.ruta)[0], openpgp.verificar(SUMS, firma, armada)[0], pos)

    @mock.patch.object(sigcheck.plataforma, "ES_MAC", False)          # la doble comprobación es la de Linux; en macOS solo hay verificador propio
    def test_si_uno_de_los_dos_dice_que_no_verify_rechaza(self):
        fpr = self.nueva()
        firma, publica = self.g("--armor", "--detach-sign", "--local-user", fpr, data=SUMS), self.g("--armor", "--export", fpr)
        with open(self.ruta, "wb") as f:
            f.write(publica)
        self.assertEqual(sigcheck.verify(SUMS, firma, self.ruta), (True, "firma verificada"))
        with mock.patch.object(sigcheck.openpgp, "verificar", return_value=(False, "no me convence")):
            ok, motivo = sigcheck.verify(SUMS, firma, self.ruta)
        self.assertFalse(ok); self.assertIn("las dos comprobaciones", motivo); self.assertIn("no me convence", motivo)
        with mock.patch.object(sigcheck, "_verificar_con_gpg", return_value=(False, "gpg dice que no")):
            ok, motivo = sigcheck.verify(SUMS, firma, self.ruta)
        self.assertFalse(ok); self.assertIn("las dos comprobaciones", motivo)
        with mock.patch.object(sigcheck, "_verificar_con_gpg", return_value=(False, "gpg dice que no")), mock.patch.object(sigcheck.openpgp, "verificar", return_value=(False, "x")):
            self.assertEqual(sigcheck.verify(SUMS, firma, self.ruta), (False, "gpg dice que no"))
        with mock.patch.object(sigcheck, "_verificar_con_gpg", side_effect=AssertionError), mock.patch.object(sigcheck.plataforma, "ES_MAC", True):
            self.assertTrue(sigcheck.verify(SUMS, firma, self.ruta)[0])                                  # en macOS sigue como siempre: solo el propio

    def test_veredicto_solo_cuenta_firmas_de_la_clave_principal_de_datos(self):
        huella = {"A" * 40}
        def v(t2="A" * 40, t11="A" * 40, t8="22", t9="8", t10="00"):
            return sigcheck._veredicto(f"[GNUPG:] VALIDSIG {t2} 2026-12-05 1796503547 0 4 0 {t8} {t9} {t10} {t11}\n", huella)[0]
        self.assertTrue(v())
        self.assertFalse(v(t2="B" * 40)); self.assertFalse(v(t8="1")); self.assertFalse(v(t9="2")); self.assertFalse(v(t10="01"))


def _gpg_dos_firmas(home, fprs, data):
    """Una sola firma «armored» con los paquetes de las dos claves (gpg --detach-sign -u A -u B)."""
    args = ["--pinentry-mode", "loopback", "--passphrase", "", "--armor", "--detach-sign"]
    for f in fprs:
        args += ["--local-user", f]
    return gpg(home, *args, data=data).stdout


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class VariasClavesYFirmasTests(unittest.TestCase):
    """Transición de clave: el archivo puede traer la vieja y la nueva, y el .asc una o las dos firmas. gpg (Linux) y openpgp.py (Mac) deben coincidir."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.h, cls.hx = os.path.join(cls.d, "dueno"), os.path.join(cls.d, "ajeno")
        os.makedirs(cls.h); os.makedirs(cls.hx)
        cls.vieja, cls.pub_vieja = nueva_clave(cls.h, "vieja@example.cl")
        cls.nueva, cls.pub_nueva = nueva_clave(cls.h, "nueva@example.cl")           # las dos claves privadas en el equipo del dueño
        cls.ajena, cls.pub_ajena = nueva_clave(cls.hx, "ajeno@example.cl")
        cls.pub_ambas = cls.pub_vieja + cls.pub_nueva
        cls.sig_vieja, cls.sig_nueva = firmar(cls.h, cls.vieja, SUMS), firmar(cls.h, cls.nueva, SUMS)
        cls.sig_ambas = _gpg_dos_firmas(cls.h, (cls.vieja, cls.nueva), SUMS)
        cls.sig_ajena = firmar(cls.hx, cls.ajena, SUMS)

    @classmethod
    def tearDownClass(cls):
        for h in (cls.h, cls.hx):
            subprocess.run(["gpgconf", "--homedir", h, "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.d, ignore_errors=True)

    def veredictos(self, datos, firma, publica):
        """(gpg, openpgp) para la misma firma y el mismo archivo de claves."""
        ruta = os.path.join(self.d, "claves.asc"); open(ruta, "wb").write(publica)
        return sigcheck.verify(datos, firma, ruta)[0], openpgp.verificar(datos, firma, publica)[0]

    def aceptan(self, datos, firma, publica):
        self.assertEqual(self.veredictos(datos, firma, publica), (True, True))

    def rechazan(self, datos, firma, publica):
        self.assertEqual(self.veredictos(datos, firma, publica), (False, False))

    def test_la_firma_vieja_sola_y_la_nueva_sola_valen_con_el_archivo_de_las_dos(self):
        self.aceptan(SUMS, self.sig_vieja, self.pub_ambas)
        self.aceptan(SUMS, self.sig_nueva, self.pub_ambas)

    def test_ambas_firmas_valen_con_el_archivo_de_las_dos(self):
        self.aceptan(SUMS, self.sig_ambas, self.pub_ambas)
        self.aceptan(SUMS, self.sig_vieja + self.sig_nueva, self.pub_ambas)        # también como dos bloques seguidos

    def test_ambas_firmas_valen_con_un_archivo_que_solo_trae_una(self):
        """Un equipo que aún no conoce la clave nueva (o ya no la vieja) acepta igual la publicación firmada con las dos."""
        for firma in (self.sig_ambas, self.sig_vieja + self.sig_nueva):
            self.aceptan(SUMS, firma, self.pub_vieja)
            self.aceptan(SUMS, firma, self.pub_nueva)

    def test_la_firma_de_una_clave_que_no_esta_en_el_archivo_no_vale(self):
        self.rechazan(SUMS, self.sig_nueva, self.pub_vieja)
        self.rechazan(SUMS, self.sig_vieja, self.pub_nueva)
        self.rechazan(SUMS, self.sig_ajena, self.pub_ambas)
        self.rechazan(SUMS, self.sig_ajena, self.pub_vieja)

    def test_una_firma_ajena_no_ayuda_ni_estorba(self):
        self.aceptan(SUMS, self.sig_vieja + self.sig_ajena, self.pub_vieja)
        self.rechazan(SUMS, self.sig_ajena + self.sig_ajena, self.pub_vieja)

    def test_firma_o_datos_alterados_no_valen(self):
        for firma in (self.sig_vieja, self.sig_nueva, self.sig_ambas):
            self.rechazan(SUMS + b"x", firma, self.pub_ambas)
        binario = bytearray(openpgp.desarmar(self.sig_vieja))
        binario[-5] ^= 0x01                                                         # un bit de la firma
        self.rechazan(SUMS, armar(bytes(binario)), self.pub_ambas)

    def test_una_firma_mala_de_una_clave_conocida_invalida_aunque_otra_sea_buena(self):
        mala = firmar(self.h, self.nueva, SUMS + b"otro contenido")                 # firma bien, pero otro archivo: para SUMS es una firma falsa
        self.rechazan(SUMS, self.sig_vieja + mala, self.pub_ambas)
        self.rechazan(SUMS, mala + self.sig_vieja, self.pub_ambas)
        self.aceptan(SUMS, self.sig_vieja + mala, self.pub_vieja)                   # si la clave de la mala no está en el archivo, ni se mira

    def test_archivo_de_claves_sin_claves_no_acepta_nada(self):
        self.rechazan(SUMS, self.sig_vieja, b"")
        self.rechazan(SUMS, self.sig_vieja, armar(b"\x00" * 10))

    def test_gpg_acepta_si_una_clave_es_desconocida_aunque_termine_con_error(self):
        """gpg termina con código distinto de 0 cuando una de las firmas es de una clave que no conoce; aun así la publicación vale."""
        ruta = os.path.join(self.d, "solo-vieja.asc"); open(ruta, "wb").write(self.pub_vieja)
        self.assertTrue(sigcheck.verify(SUMS, self.sig_ambas, ruta)[0])

    def test_una_subclave_no_cuenta_como_clave_de_publicacion(self):
        """Las claves de publicación no deben usar subclave de firma: de un archivo, solo se toman las claves principales."""
        gpg(self.h, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-add-key", self.vieja, "ed25519", "sign", "1d")
        publica = gpg(self.h, "--armor", "--export", self.vieja).stdout
        ruta = os.path.join(self.d, "con-subclave.asc"); open(ruta, "wb").write(publica)
        self.assertEqual(sigcheck.fingerprints(ruta), {self.vieja})


def _punto_codificado(p) -> bytes:
    zi = pow(p[2], openpgp.P - 2, openpgp.P)
    x, y = p[0] * zi % openpgp.P, p[1] * zi % openpgp.P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def _ed_firmar(semilla: bytes, mensaje: bytes) -> tuple[bytes, bytes]:
    """(clave pública, firma) Ed25519 según el RFC 8032, para fabricar claves y firmas de prueba sin gpg."""
    h = hashlib.sha512(semilla).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    publica = _punto_codificado(openpgp._multiplicar(a, openpgp.BASE))
    r = int.from_bytes(hashlib.sha512(h[32:] + mensaje).digest(), "little") % openpgp.L
    R = _punto_codificado(openpgp._multiplicar(r, openpgp.BASE))
    k = int.from_bytes(hashlib.sha512(R + publica + mensaje).digest(), "little") % openpgp.L
    return publica, R + ((r + k * a) % openpgp.L).to_bytes(32, "little")


def _mpi(crudo: bytes) -> bytes:
    n = int.from_bytes(crudo, "big")
    return n.bit_length().to_bytes(2, "big") + n.to_bytes((n.bit_length() + 7) // 8, "big")


def _paquete(etiqueta: int, cuerpo: bytes) -> bytes:
    n = len(cuerpo)
    largo = bytes([n]) if n < 192 else bytes([192 + ((n - 192) >> 8), (n - 192) & 255])
    return bytes([0xC0 | etiqueta]) + largo + cuerpo


def _sub(tipo: int, contenido: bytes) -> bytes:
    return bytes([len(contenido) + 1, tipo]) + contenido


def _firma_v4(semilla: bytes, emisor: bytes, tipo: int, prefijo: bytes, creada: int, extra: bytes = b"", dura: int = 0, dura_clave: int = 0) -> bytes:
    """El paquete de una firma v4 EdDSA/SHA-256 armada a mano sobre `prefijo` (lo que cubre según el tipo: la clave, o la clave y el usuario)."""
    hashed = _sub(2, creada.to_bytes(4, "big")) + _sub(33, b"\x04" + emisor) + extra
    hashed += (_sub(3, dura.to_bytes(4, "big")) if dura else b"") + (_sub(9, dura_clave.to_bytes(4, "big")) if dura_clave else b"")
    firmado = bytes([4, tipo, 22, 8]) + len(hashed).to_bytes(2, "big") + hashed
    resumen = hashlib.sha256(prefijo + firmado + b"\x04\xff" + len(firmado).to_bytes(4, "big")).digest()
    _, crudo = _ed_firmar(semilla, resumen)
    return _paquete(2, firmado + b"\x00\x00" + resumen[:2] + _mpi(crudo[:32]) + _mpi(crudo[32:]))


def clave_a_mano(semilla: bytes, correo: str = "a@example.cl", creada: int = 1_700_000_000, **autofirma) -> dict:
    """Una clave pública con un usuario y su autofirma, armada sin gpg. `autofirma` cambia cómo se firma el usuario (creada_firma, extra, dura_clave…)."""
    publica, _ = _ed_firmar(semilla, b"")
    cuerpo = b"\x04" + creada.to_bytes(4, "big") + bytes([22, len(openpgp.OID_ED25519)]) + openpgp.OID_ED25519 + _mpi(b"\x40" + publica)
    huella = hashlib.sha1(b"\x99" + len(cuerpo).to_bytes(2, "big") + cuerpo).digest()
    uid = f"Prueba <{correo}>".encode()
    prefijo = openpgp._dato_clave(cuerpo) + openpgp._dato_usuario(uid)
    firma = _firma_v4(semilla, huella, 0x13, prefijo, autofirma.pop("creada_firma", creada + 1), **autofirma)
    return {"semilla": semilla, "huella": huella, "cuerpo": cuerpo, "uid": uid, "creada": creada,
            "paquetes": _paquete(6, cuerpo) + _paquete(13, uid) + firma, "armada": armar(_paquete(6, cuerpo) + _paquete(13, uid) + firma)}


class ClaveSinteticaTests(unittest.TestCase):
    """Claves y firmas OpenPGP armadas a mano (sin gpg): permiten fabricar casos que gpg no firmaría, como un subpaquete crítico desconocido."""

    def clave(self, semilla: bytes, creada: int = 1_700_000_000):
        return clave_a_mano(semilla, creada=creada)

    def firma(self, k, datos, creada=1_700_000_100, extra=b"", dura=0):
        def sub(t, c):
            return bytes([len(c) + 1, t]) + c
        hashed = sub(2, creada.to_bytes(4, "big")) + sub(33, b"\x04" + k["huella"]) + extra + (sub(3, dura.to_bytes(4, "big")) if dura else b"")
        firmado = b"\x04\x00\x16\x08" + len(hashed).to_bytes(2, "big") + hashed
        resumen = hashlib.sha256(datos + firmado + b"\x04\xff" + len(firmado).to_bytes(4, "big")).digest()
        _, crudo = _ed_firmar(k["semilla"], resumen)
        return armar(_paquete(2, firmado + b"\x00\x00" + resumen[:2] + _mpi(crudo[:32]) + _mpi(crudo[32:])))

    def setUp(self):
        self.a, self.b = self.clave(b"a" * 32), self.clave(b"b" * 32, creada=1_700_000_050)

    def test_el_armado_a_mano_es_valido(self):
        self.assertTrue(openpgp.verificar(SUMS, self.firma(self.a, SUMS), self.a["armada"])[0])
        self.assertFalse(openpgp.verificar(SUMS + b"x", self.firma(self.a, SUMS), self.a["armada"])[0])

    def test_varias_claves_y_firmas(self):
        ambas = self.a["armada"] + self.b["armada"]
        fa, fb = self.firma(self.a, SUMS), self.firma(self.b, SUMS)
        for firma, archivo in ((fa, ambas), (fb, ambas), (fa + fb, ambas), (fa + fb, self.a["armada"]), (fa + fb, self.b["armada"])):
            self.assertTrue(openpgp.verificar(SUMS, firma, archivo)[0])
        self.assertFalse(openpgp.verificar(SUMS, fb, self.a["armada"])[0])

    def test_un_subpaquete_critico_desconocido_invalida_la_firma(self):
        self.assertFalse(openpgp.verificar(SUMS, self.firma(self.a, SUMS, extra=bytes([2, 0x80 | 99, 0])), self.a["armada"])[0])
        self.assertTrue(openpgp.verificar(SUMS, self.firma(self.a, SUMS, extra=bytes([2, 99, 0])), self.a["armada"])[0])           # no crítico: se ignora
        self.assertTrue(openpgp.verificar(SUMS, self.firma(self.a, SUMS, extra=bytes([2, 0x80 | 7, 0])), self.a["armada"])[0])     # crítico pero conocido (revocable)

    def test_firma_anterior_a_la_creacion_de_la_clave(self):
        self.assertFalse(openpgp.verificar(SUMS, self.firma(self.a, SUMS, creada=1_600_000_000), self.a["armada"])[0])
        self.assertTrue(openpgp.verificar(SUMS, self.firma(self.a, SUMS, creada=1_700_000_000), self.a["armada"])[0])

    def test_firma_caducada(self):
        f = self.firma(self.a, SUMS, dura=1000)
        self.assertTrue(openpgp.verificar(SUMS, f, self.a["armada"], ahora=1_700_000_500)[0])
        self.assertFalse(openpgp.verificar(SUMS, f, self.a["armada"], ahora=1_700_002_000)[0])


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
             mock.patch.object(subprocess, "run", apt), mock.patch.object(update, "comprobar_codigo", return_value=(True, "")), mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None), \
             mock.patch.object(update, "revisar_claves_del_paquete", return_value=(True, "")), mock.patch.object(sigcheck, "verify", return_value=(bool(firma_ok), "x")) as v:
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


class ClavesNuevasEnLaActualizacionTests(unittest.TestCase):
    """Una actualización que trae una clave de firma nueva solo se instala si la clave instalada la certificó. Se prueba con el .deb y con el .tar.gz."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.vieja, self.nueva = clave_a_mano(b"v" * 32, "vieja@example.cl"), clave_a_mano(b"n" * 32, "nueva@example.cl")
        prefijo = openpgp._dato_clave(self.nueva["cuerpo"]) + openpgp._dato_usuario(self.nueva["uid"])
        self.certificacion = _firma_v4(self.vieja["semilla"], self.vieja["huella"], 0x13, prefijo, self.nueva["creada"] + 50)
        self.info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True}
        self.e.cfg.set("update", "require_signature", "auto")
        with open(os.environ["SENTINEL_RELEASE_KEY"], "wb") as f:
            f.write(self.vieja["armada"])

    def instalar(self, formato, clave_del_paquete, requiere="auto"):
        """(resultado, instalador). `clave_del_paquete` son los bytes de release-key.asc que trae el paquete, o None si no lo trae."""
        self.e.cfg.set("update", "require_signature", requiere)
        base = "https://github.com/saraivaruas/sentinel-hids/releases/download/v2.2.0/"
        if formato == "deb":
            nombre, contenido = "sentinel_2.2.0_all.deb", b"deb-de-prueba"
        else:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as t:
                for n in ("install.sh",):
                    i = tarfile.TarInfo("sentinel-2.2.0/" + n); i.size = 2; i.mode = 0o755; t.addfile(i, io.BytesIO(b"#!"))
                if clave_del_paquete is not None:
                    i = tarfile.TarInfo("sentinel-2.2.0/packaging/release-key.asc"); i.size = len(clave_del_paquete); t.addfile(i, io.BytesIO(clave_del_paquete))
            nombre, contenido = "sentinel-2.2.0.tar.gz", buf.getvalue()
        self.info["asset_urls"] = {n: base + n for n in (nombre, "SHA256SUMS", "SHA256SUMS.asc")}
        sums = f"{hashlib.sha256(contenido).hexdigest()}  {nombre}\n".encode()
        get = lambda url, t=8, limit=0: sums if url.endswith("SHA256SUMS") else b"firma" if url.endswith(".asc") else contenido

        def correr(cmd, timeout=0):                      # «dpkg-deb -x» deja el paquete abierto con (o sin) su clave
            if cmd[0] == "dpkg-deb" and cmd[1] == "-x":
                if clave_del_paquete is not None:
                    os.makedirs(os.path.join(cmd[3], "opt", "sentinel"))
                    with open(os.path.join(cmd[3], "opt", "sentinel", "release-key.asc"), "wb") as f:
                        f.write(clave_del_paquete)
                else:
                    os.makedirs(cmd[3])
                return 0, ""
            return 0, "Package: sentinel\nVersion: 2.2.0\n"
        instalador = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info), mock.patch.object(update, "_get", side_effect=get), \
             mock.patch.object(update, "origen", return_value=formato if formato == "deb" else "tarball"), mock.patch.object(update.plataforma, "ES_MAC", False), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), mock.patch.object(core, "run", side_effect=correr), \
             mock.patch.object(subprocess, "run", instalador), mock.patch.object(update, "comprobar_codigo", return_value=(True, "")), \
             mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None), \
             mock.patch.object(sigcheck, "verify", return_value=(True, "firma verificada")):
            return update.install(self.e.cfg, log=lambda *a: None), instalador

    def para_cada_formato(self):
        return ("deb", "tarball")

    def test_etapas_y_textos(self):
        self.assertLess(update.ETAPAS.index("paquete"), update.ETAPAS.index("clave_nueva")); self.assertLess(update.ETAPAS.index("clave_nueva"), update.ETAPAS.index("comprobacion"))
        self.assertEqual(update.ETAPA_TEXTO["clave_nueva"], "la revisión de las claves de firma nuevas"); self.assertEqual(update.GRAVEDAD["clave_nueva"], "high")
        self.assertIn("publicación alterada", update._texto_aviso({"etapa": "clave_nueva", "hacia": "2.2.0", "motivo": "x"}))

    def test_clave_nueva_sin_certificar_detiene_la_instalacion(self):
        for formato in self.para_cada_formato():
            (ok, msg), instalador = self.instalar(formato, self.vieja["armada"] + self.nueva["armada"])
            self.assertFalse(ok, formato); instalador.assert_not_called()
            self.assertIn("La versión 2.2.0 trae claves de firma que este equipo no puede aceptar", msg); self.assertIn("no viene certificada", msg); self.assertIn("No se instaló nada.", msg)
            self.assertEqual(update.ultimo()["etapa"], "clave_nueva", formato)

    def test_clave_nueva_certificada_por_la_instalada_sigue_adelante(self):
        for formato in self.para_cada_formato():
            (ok, msg), instalador = self.instalar(formato, self.vieja["armada"] + armar(self.nueva["paquetes"] + self.certificacion))
            self.assertTrue(ok, (formato, msg)); instalador.assert_called_once()

    def test_la_misma_clave_o_una_renovada_pasa(self):
        for formato in self.para_cada_formato():
            (ok, msg), _ = self.instalar(formato, self.vieja["armada"]); self.assertTrue(ok, (formato, msg))

    def test_paquete_sin_archivo_de_claves_se_detiene(self):
        for formato in self.para_cada_formato():
            (ok, msg), instalador = self.instalar(formato, None)
            self.assertFalse(ok, formato); instalador.assert_not_called(); self.assertIn("release-key.asc", msg); self.assertEqual(update.ultimo()["etapa"], "clave_nueva")

    def test_archivo_de_claves_danado_se_detiene(self):
        for formato in self.para_cada_formato():
            (ok, msg), instalador = self.instalar(formato, b"basura")
            self.assertFalse(ok, formato); instalador.assert_not_called(); self.assertIn("dañado", msg)

    def test_con_require_signature_no_las_claves_no_se_revisan(self):
        for formato in self.para_cada_formato():
            (ok, msg), instalador = self.instalar(formato, None, requiere="no")
            self.assertTrue(ok, (formato, msg)); instalador.assert_called_once()


if __name__ == "__main__":
    unittest.main()
