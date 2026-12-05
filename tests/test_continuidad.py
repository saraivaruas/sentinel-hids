"""Las claves de firma: sus autofirmas se comprueban con la criptografía y una clave nueva solo se acepta si viene certificada por la instalada.
Donde se puede, el veredicto del verificador propio (openpgp.py) se compara con el de gpg."""
from __future__ import annotations

import base64
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import Env, core  # noqa: F401
from sentinel import openpgp
from test_sigcheck import armar, clave_a_mano, gpg, leer, _firma_v4, _paquete

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REAL = os.path.join(RAIZ, "packaging", "release-key.asc")
SIN_SELLO = ["--pinentry-mode", "loopback", "--passphrase", ""]


def _crc24(datos: bytes) -> bytes:
    crc = 0xB704CE
    for b in datos:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return (crc & 0xFFFFFF).to_bytes(3, "big")


def _armar_clave(binario: bytes) -> bytes:
    """Un bloque «PUBLIC KEY BLOCK» completo (con su suma de control), de los que gpg también lee."""
    b64 = base64.b64encode(binario).decode()
    cuerpo = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{cuerpo}\n={base64.b64encode(_crc24(binario)).decode()}\n-----END PGP PUBLIC KEY BLOCK-----\n".encode()


def _alterar(armada: bytes, predicado, desde_el_final: int = 3) -> bytes:
    """El mismo archivo con un bit cambiado en el último paquete de firma que cumple `predicado(firma)`: cerca del final, en el valor de la firma."""
    binario = openpgp.desarmar(armada)
    elegido = None
    for tipo, cuerpo in openpgp.paquetes(binario):
        f = openpgp._firma_segura(cuerpo) if tipo == 2 else None
        if f and predicado(f):
            elegido = cuerpo
    assert elegido is not None, "no hay ninguna firma así"
    pos = binario.index(elegido) + len(elegido) - desde_el_final
    return _armar_clave(binario[:pos] + bytes([binario[pos] ^ 0x01]) + binario[pos + 1:])


class ArchivoRealTests(unittest.TestCase):
    def setUp(self):
        with open(REAL, "rb") as f:
            self.real = f.read()

    def test_las_dos_claves_reales(self):
        ks = openpgp.claves(self.real)
        self.assertEqual({k["huella"].hex().upper(): (k["caduca"], k["revocada"]) for k in ks},
                         {"E46805D3F897C5C5F09D4CD879D4AF9784AD0C94": (1889276527, False), "F25C02CD5C56C98D345D6BB9411C54B7B3EA279E": (1891095976, False)})

    def test_continuidad_con_si_mismo(self):
        self.assertEqual(openpgp.continuidad(self.real, self.real), (True, ""))

    def test_una_autofirma_alterada_de_la_real_deja_la_clave_fuera(self):
        # el bit cambiado cae en la autofirma del usuario: esa clave ya no tiene ningún usuario válido y no cuenta
        raro = _alterar(self.real, lambda f: f["tipo"] == 0x13)
        self.assertLess(len(openpgp.claves(raro)), 2)

    def test_los_vectores_de_firma_siguen_verificando(self):
        self.assertEqual(openpgp.verificar(leer("SHA256SUMS"), leer("SHA256SUMS.asc"), leer("clave.asc")), (True, "firma verificada"))
        self.assertEqual(len(openpgp.claves(leer("clave.asc"))), 1)


class AutofirmasAMano(unittest.TestCase):
    """Claves armadas sin gpg: lo que gpg no firmaría."""

    def test_una_clave_sin_usuario_con_autofirma_no_cuenta(self):
        k = clave_a_mano(b"a" * 32)
        self.assertEqual(len(openpgp.claves(k["armada"])), 1)
        self.assertEqual(openpgp.claves(armar(_paquete(6, k["cuerpo"]))), [])                       # sin usuario
        self.assertEqual(openpgp.claves(armar(_paquete(6, k["cuerpo"]) + _paquete(13, k["uid"]))), [])      # usuario sin autofirma
        otra = clave_a_mano(b"b" * 32)
        ajena = k["paquetes"].replace(k["uid"], k["uid"][:-1] + b"X")                               # el usuario no es el que se firmó
        self.assertEqual(openpgp.claves(armar(ajena)), [])
        self.assertEqual(len(openpgp.claves(armar(otra["paquetes"]))), 1)

    def test_una_autofirma_con_subpaquete_critico_desconocido_se_ignora_sin_romper_el_archivo(self):
        k = clave_a_mano(b"a" * 32, extra=bytes([2, 0x80 | 99, 0]))
        self.assertEqual(openpgp.claves(k["armada"]), [])
        buena = clave_a_mano(b"b" * 32)
        self.assertEqual([c["huella"] for c in openpgp.claves(k["armada"] + buena["armada"])], [buena["huella"]])

    def test_la_autofirma_mas_reciente_valida_manda_y_una_mala_se_ignora(self):
        k = clave_a_mano(b"a" * 32, dura_clave=1000)
        prefijo = openpgp._dato_clave(k["cuerpo"]) + openpgp._dato_usuario(k["uid"])
        renovada = _firma_v4(k["semilla"], k["huella"], 0x13, prefijo, k["creada"] + 500, dura_clave=5000)
        self.assertEqual(openpgp.claves(k["armada"])[0]["caduca"], k["creada"] + 1000)
        self.assertEqual(openpgp.claves(k["armada"] + armar(renovada))[0]["caduca"], k["creada"] + 5000)
        # la misma autofirma con un bit cambiado: se ignora y queda la caducidad anterior
        alterada = bytearray(renovada); alterada[-3] ^= 1
        self.assertEqual(openpgp.claves(armar(k["paquetes"] + bytes(alterada)))[0]["caduca"], k["creada"] + 1000)
        # una autofirma anterior a la creación de la clave no vale
        antigua = _firma_v4(k["semilla"], k["huella"], 0x13, prefijo, k["creada"] - 5, dura_clave=9000)
        self.assertEqual(openpgp.claves(armar(k["paquetes"] + antigua))[0]["caduca"], k["creada"] + 1000)
        # una autofirma hecha por otra clave no cuenta
        intruso = clave_a_mano(b"x" * 32)
        ajena = _firma_v4(intruso["semilla"], intruso["huella"], 0x13, prefijo, k["creada"] + 600, dura_clave=9000)
        self.assertEqual(openpgp.claves(armar(k["paquetes"] + ajena))[0]["caduca"], k["creada"] + 1000)

    def test_la_revocacion_solo_vale_si_la_hizo_la_propia_clave(self):
        k, intruso = clave_a_mano(b"a" * 32), clave_a_mano(b"x" * 32)
        base = openpgp._dato_clave(k["cuerpo"])
        propia = _firma_v4(k["semilla"], k["huella"], 0x20, base, k["creada"] + 10)
        ajena = _firma_v4(intruso["semilla"], intruso["huella"], 0x20, base, k["creada"] + 10)
        # las firmas directas van justo después de la clave, antes de los usuarios
        con = lambda f: armar(_paquete(6, k["cuerpo"]) + f + k["paquetes"][len(_paquete(6, k["cuerpo"])):])
        self.assertTrue(openpgp.claves(con(propia))[0]["revocada"])
        self.assertFalse(openpgp.claves(con(ajena))[0]["revocada"])

    def test_subclaves_y_atributos_no_cuentan(self):
        k, sub = clave_a_mano(b"a" * 32), clave_a_mano(b"s" * 32)
        prefijo = openpgp._dato_clave(k["cuerpo"]) + openpgp._dato_usuario(k["uid"])
        # una subclave (con una «autofirma» válida a su nombre) y un atributo de usuario con una firma que alarga la caducidad: no se toman
        de_la_subclave = _firma_v4(sub["semilla"], sub["huella"], 0x13, openpgp._dato_clave(sub["cuerpo"]) + openpgp._dato_usuario(k["uid"]), k["creada"] + 5)
        de_atributo = _firma_v4(k["semilla"], k["huella"], 0x13, prefijo, k["creada"] + 9, dura_clave=9000)
        ks = openpgp.claves(armar(k["paquetes"] + _paquete(14, sub["cuerpo"]) + de_la_subclave + _paquete(17, b"\x01\x01\x00") + de_atributo))
        self.assertEqual([c["huella"] for c in ks], [k["huella"]])
        self.assertEqual(ks[0]["caduca"], 0)
        # una subclave sola no es una clave de publicación
        self.assertEqual(openpgp.claves(armar(_paquete(6, k["cuerpo"]) + _paquete(14, sub["cuerpo"]) + de_la_subclave)), [])

    def test_certificacion_con_subpaquete_critico_desconocido_no_vale(self):
        vieja, nueva = clave_a_mano(b"v" * 32), clave_a_mano(b"n" * 32, "n@example.cl")
        prefijo = openpgp._dato_clave(nueva["cuerpo"]) + openpgp._dato_usuario(nueva["uid"])
        buena = _firma_v4(vieja["semilla"], vieja["huella"], 0x13, prefijo, vieja["creada"] + 50)
        mala = _firma_v4(vieja["semilla"], vieja["huella"], 0x13, prefijo, vieja["creada"] + 50, extra=bytes([2, 0x80 | 99, 0]))
        ahora = vieja["creada"] + 1000
        self.assertTrue(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + buena), ahora)[0])
        self.assertFalse(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + mala), ahora)[0])
        # fechas: no puede ser anterior a la creación de ninguna de las dos claves, ni posterior a «ahora», ni estar caducada
        for cuando in (vieja["creada"] - 1, nueva["creada"] - 1):
            f = _firma_v4(vieja["semilla"], vieja["huella"], 0x13, prefijo, cuando)
            self.assertFalse(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + f), ahora)[0], cuando)
        self.assertFalse(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + buena), vieja["creada"] + 40)[0])
        caducada = _firma_v4(vieja["semilla"], vieja["huella"], 0x13, prefijo, vieja["creada"] + 50, dura=100)
        self.assertTrue(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + caducada), vieja["creada"] + 100)[0])
        self.assertFalse(openpgp.continuidad(vieja["armada"], armar(nueva["paquetes"] + caducada), vieja["creada"] + 200)[0])

    def test_archivos_danados(self):
        k = clave_a_mano(b"a" * 32)
        for malo in (b"", b"basura", armar(b"\x00" * 30)):
            self.assertFalse(openpgp.continuidad(malo, k["armada"])[0])
            ok, motivo = openpgp.continuidad(k["armada"], malo)
            self.assertFalse(ok); self.assertTrue(motivo)


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class ConGpgTests(unittest.TestCase):
    """Claves hechas por gpg. Todo en carpetas temporales: nunca se toca el llavero del usuario."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.casas = []

    def casa(self, nombre="casa"):
        h = os.path.join(self.d, nombre + str(len(self.casas)))
        os.makedirs(h); os.chmod(h, 0o700)
        self.casas.append(h)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", h, "--kill", "all"], capture_output=True)
        return h

    def g(self, h, *a, hora=None, data=None):
        extra = ["--faked-system-time", hora + "!"] if hora else []
        return gpg(h, *extra, *SIN_SELLO, *a, data=data).stdout

    def nueva(self, h, correo, hora=None, dura="1d"):
        self.g(h, "--quick-generate-key", f"Prueba <{correo}>", "ed25519", "sign", dura, hora=hora)
        return [ln.split(":")[9] for ln in self.g(h, "--list-keys", "--with-colons", correo).decode().splitlines() if ln.startswith("fpr:")][0]

    def exportar(self, h, *fprs):
        return self.g(h, "--armor", "--export", *fprs)

    def certificar(self, h, certificador, objetivo, hora=None):
        self.g(h, "--local-user", certificador, "--quick-sign-key", objetivo, hora=hora)

    def revocar(self, h, fpr):
        with open(os.path.join(h, "openpgp-revocs.d", fpr + ".rev"), encoding="utf-8", errors="replace") as f:
            cert = f.read().replace(":-----BEGIN", "-----BEGIN")
        self.g(h, "--import", data=cert[cert.index("-----BEGIN"):].encode())

    def veredicto_gpg(self, instalado, nuevo, fpr_nueva, certificador, conocidas=b""):
        """¿gpg da por buena la certificación de `certificador` sobre `fpr_nueva`? (True, False, o None si no hay ninguna)"""
        h = self.casa("juez")
        subprocess.run(["gpg", "--batch", "--no-tty", "--homedir", h, "--import"], input=instalado + nuevo + conocidas, capture_output=True, check=False)   # puede rechazar algo
        buenas = []
        for ln in self.g(h, "--with-colons", "--check-sigs", fpr_nueva).decode().splitlines():
            c = ln.split(":")
            if c[0] == "sig" and len(c) > 12 and c[12] == certificador:
                buenas.append(c[1])
        return None if not buenas else all(b == "!" for b in buenas)

    # ---- renovación
    def test_una_clave_renovada_vale_despues_de_su_fecha_original(self):
        h = self.casa()
        fpr = self.nueva(h, "autor@example.cl", hora="20200101T000000", dura="30d")
        antes = self.exportar(h, fpr)
        self.g(h, "--quick-set-expire", fpr, "10y")
        despues = self.exportar(h, fpr)
        k0, k1 = openpgp.claves(antes)[0], openpgp.claves(despues)[0]
        self.assertTrue(k0["caduca"] < 1_600_000_000)                                  # caducó en 2020
        self.assertGreater(k1["caduca"], 1_900_000_000)                                # renovada: la autofirma nueva manda
        self.assertEqual(openpgp.continuidad(antes, despues), (True, ""))
        self.assertFalse(openpgp.continuidad(despues, antes)[0])                       # volver a la caducada deja sin clave vigente

    def test_la_autofirma_alargada_pero_alterada_se_ignora(self):
        h = self.casa()
        fpr = self.nueva(h, "autor@example.cl", hora="20200101T000000", dura="30d")
        antes = self.exportar(h, fpr)
        self.g(h, "--quick-set-expire", fpr, "10y")
        despues = self.exportar(h, fpr)
        nueva_fecha = max(openpgp._fecha_de(f, 2) for g in openpgp._agrupar(despues) for u in g["usuarios"] for f in u["firmas"])
        alterada = _alterar(despues, lambda f: f["tipo"] != 0x18 and openpgp._fecha_de(f, 2) == nueva_fecha and openpgp._fecha_de(f, 9) > 10 ** 8)
        k = openpgp.claves(antes + alterada)                                            # la misma clave dos veces: se juntan sus firmas
        self.assertEqual(len(k), 1)
        self.assertLess(k[0]["caduca"], 1_600_000_000)                                  # sigue valiendo la autofirma original, no la alargada

    # ---- certificaciones
    def preparar(self, hora=None, dura_vieja="1y"):
        h = self.casa()
        vieja = self.nueva(h, "vieja@example.cl", hora=hora, dura=dura_vieja)
        nueva = self.nueva(h, "nueva@example.cl", hora=hora, dura="2y")
        return h, vieja, nueva

    def test_clave_nueva_certificada_por_la_instalada_vale_y_gpg_coincide(self):
        h, vieja, nueva = self.preparar()
        instalado, sin_certificar = self.exportar(h, vieja), self.exportar(h, nueva)
        self.certificar(h, vieja, nueva)
        nuevo = self.exportar(h, vieja, nueva)
        self.assertEqual(openpgp.continuidad(instalado, nuevo), (True, ""))
        self.assertTrue(self.veredicto_gpg(instalado, nuevo, nueva, vieja))
        ok, motivo = openpgp.continuidad(instalado, instalado + sin_certificar)
        self.assertFalse(ok); self.assertIn(nueva, motivo); self.assertIn("no viene certificada", motivo)
        self.assertIsNone(self.veredicto_gpg(instalado, instalado + sin_certificar, nueva, vieja))        # gpg tampoco ve ninguna certificación

    def test_certificada_por_una_clave_ajena_no_vale(self):
        h, vieja, nueva = self.preparar()
        instalado = self.exportar(h, vieja)
        ajeno = self.casa("ajeno")
        intruso = self.nueva(ajeno, "intruso@example.cl")
        self.g(ajeno, "--import", data=self.exportar(h, nueva))
        self.certificar(ajeno, intruso, nueva)
        nuevo = self.exportar(ajeno, nueva) + self.exportar(h, vieja)
        self.assertFalse(openpgp.continuidad(instalado, nuevo)[0])
        self.assertTrue(self.veredicto_gpg(instalado, nuevo, nueva, intruso, self.exportar(ajeno, intruso)))                    # gpg ve una buena certificación, pero de alguien que no es de confianza
        self.assertTrue(openpgp.continuidad(instalado + self.exportar(ajeno, intruso), nuevo)[0])  # si el equipo conociera a esa clave, sí valdría

    def test_certificacion_alterada_no_vale_y_gpg_coincide(self):
        h, vieja, nueva = self.preparar()
        instalado = self.exportar(h, vieja)
        self.certificar(h, vieja, nueva)
        nuevo = self.exportar(h, nueva)
        malo = _alterar(nuevo, lambda f: f["tipo"] == 0x10 and openpgp._es_de(f["emisor"], bytes.fromhex(vieja)))
        self.assertFalse(openpgp.continuidad(instalado, malo)[0])
        self.assertIs(self.veredicto_gpg(instalado, malo, nueva, vieja), False)

    def test_certificacion_anulada_por_el_mismo_certificador_no_vale_y_gpg_coincide(self):
        h, vieja, nueva = self.preparar()
        instalado = self.exportar(h, vieja)
        self.certificar(h, vieja, nueva)
        self.assertTrue(openpgp.continuidad(instalado, self.exportar(h, nueva))[0])
        self.g(h, "--local-user", vieja, "--quick-revoke-sig", nueva, vieja)
        anulada = self.exportar(h, nueva)
        self.assertFalse(openpgp.continuidad(instalado, anulada)[0])
        self.assertIs(self.veredicto_gpg(instalado, anulada, nueva, vieja), True)          # la 0x10 sigue siendo una firma buena; gpg además muestra la «rev»

    def test_instalada_revocada_no_certifica(self):
        h, vieja, nueva = self.preparar()
        self.certificar(h, vieja, nueva)
        nuevo = self.exportar(h, nueva)
        self.revocar(h, vieja)
        instalado = self.exportar(h, vieja)
        self.assertTrue(openpgp.claves(instalado)[0]["revocada"])
        ok, motivo = openpgp.continuidad(instalado, nuevo)
        self.assertFalse(ok); self.assertIn("no viene certificada", motivo)

    def test_instalada_caducada_no_certifica_pero_si_lo_estaba_entonces(self):
        h, vieja, nueva = self.preparar(hora="20200101T000000", dura_vieja="1d")
        instalado = self.exportar(h, vieja)
        self.certificar(h, vieja, nueva, hora="20200101T120000")
        nuevo = self.exportar(h, nueva)
        self.assertFalse(openpgp.continuidad(instalado, nuevo)[0])                          # hoy la instalada está caducada
        self.assertTrue(openpgp.continuidad(instalado, nuevo, ahora=1577880000 + 3600)[0])  # el 2020-01-01 a las 13:00 estaba vigente
        self.assertFalse(openpgp.continuidad(instalado, nuevo, ahora=1577880000 - 3600 * 5)[0])    # la certificación aún no existía

    def test_nuevo_sin_claves_vigentes_no_vale(self):
        h, vieja, nueva = self.preparar(hora="20200101T000000", dura_vieja="1d")
        caducada = self.exportar(h, vieja)
        ok, motivo = openpgp.continuidad(caducada, caducada)
        self.assertFalse(ok); self.assertIn("ninguna clave de firma vigente", motivo)
        self.assertTrue(openpgp.continuidad(caducada, caducada, ahora=1577840000)[0])

    def test_la_rotacion_completa_con_claves_de_prueba(self):
        """La rotación: el archivo nuevo trae la clave instalada y otra más certificada por ella."""
        h, vieja, nueva = self.preparar()
        base = self.exportar(h, vieja)
        self.certificar(h, vieja, nueva)
        con_las_dos = base + self.exportar(h, nueva)
        self.assertEqual(openpgp.continuidad(base, con_las_dos), (True, ""))
        self.assertEqual(openpgp.continuidad(con_las_dos, base), (True, ""))                  # quitar la clave nueva también vale
        self.assertEqual(openpgp.continuidad(base, base), (True, ""))


if __name__ == "__main__":
    unittest.main()
