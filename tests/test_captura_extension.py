"""La captura sigue la cadena de cabeceras de extensión de IPv6, los fragmentos de IPv4 y IPv6 cuentan y los escaneos repartidos en una /64 se suman."""
from __future__ import annotations

import socket
import struct
import unittest

from helpers import Env
from unittest import mock

from sentinel import intel as intel_mod, packets


def v6(src="2001:db8:1:2::9", dst="2001:db8:ffff::5", cadena=(), nxt=6, flags=0x02, dport=22):
    """Trama Ethernet + IPv6 con cabeceras de extensión [(tipo, bytes)] y TCP/UDP/ICMPv6 al final."""
    if nxt == 6:
        l4 = struct.pack(">HHIIBBHHH", 40000, dport, 0, 0, 5 << 4, flags, 1000, 0, 0)
    elif nxt == 17:
        l4 = struct.pack(">HHHH", 40000, dport, 8, 0)
    else:
        l4 = struct.pack(">BBHI", 128, 0, 0, 0)
    cuerpo, siguiente = l4, nxt
    for tipo, datos in reversed(cadena):
        cuerpo = bytes([siguiente]) + datos + cuerpo
        siguiente = tipo
    eth = b"\xaa" * 6 + b"\xbb" * 6 + b"\x86\xdd"
    ip = struct.pack(">IHBB", 6 << 28, len(cuerpo), siguiente, 64) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
    return eth + ip + cuerpo


def ext8(largo_unidades=0):
    """Cuerpo de una cabecera de extensión de 8*(n+1) bytes, sin el primer byte (el «siguiente»)."""
    return bytes([largo_unidades]) + b"\x00" * (6 + 8 * largo_unidades)


class ExtensionIPv6Tests(unittest.TestCase):
    def test_sin_extension(self):
        p = packets.parse_frame(v6())
        self.assertEqual((p["proto"], p["dport"], p["flags"]), ("tcp", 22, "SYN"))

    def test_cabeceras_de_extension_hasta_el_transporte(self):
        for cadena in ([(0, ext8())], [(60, ext8(2))], [(0, ext8()), (43, ext8(1)), (60, ext8())]):
            p = packets.parse_frame(v6(cadena=cadena))
            self.assertEqual((p["proto"], p["dport"], p["flags"]), ("tcp", 22, "SYN"), cadena)
        self.assertEqual(packets.parse_frame(v6(cadena=[(0, ext8())], nxt=17, dport=53))["proto"], "udp")
        self.assertEqual(packets.parse_frame(v6(cadena=[(60, ext8())], nxt=58))["flags"], "ECHO")

    def test_cabecera_de_autenticacion_otro_calculo_de_largo(self):
        ah = bytes([4]) + b"\x00" * 22
        p = packets.parse_frame(v6(cadena=[(51, ah)]))
        self.assertEqual((p["proto"], p["dport"]), ("tcp", 22))

    def test_tope_de_pasos(self):
        self.assertIsNone(packets.parse_frame(v6(cadena=[(0, ext8())] * (packets.PASOS_EXTENSION + 3))))
        self.assertIsNotNone(packets.parse_frame(v6(cadena=[(0, ext8())] * (packets.PASOS_EXTENSION - 1))))

    def test_cadena_cortada_no_revienta(self):
        self.assertIsNone(packets.parse_frame(v6(cadena=[(0, ext8())])[:14 + 40 + 3]))


def v4_frag(src="203.0.113.9", dst="10.0.0.5", desplazamiento=0, mf=True, carga=b"", proto=6):
    """Trama Ethernet + IPv4 que es un fragmento (desplazamiento en bloques de 8 bytes)."""
    eth = b"\xaa" * 6 + b"\xbb" * 6 + b"\x08\x00"
    campo = desplazamiento | (0x2000 if mf else 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(carga), 7, campo, 64, proto, 0, bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return eth + ip + carga


class FragmentosTests(unittest.TestCase):
    def test_primer_fragmento_con_la_cabecera_tcp_cortada_trae_los_puertos(self):
        p = packets.parse_frame(v4_frag(carga=struct.pack(">HH", 40000, 443) + b"\x00" * 4))     # nmap -f: 8 bytes de TCP, sin banderas
        self.assertEqual((p["proto"], p["dport"], p["flags"]), ("tcp", 443, "FRAG-PEQ"))
        self.assertEqual(packets.interesting(p), "fragmento")

    def test_fragmentos_siguientes_no_traen_transporte_pero_cuentan(self):
        p = packets.parse_frame(v4_frag(desplazamiento=1, carga=b"\x00" * 8))
        self.assertEqual((p["proto"], p["flags"]), ("frag", "FRAG-PEQ"))
        self.assertEqual(packets.interesting(p), "fragmento")

    def test_fragmentos_normales_de_respuestas_grandes_no_cuentan(self):
        grande = packets.parse_frame(v4_frag(desplazamiento=185, carga=b"\x00" * 200))           # no es el último, pero es grande
        ultimo = packets.parse_frame(v4_frag(desplazamiento=185, mf=False, carga=b"\x00" * 10))  # el último siempre puede ser corto
        for p in (grande, ultimo):
            self.assertIsNotNone(p); self.assertIsNone(packets.interesting(p))

    def test_fragmento_ipv6_con_cabecera_de_fragmento(self):
        def frag6(offset, mf):
            fh = struct.pack(">BHI", 0, (offset << 3) | (1 if mf else 0), 99)       # cabecera de fragmento sin el byte «siguiente»
            return v6(cadena=[(44, fh)])
        primero = packets.parse_frame(frag6(0, True))
        self.assertEqual((primero["proto"], primero["dport"], primero["flags"]), ("tcp", 22, "FRAG-PEQ"))
        otro = packets.parse_frame(frag6(1, True))
        self.assertEqual((otro["proto"], otro["flags"]), ("frag", "FRAG-PEQ"))

    def test_muchos_fragmentos_diminutos_son_evasion(self):
        e = Env()
        try:
            det = packets.Detector(e.cfg)
            visto = []
            for i in range(25):
                p = packets.parse_frame(v4_frag(desplazamiento=i + 1, carga=b"\x00" * 8))
                visto += det.feed(p["src"], packets.interesting(p), p, 1000.0 + i)
            self.assertEqual([f["kind"] for f in visto], ["fragmentacion"])
        finally:
            e.close()

    def test_fragmentos_con_puertos_suman_al_escaneo_de_su_origen(self):
        e = Env()
        try:
            det = packets.Detector(e.cfg)
            visto = []
            for i in range(16):
                p = packets.parse_frame(v4_frag(carga=struct.pack(">HH", 40000, 1000 + i) + b"\x00" * 4))
                visto += det.feed(p["src"], packets.interesting(p), p, 1000.0 + i)
            self.assertIn("escaneo_syn", [f["kind"] for f in visto])
        finally:
            e.close()

    def test_fragmento_dirigido_a_este_equipo_pasa_por_handle(self):
        e = Env()
        try:
            it = intel_mod.Intel(e.cfg); it.geo.mode = "off"
            w = packets.PacketWatcher(e.cfg, e.alerter, e.allow, mock.Mock(), it)
            w.local = {"10.0.0.5"}
            hallazgos = []
            for i in range(25):
                hallazgos += w.handle(packets.parse_frame(v4_frag(desplazamiento=i + 1, carga=b"\x00" * 8)), 2000.0 + i)
            self.assertEqual([f["kind"] for f in hallazgos], ["fragmentacion"])
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
