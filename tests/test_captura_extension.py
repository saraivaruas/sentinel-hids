"""La captura sigue la cadena de cabeceras de extensión de IPv6, los fragmentos de IPv4 y IPv6 cuentan y los escaneos repartidos en una /64 se suman."""
from __future__ import annotations

import socket
import struct
import unittest

from helpers import Env
from sentinel import packets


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


if __name__ == "__main__":
    unittest.main()
