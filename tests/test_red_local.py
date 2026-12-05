"""Lo que viene de la red local (redes protegidas) también se analiza y se avisa; lo único que cambia es que no se bloquea."""
from __future__ import annotations

import time
import unittest
import unittest.mock as mock

from helpers import Env, core
from sentinel import intel as intel_mod, packets
from test_intel import frame


class CapturaRedLocalTests(unittest.TestCase):
    def _watcher(self):
        e = Env()
        it = intel_mod.Intel(e.cfg); it.geo.mode = "off"
        banner = mock.Mock()
        w = packets.PacketWatcher(e.cfg, core.Alerter(e.cfg, quiet=True), e.allow, banner, it); w.local = {"10.0.0.5"}
        return e, w, banner

    def _escaneo(self, w, src, dst="10.0.0.5"):
        t = time.time(); found = []
        for port in range(1, 25):
            found += w.handle(packets.parse_frame(frame(src=src, dst=dst, dport=port)), t + port * 0.1)
        return found

    def test_escaneo_desde_la_red_local_avisa_y_dice_que_no_bloquea(self):
        e, w, banner = self._watcher()
        try:
            self.assertEqual([f["kind"] for f in self._escaneo(w, "192.168.1.50")], ["escaneo_syn"])
            ev = [x for x in e.events() if x["kind"] == "escaneo_syn"]
            self.assertEqual(len(ev), 1); self.assertIn("no se bloqueó", ev[0]["msg"]); self.assertEqual(ev[0]["sev"], "medium")   # la misma gravedad que desde una IP pública
        finally:
            e.close()

    def test_la_red_local_avisa_pero_no_genera_expediente(self):
        e, w, banner = self._watcher()
        try:
            self._escaneo(w, "192.168.1.50")
            self.assertIsNone(w.intel.store.get_ip("192.168.1.50")); self.assertNotIn("192.168.1.50", w.known)
        finally:
            e.close()

    def test_de_la_red_local_solo_cuenta_lo_dirigido_a_este_equipo(self):
        """Un contenedor o una máquina virtual que se conecta hacia fuera pasa por las interfaces de este equipo, pero no lo ataca;
        tampoco la difusión a toda la subred (x.x.x.255). Lo que va a una dirección propia sí cuenta."""
        e, w, banner = self._watcher()
        try:
            self.assertEqual(self._escaneo(w, "172.17.0.2", dst="93.184.216.34"), [])          # salida de un contenedor
            self.assertEqual(self._escaneo(w, "192.168.1.50", dst="192.168.1.255"), [])        # difusión a la subred
            self.assertEqual([f["kind"] for f in self._escaneo(w, "172.17.0.3", dst="10.0.0.5")], ["escaneo_syn"])     # un contenedor contra este equipo
        finally:
            e.close()

    def test_sin_conocer_las_direcciones_propias_se_analiza_igual(self):
        e, w, banner = self._watcher()
        try:
            w.local = set()
            self.assertEqual([f["kind"] for f in self._escaneo(w, "192.168.1.50")], ["escaneo_syn"])
        finally:
            e.close()

    def test_escaneo_desde_ip_publica_sigue_bloqueando_sin_la_nota(self):
        e, w, banner = self._watcher()
        try:
            self.assertEqual([f["kind"] for f in self._escaneo(w, "203.0.113.9")], ["escaneo_syn"])
            self.assertTrue(banner.ban.called)
            self.assertNotIn("no se bloque", [x for x in e.events() if x["kind"] == "escaneo_syn"][0]["msg"])
        finally:
            e.close()

    def test_escaneo_desde_la_red_local_no_genera_bloqueo_real(self):
        e = Env()
        try:
            it = intel_mod.Intel(e.cfg); it.geo.mode = "off"
            w = packets.PacketWatcher(e.cfg, e.alerter, e.allow, e.banner, it); w.local = {"10.0.0.5"}
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(e.banner, "backend", return_value="iptables"), mock.patch.object(core, "run") as run:
                self._escaneo(w, "192.168.1.50")
            self.assertFalse(run.called); self.assertEqual(e.banner.bans, {})
        finally:
            e.close()

    def test_el_propio_equipo_y_la_difusion_no_se_analizan(self):
        e, w, banner = self._watcher()
        try:
            w.local = {"192.168.1.5"}
            self.assertEqual(self._escaneo(w, "192.168.1.5"), [])                                  # paquetes del propio equipo
            self.assertEqual(self._escaneo(w, "192.168.1.60", dst="224.0.0.251"), [])              # multidifusión (mDNS...)
            self.assertEqual(self._escaneo(w, "192.168.1.61", dst="255.255.255.255"), [])          # difusión
            self.assertEqual(w.stats["interesantes"], 0)
        finally:
            e.close()

    def test_uso_normal_de_la_red_local_no_dispara(self):
        """Un navegador o un cliente abre muchas conexiones a UN mismo servicio (puerto 443 o 22): no es un escaneo."""
        e, w, banner = self._watcher()
        try:
            t = time.time(); found = []
            for i in range(60):
                found += w.handle(packets.parse_frame(frame(src="192.168.1.50", dport=443, sport=40000 + i)), t + i * 0.1)
                found += w.handle(packets.parse_frame(frame(src="192.168.1.50", dport=22, sport=50000 + i)), t + i * 0.1)
            self.assertEqual(found, [])
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
