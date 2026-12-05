"""Endurecimiento guiado: plan (solo lectura), aplicar con copia y comprobación, revertir. Todo sobre una raíz temporal: nunca toca el sistema real."""
import argparse
import io
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import cli, endurecer as en, fim, pin


def setUpModule():
    p = mock.patch.object(en.plataforma, "ES_MAC", False); p.start(); unittest.addModuleCleanup(p.stop)      # las medidas son de Linux, también en la CI de Mac


class Base(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.raiz = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.llamadas = []
        self.fallar = {}

    def tearDown(self):
        self.e.close()

    def ejecutar(self, cmd, timeout=30):
        self.llamadas.append(cmd)
        return self.fallar.get(tuple(cmd), (0, ""))

    def ctx(self):
        return en.Contexto(self.raiz, self.ejecutar)

    def escribir(self, ruta, texto="x"):
        p = os.path.join(self.raiz, ruta.lstrip("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(texto)
        return p

    def sysctl(self, **valores):
        for k, v in valores.items():
            self.escribir("/proc/sys/" + k.replace("__", ".").replace(".", "/"), v + "\n")

    def leer(self, ruta):
        with open(os.path.join(self.raiz, ruta.lstrip("/"))) as f:
            return f.read()

    def estado(self, medida_id, perfil="estricto"):
        return {i.medida.id: i for i in en.plan(perfil, ctx=self.ctx())}[medida_id]


class PlanTests(Base):
    def test_sysctl_pendiente_aplicada_y_no_aplica(self):
        self.assertEqual(self.estado("kernel-proteccion").codigo, en.NO_APLICA)                    # este «kernel» no tiene esos parámetros
        self.sysctl(kernel__randomize_va_space="0", fs__suid_dumpable="2")
        i = self.estado("kernel-proteccion")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertIn("randomize_va_space=0", i.detalle)
        self.sysctl(kernel__randomize_va_space="2", fs__suid_dumpable="0")
        self.assertEqual(self.estado("kernel-proteccion").codigo, en.APLICADA)

    def test_valores_tolerados_no_se_marcan_como_pendientes(self):
        self.sysctl(kernel__kptr_restrict="1")                       # 1 también es aceptable: no se pide cambiarlo
        self.assertEqual(self.estado("kernel-proteccion").codigo, en.APLICADA)

    def test_el_filtro_de_ruta_inversa_estricto_vale_y_apagado_no(self):
        self.sysctl(net__ipv4__conf__all__rp_filter="1", net__ipv4__conf__default__rp_filter="1")       # 1 filtra más que el 2 recomendado
        self.assertEqual(self.estado("kernel-red").codigo, en.APLICADA)
        self.sysctl(net__ipv4__conf__all__rp_filter="0")
        i = self.estado("kernel-red")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertIn("rp_filter=0 (recomendado 2)", i.detalle); self.assertNotIn("default.rp_filter", i.detalle)

    def test_no_se_afloja_un_filtro_estricto_al_aplicar_lo_demas(self):
        self.sysctl(net__ipv4__tcp_syncookies="0", net__ipv4__conf__all__rp_filter="1", net__ipv4__conf__default__rp_filter="0")
        txt = self.estado("kernel-red").cambios[0].contenido
        self.assertIn("net.ipv4.conf.all.rp_filter = 1\n", txt); self.assertIn("net.ipv4.conf.default.rp_filter = 2\n", txt); self.assertIn("net.ipv4.tcp_syncookies = 1\n", txt)

    def test_los_perfiles_son_acumulativos(self):
        ids = lambda p: {i.medida.id for i in en.plan(p, ctx=self.ctx())}
        self.assertTrue(ids("basico") < ids("recomendado") < ids("estricto"))
        self.assertIn("kernel-red", ids("basico")); self.assertNotIn("sin-volcados", ids("basico")); self.assertIn("sin-volcados", ids("recomendado")); self.assertNotIn("ssh-solo-llaves", ids("recomendado"))
        with self.assertRaises(ValueError):
            en.plan("paranoico", ctx=self.ctx())

    def test_cada_medida_se_explica_en_lenguaje_claro(self):
        for m in en.MEDIDAS:
            self.assertTrue(m.titulo and m.que_hace and m.por_que, m.id); self.assertIn(m.riesgo, ("ninguno", "bajo", "medio")); self.assertIn(m.perfil, en.PERFILES)
        self.assertEqual(len({m.id for m in en.MEDIDAS}), len(en.MEDIDAS))

    def test_el_plan_no_cambia_nada(self):
        self.sysctl(kernel__randomize_va_space="0")
        antes = sorted(os.listdir(self.raiz)); en.plan("estricto", ctx=self.ctx())
        self.assertEqual(sorted(os.listdir(self.raiz)), antes); self.assertEqual(self.llamadas, [])


class AplicarTests(Base):
    def test_aplica_guarda_manifiesto_marca_el_cambio_como_propio_y_es_idempotente(self):
        self.sysctl(net__ipv4__tcp_syncookies="0", net__ipv4__conf__all__rp_filter="0")
        items = en.plan("basico", ["kernel-red"], ctx=self.ctx())
        r = en.aplicar(items, self.ctx())
        self.assertEqual(r["aplicadas"], ["kernel-red"]); self.assertTrue(os.path.isdir(r["carpeta"]))
        txt = self.leer("/etc/sysctl.d/99-sentinel-red.conf")
        self.assertIn("net.ipv4.tcp_syncookies = 1", txt); self.assertIn("rp_filter = 2", txt)
        self.assertNotIn("net.ipv6", txt)                                      # solo los parámetros que este kernel tiene
        self.assertIn(["sysctl", "--system"], self.llamadas)
        self.assertTrue(os.path.exists(os.path.join(r["carpeta"], "manifiesto.json")))
        marca = core.read_json(os.path.join(core.state_dir(), "self_changes.json"))
        self.assertIn("/etc/sysctl.d/99-sentinel-red.conf", marca["paths"])      # el vigilante de archivos no lo reportará como ataque
        self.sysctl(net__ipv4__tcp_syncookies="1", net__ipv4__conf__all__rp_filter="2")          # el kernel ya tiene los valores
        self.assertEqual(en.aplicar(en.plan("basico", ["kernel-red"], ctx=self.ctx()), self.ctx())["aplicadas"], [])

    def test_revertir_borra_lo_creado_y_restaura_lo_que_existia(self):
        self.sysctl(kernel__randomize_va_space="0")
        previo = self.escribir("/etc/modprobe.d/sentinel-endurecer.conf", "# configuración previa del usuario\n")
        items = en.plan("basico", ["kernel-proteccion", "modulos-raros"], ctx=self.ctx())
        r = en.aplicar(items, self.ctx())
        self.assertEqual(set(r["aplicadas"]), {"kernel-proteccion", "modulos-raros"})
        self.assertIn("install cramfs /bin/true", self.leer("/etc/modprobe.d/sentinel-endurecer.conf"))
        rv = en.revertir(ctx=self.ctx())
        self.assertEqual(set(rv["revertidas"]), {"kernel-proteccion", "modulos-raros"}); self.assertEqual(rv["error"], "")
        self.assertFalse(os.path.exists(os.path.join(self.raiz, "etc/sysctl.d/99-sentinel-kernel.conf")))          # no existía: se borra
        self.assertEqual(self.leer("/etc/modprobe.d/sentinel-endurecer.conf"), "# configuración previa del usuario\n")   # existía: se restaura
        self.assertEqual(en.historial(), [])                                       # la tanda ya no figura como aplicada
        self.assertEqual(en.revertir(ctx=self.ctx())["error"], "No hay nada que revertir.")

    def kernel(self, fijos=()):
        """Un kernel simulado: «sysctl --system» carga los archivos y «sysctl -w» cambia un valor, salvo los que no dejan bajarse."""
        def ejecutar(cmd, timeout=30):
            self.llamadas.append(cmd)
            pares = []
            if cmd == ["sysctl", "--system"]:
                carpeta = os.path.join(self.raiz, "etc/sysctl.d")
                for f in sorted(os.listdir(carpeta)) if os.path.isdir(carpeta) else []:
                    pares += [ln.split("=") for ln in self.leer("/etc/sysctl.d/" + f).splitlines() if "=" in ln and not ln.startswith("#")]
            elif cmd[:2] == ["sysctl", "-w"] and cmd[2].split("=")[0] not in fijos:
                pares = [cmd[2].split("=")]
            for k, v in pares:
                self.escribir("/proc/sys/" + k.strip().replace(".", "/"), v.strip() + "\n")
            return self.fallar.get(tuple(cmd), (0, ""))
        return en.Contexto(self.raiz, ejecutar)

    def test_revertir_devuelve_los_valores_cargados_y_dice_lo_que_no_pudo(self):
        for fijos, quedan in (((), []), (("kernel.dmesg_restrict",), ["kernel.dmesg_restrict"])):
            self.sysctl(kernel__randomize_va_space="0", kernel__dmesg_restrict="0")
            ctx = self.kernel(fijos)
            en.aplicar(en.plan("basico", ["kernel-proteccion"], ctx=ctx), ctx)
            self.assertEqual(ctx.sysctl("kernel.dmesg_restrict"), "1")
            r = en.revertir(ctx=ctx)
            self.assertEqual(ctx.sysctl("kernel.randomize_va_space"), "0"); self.assertEqual(r["hasta_reiniciar"], quedan)

    def test_ssh_se_recarga_con_el_nombre_de_cada_distribucion(self):
        self.assertEqual(en._ssh_recargar(self.ctx())[0][2], "ssh")
        self.escribir("/usr/lib/systemd/system/sshd.service")
        self.assertEqual(en._ssh_recargar(self.ctx())[0][2], "sshd")
        self.escribir("/lib/systemd/system/ssh.service")
        self.assertEqual(en._ssh_recargar(self.ctx())[0][2], "ssh")

    def test_las_medidas_bloqueadas_no_se_aplican_y_se_explican(self):
        items = en.plan("recomendado", ["actualizaciones-auto"], ctx=self.ctx())
        self.assertEqual(items[0].codigo, en.BLOQUEADA); self.assertIn("unattended-upgrades", items[0].detalle)
        r = en.aplicar(items, self.ctx())
        self.assertEqual(r["aplicadas"], []); self.assertEqual(r["omitidas"][0][0], "actualizaciones-auto"); self.assertEqual(r["carpeta"], "")
        self.assertFalse(os.path.exists(os.path.join(self.raiz, "etc/apt")))

    def test_auto_actualizaciones_se_aplican_si_el_paquete_esta(self):
        self.escribir("/usr/bin/unattended-upgrade")
        r = en.aplicar(en.plan("recomendado", ["actualizaciones-auto"], ctx=self.ctx()), self.ctx())
        self.assertEqual(r["aplicadas"], ["actualizaciones-auto"]); self.assertIn('Unattended-Upgrade "1"', self.leer("/etc/apt/apt.conf.d/52sentinel-autoupdates"))


class AnuladoTests(Base):
    """Escribir el archivo de Sentinel no sirve si otro, leído después, vuelve a cambiar el ajuste: hay que decir cuál."""

    def setUp(self):
        super().setUp()
        self.sysctl(net__ipv4__conf__all__accept_redirects="1")
        self.escribir("/etc/sysctl.conf", "# propio\nnet.ipv4.conf.all.accept_redirects = 1\n")

    def test_senala_el_archivo_que_se_lee_despues(self):
        self.assertIn("Lo anula /etc/sysctl.conf (línea 2)", self.estado("kernel-red").detalle)
        self.escribir("/etc/sysctl.conf", "# nada\n"); self.escribir("/etc/sysctl.d/99-zz.conf", "-net/ipv4/conf/all/accept_redirects=1\n")
        self.assertIn("Lo anula /etc/sysctl.d/99-zz.conf (línea 1)", self.estado("kernel-red").detalle)

    def test_no_acusa_a_un_archivo_que_el_de_sentinel_va_a_pisar(self):
        self.escribir("/etc/sysctl.conf", ""); self.escribir("/etc/sysctl.d/10-viejo.conf", "net.ipv4.conf.all.accept_redirects = 1\n")
        i = self.estado("kernel-red")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertNotIn("Lo anula", i.detalle)

    def test_no_acusa_si_el_ultimo_valor_leido_es_el_bueno(self):
        self.escribir("/etc/sysctl.d/99-zz.conf", "net.ipv4.conf.all.accept_redirects = 1\n"); self.escribir("/etc/sysctl.conf", "net.ipv4.conf.all.accept_redirects = 0\n")
        self.assertNotIn("Lo anula", self.estado("kernel-red").detalle)

    def test_aplicar_avisa_de_que_sigue_pendiente_y_se_puede_deshacer(self):
        al = mock.Mock()
        r = en.aplicar(en.plan("basico", ["kernel-red"], ctx=self.ctx()), self.ctx(), al)
        self.assertEqual(r["aplicadas"], ["kernel-red"]); self.assertEqual([x for x, _ in r["sin_efecto"]], ["kernel-red"])
        self.assertIn("Lo anula /etc/sysctl.conf", r["sin_efecto"][0][1])
        self.assertEqual(al.emit.call_args[0][2], "sin_efecto"); self.assertEqual(len(en.historial()), 1)

    def test_si_quedo_bien_no_hay_aviso(self):
        def ejecutar(cmd, timeout=30):
            self.sysctl(net__ipv4__conf__all__accept_redirects="0")              # como si `sysctl --system` hubiera funcionado
            return 0, ""
        ctx = en.Contexto(self.raiz, ejecutar)
        self.assertEqual(en.aplicar(en.plan("basico", ["kernel-red"], ctx=ctx), ctx)["sin_efecto"], [])


class UfwTests(Base):
    """ufw aplica su propio archivo de parámetros al arrancar y al recargar: si contradice la medida, hay que ajustarlo o volverá a quedar pendiente."""

    RUTA = "/etc/ufw/sysctl.conf"
    ORIGINAL = "# de ufw\nnet/ipv4/conf/all/accept_redirects=0\n# Don't log Martian Packets\nnet/ipv4/conf/all/log_martians=0\nnet/ipv4/conf/default/log_martians=0\n"

    def setUp(self):
        super().setUp()
        self.sysctl(net__ipv4__conf__all__log_martians="0", net__ipv4__conf__all__accept_redirects="0")
        self.escribir("/etc/ufw/ufw.conf", "ENABLED=yes\n")
        self.escribir("/etc/default/ufw", "IPT_SYSCTL=/etc/ufw/sysctl.conf\n")
        self.escribir(self.RUTA, self.ORIGINAL)

    def arrancar(self):
        """`sysctl --system` y después ufw, que lee su archivo."""
        def ejecutar(cmd, timeout=30):
            self.sysctl(net__ipv4__conf__all__log_martians="1")
            return 0, ""
        return en.Contexto(self.raiz, ejecutar)

    def aplicar(self):
        ctx = self.arrancar()
        return en.aplicar(en.plan("basico", ["kernel-red"], ctx=ctx), ctx)

    def test_nombra_la_linea_de_ufw_y_solo_ajusta_esa(self):
        i = self.estado("kernel-red")
        self.assertIn("ufw lo cambia al arrancar o recargar: /etc/ufw/sysctl.conf (línea 4: net.ipv4.conf.all.log_martians)", i.detalle)
        self.assertEqual([c.ruta for c in i.cambios], ["/etc/sysctl.d/99-sentinel-red.conf", self.RUTA])
        self.assertEqual(i.cambios[1].contenido, self.ORIGINAL.replace("net/ipv4/conf/all/log_martians=0\n",
                         "# Sentinel · endurecimiento: antes «net/ipv4/conf/all/log_martians=0»\nnet/ipv4/conf/all/log_martians=1\n"))
        self.assertEqual(self.leer(self.RUTA), self.ORIGINAL)                                  # el plan no cambia nada

    def test_aunque_ahora_este_bien_queda_pendiente_si_ufw_lo_va_a_deshacer(self):
        self.sysctl(net__ipv4__conf__all__log_martians="1")
        i = self.estado("kernel-red")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertIn("ahora está bien, pero no se mantendrá", i.detalle)

    def test_aplicar_dos_veces_deja_lo_mismo(self):
        r = self.aplicar()
        self.assertEqual(r["aplicadas"], ["kernel-red"]); self.assertEqual(r["sin_efecto"], [])
        primero = self.leer(self.RUTA)
        self.assertIn(self.RUTA, core.read_json(os.path.join(core.state_dir(), "self_changes.json"))["paths"])
        self.assertEqual(self.estado("kernel-red").codigo, en.APLICADA)
        self.assertEqual(self.aplicar()["aplicadas"], []); self.assertEqual(self.leer(self.RUTA), primero)
        self.sysctl(net__ipv4__conf__all__log_martians="0")                                    # otro lo cambia en caliente: se vuelve a aplicar
        self.assertEqual(self.aplicar()["aplicadas"], ["kernel-red"]); self.assertEqual(self.leer(self.RUTA), primero)

    def test_revertir_repone_el_archivo_de_ufw(self):
        self.aplicar()
        self.assertEqual(en.revertir(ctx=self.ctx())["revertidas"], ["kernel-red"])
        self.assertEqual(self.leer(self.RUTA), self.ORIGINAL)

    def test_revertir_conserva_lo_que_se_cambio_despues_en_el_archivo(self):
        self.aplicar()
        self.escribir(self.RUTA, self.leer(self.RUTA) + "net/ipv4/ip_forward=1\n")
        en.revertir(ctx=self.ctx())
        self.assertEqual(self.leer(self.RUTA), self.ORIGINAL + "net/ipv4/ip_forward=1\n")

    def test_dos_medidas_de_la_misma_tanda_conservan_los_ajustes_de_ambas(self):
        self.sysctl(kernel__kptr_restrict="0")
        original = self.ORIGINAL + "kernel/kptr_restrict=0\n"
        self.escribir(self.RUTA, original)
        ctx = self.arrancar()
        r = en.aplicar(en.plan("basico", ["kernel-red", "kernel-proteccion"], ctx=ctx), ctx)
        self.assertEqual(r["aplicadas"], ["kernel-red", "kernel-proteccion"])
        texto = self.leer(self.RUTA)
        self.assertIn("\nnet/ipv4/conf/all/log_martians=1\n", texto); self.assertIn("\nkernel/kptr_restrict=2\n", texto)
        en.revertir(ctx=self.ctx())
        self.assertEqual(self.leer(self.RUTA), original)

    def test_con_ufw_apagado_no_se_mira_ni_se_toca(self):
        self.escribir("/etc/ufw/ufw.conf", "ENABLED=no\n")
        i = self.estado("kernel-red")
        self.assertNotIn("ufw", i.detalle); self.assertEqual([c.ruta for c in i.cambios], ["/etc/sysctl.d/99-sentinel-red.conf"])

    def test_el_filtro_estricto_se_respeta_tambien_en_ufw(self):
        self.sysctl(net__ipv4__conf__all__log_martians="1", net__ipv4__conf__all__rp_filter="1")
        self.escribir(self.RUTA, "net/ipv4/conf/all/rp_filter=1\n")
        self.assertEqual(self.estado("kernel-red").codigo, en.APLICADA)
        self.escribir(self.RUTA, "net/ipv4/conf/all/rp_filter=0\n")
        self.assertIn("net/ipv4/conf/all/rp_filter=1\n", self.estado("kernel-red").cambios[1].contenido)

    def test_manda_la_ultima_linea_de_cada_parametro(self):
        self.sysctl(net__ipv4__conf__all__log_martians="1")
        self.escribir(self.RUTA, "net/ipv4/conf/all/log_martians=0\nnet/ipv4/conf/all/log_martians=1\n")
        self.assertEqual(self.estado("kernel-red").codigo, en.APLICADA)

    def test_otro_archivo_elegido_en_ufw_se_nombra_pero_no_se_edita(self):
        self.escribir("/etc/default/ufw", 'IPT_SYSCTL="/etc/mi-red.conf"\n'); self.escribir("/etc/mi-red.conf", "net/ipv4/conf/all/log_martians=0\n")
        i = self.estado("kernel-red")
        self.assertIn("/etc/mi-red.conf (línea 1", i.detalle); self.assertIn("Sentinel no edita ese archivo", i.detalle)
        self.assertEqual([c.ruta for c in i.cambios], ["/etc/sysctl.d/99-sentinel-red.conf"])


class SshTests(Base):
    def test_sin_servidor_ssh_no_aplica_aunque_quede_un_sshd_config_suelto(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\n")                  # sobró de un sshd desinstalado
        self.assertEqual(self.estado("ssh-basico").codigo, en.NO_APLICA); self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.NO_APLICA)

    def servidor(self):
        self.escribir("/etc/ssh/sshd_config", "# vacío\n"); self.escribir("/usr/sbin/sshd")

    def test_nunca_desactiva_las_contrasenas_si_nadie_tiene_llave(self):
        self.servidor()
        i = self.estado("ssh-solo-llaves")
        self.assertEqual(i.codigo, en.BLOQUEADA); self.assertIn("te quedarías sin poder entrar", i.detalle)
        self.assertEqual(en.aplicar([i], self.ctx())["aplicadas"], []); self.assertFalse(os.path.exists(os.path.join(self.raiz, "etc/ssh/sshd_config.d")))

    def test_con_una_llave_autorizada_si_se_aplica(self):
        self.servidor(); self.escribir("/home/ana/.ssh/authorized_keys", "ssh-ed25519 " + "A" * 60 + " ana@pc\n")
        i = self.estado("ssh-solo-llaves"); self.assertEqual(i.codigo, en.PENDIENTE)
        r = en.aplicar([i], self.ctx())
        self.assertEqual(r["aplicadas"], ["ssh-solo-llaves"]); self.assertIn("PasswordAuthentication no", self.leer("/etc/ssh/sshd_config.d/91-sentinel-solo-llaves.conf"))
        self.assertIn(["sshd", "-t"], self.llamadas); self.assertIn(["systemctl", "reload", "ssh"], self.llamadas)

    def test_con_pam_y_teclado_interactivo_no_se_dice_que_ya_exige_llave(self):
        """«PasswordAuthentication no» no basta si PAM sigue aceptando la contraseña por teclado interactivo."""
        self.servidor(); self.escribir("/home/ana/.ssh/authorized_keys", "ssh-ed25519 " + "A" * 60 + " ana@pc\n")
        for conf, esperado in (("PasswordAuthentication no\nUsePAM yes\n", en.PENDIENTE),
                               ("PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication no\n", en.APLICADA),
                               ("PasswordAuthentication no\nUsePAM yes\nChallengeResponseAuthentication no\n", en.APLICADA),
                               ("PasswordAuthentication no\nUsePAM no\n", en.APLICADA),
                               ("PasswordAuthentication no\n", en.APLICADA)):           # en Linux UsePAM vale «no» si no está escrito
            self.escribir("/etc/ssh/sshd_config", conf)
            self.assertEqual(self.estado("ssh-solo-llaves").codigo, esperado, conf)

    def test_al_endurecer_tambien_se_apaga_el_teclado_interactivo_y_se_puede_revertir(self):
        self.servidor(); self.escribir("/etc/ssh/sshd_config", "UsePAM yes\nPasswordAuthentication yes\n"); self.escribir("/home/ana/.ssh/authorized_keys", "ssh-ed25519 " + "A" * 60 + " ana@pc\n")
        r = en.aplicar([self.estado("ssh-solo-llaves")], self.ctx())
        self.assertEqual(r["aplicadas"], ["ssh-solo-llaves"])
        txt = self.leer("/etc/ssh/sshd_config.d/91-sentinel-solo-llaves.conf")
        for linea in ("PasswordAuthentication no", "KbdInteractiveAuthentication no", "ChallengeResponseAuthentication no"):
            self.assertIn(linea, txt)
        self.assertIn(["sshd", "-t"], self.llamadas)
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\nPasswordAuthentication yes\n")          # con el Include, el archivo de Sentinel manda
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.APLICADA)
        self.assertEqual(en.revertir(ctx=self.ctx())["error"], "")
        self.assertFalse(os.path.exists(os.path.join(self.raiz, "etc/ssh/sshd_config.d/91-sentinel-solo-llaves.conf")))
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.PENDIENTE)

    def test_con_pam_sin_llave_no_se_ofrece_apagar_las_contrasenas(self):
        self.servidor(); self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nUsePAM yes\n")
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.BLOQUEADA)

    def test_en_mac_sin_nada_escrito_se_aceptan_contrasenas(self):
        self.servidor(); self.escribir("/home/ana/.ssh/authorized_keys", "ssh-ed25519 " + "A" * 60 + " ana@pc\n")
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\n")
        with mock.patch.object(en.plataforma, "ES_MAC", True):
            self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.PENDIENTE)          # UsePAM y teclado interactivo vienen encendidos

    LLAVE_BUENA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ" + "x" * 40 + " ana@pc\n"

    def test_un_authorized_keys_solo_con_comentarios_no_cuenta(self):
        self.servidor(); self.escribir("/home/ana/.ssh/authorized_keys", "# aqui irá la llave " + self.LLAVE_BUENA + "\n# otra nota bastante larga\n")
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.BLOQUEADA)
        self.escribir("/home/ana/.ssh/authorized_keys", 'restrict,from="10.0.0.1" ' + self.LLAVE_BUENA)
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.PENDIENTE)

    def cuentas(self, ana="!"):
        self.escribir("/etc/passwd", "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nana:x:1000:1000::/home/ana:/bin/bash\n")
        self.escribir("/etc/shadow", f"root:$6$abc$def:1::::::\nana:{ana}:1::::::\n")

    def test_no_prohibe_root_si_es_la_unica_forma_de_entrar(self):
        self.servidor(); self.cuentas(); self.escribir("/root/.ssh/authorized_keys", self.LLAVE_BUENA)
        i = self.estado("ssh-basico")
        self.assertEqual(i.codigo, en.BLOQUEADA); self.assertIn("solo se puede entrar por SSH como root", i.detalle)
        os.remove(os.path.join(self.raiz, "root/.ssh/authorized_keys")); self.escribir("/etc/ssh/sshd_config", "PermitRootLogin yes\n")
        self.assertEqual(self.estado("ssh-basico").codigo, en.BLOQUEADA)                       # root entra con contraseña y nadie más puede

    def test_si_otra_persona_puede_entrar_se_puede_prohibir_root(self):
        self.servidor(); self.cuentas(); self.escribir("/root/.ssh/authorized_keys", self.LLAVE_BUENA); self.escribir("/home/ana/.ssh/authorized_keys", self.LLAVE_BUENA)
        self.assertEqual(self.estado("ssh-basico").codigo, en.PENDIENTE)
        os.remove(os.path.join(self.raiz, "home/ana/.ssh/authorized_keys")); self.cuentas(ana="$6$abc$def")
        self.assertEqual(self.estado("ssh-basico").codigo, en.PENDIENTE)                       # ana entra con su contraseña
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\n")
        self.assertEqual(self.estado("ssh-basico").codigo, en.BLOQUEADA)                       # sin contraseñas ya no puede

    def test_las_listas_de_quien_puede_entrar_se_respetan(self):
        self.servidor(); self.cuentas(ana="$6$abc$def"); self.escribir("/root/.ssh/authorized_keys", self.LLAVE_BUENA); self.escribir("/home/ana/.ssh/authorized_keys", self.LLAVE_BUENA)
        self.escribir("/etc/group", "root:x:0:\nana:x:1000:\nssh:x:50:ana\n")
        for regla in ("AllowUsers root", "AllowUsers root@10.0.0.*", "DenyUsers an*", "AllowGroups root", "DenyGroups ssh", "DenyGroups ana"):
            self.escribir("/etc/ssh/sshd_config", regla + "\n")
            self.assertEqual(self.estado("ssh-basico").codigo, en.BLOQUEADA, regla)
        for regla in ("AllowUsers root\nAllowUsers ana", "AllowUsers root ana", "AllowGroups root ssh", "DenyUsers pepe"):
            self.escribir("/etc/ssh/sshd_config", regla + "\n")
            self.assertEqual(self.estado("ssh-basico").codigo, en.PENDIENTE, regla)
        self.escribir("/etc/ssh/sshd_config", "AllowUsers pepe\n")
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.BLOQUEADA)                       # las llaves son de cuentas que no pueden entrar

    def test_una_carpeta_sobrante_sin_cuenta_no_cuenta(self):
        self.servidor(); self.cuentas(); self.escribir("/home/viejo/.ssh/authorized_keys", self.LLAVE_BUENA)
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.BLOQUEADA)

    def test_en_la_misma_tanda_no_se_aplican_las_dos_si_dejarian_fuera(self):
        self.servidor(); self.cuentas(ana="$6$abc$def"); self.escribir("/root/.ssh/authorized_keys", self.LLAVE_BUENA)
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
        items = en.plan("estricto", ["ssh-basico", "ssh-solo-llaves"], ctx=self.ctx())
        self.assertEqual([i.codigo for i in items], [en.PENDIENTE, en.PENDIENTE])              # por separado, cada una es segura
        r = en.aplicar(items, self.ctx())
        self.assertEqual(r["aplicadas"], ["ssh-basico"]); self.assertEqual([m for m, _ in r["omitidas"]], ["ssh-solo-llaves"])

    def test_si_sshd_rechaza_la_configuracion_se_deshace_sola(self):
        self.servidor(); self.fallar[("sshd", "-t")] = (1, "Bad configuration option")
        r = en.aplicar(en.plan("basico", ["ssh-basico"], ctx=self.ctx()), self.ctx())
        self.assertEqual(r["aplicadas"], []); self.assertEqual(r["revertidas"][0][0], "ssh-basico"); self.assertIn("Bad configuration option", r["revertidas"][0][1])
        self.assertFalse(os.path.exists(os.path.join(self.raiz, "etc/ssh/sshd_config.d/90-sentinel-endurecer.conf")))
        self.assertGreaterEqual(self.llamadas.count(["systemctl", "reload", "ssh"]), 2)       # recargó y volvió a recargar tras deshacer

    def test_ssh_basico_pendiente_y_luego_aplicada(self):
        self.servidor()
        self.assertEqual(self.estado("ssh-basico").codigo, en.PENDIENTE)
        en.aplicar(en.plan("basico", ["ssh-basico"], ctx=self.ctx()), self.ctx())
        self.escribir("/etc/ssh/sshd_config", "PermitRootLogin no\nX11Forwarding no\nPermitEmptyPasswords no\n")
        self.assertEqual(self.estado("ssh-basico").codigo, en.APLICADA)

    def test_manda_el_include_si_va_antes_en_el_archivo_principal(self):
        """Caso real de Ubuntu: «Include» arriba y «X11Forwarding yes» más abajo. sshd usa el primer valor, el del archivo incluido."""
        self.servidor()
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nX11Forwarding yes\nPasswordAuthentication yes\n")
        en.aplicar(en.plan("basico", ["ssh-basico"], ctx=self.ctx()), self.ctx())
        self.assertEqual(self.estado("ssh-basico").codigo, en.APLICADA)
        self.escribir("/etc/ssh/sshd_config.d/91-solo-llaves.conf", "PasswordAuthentication no\n")
        self.assertEqual(self.estado("ssh-solo-llaves").codigo, en.APLICADA)

    def test_si_el_principal_define_antes_que_el_include_gana_el_principal(self):
        self.servidor()
        self.escribir("/etc/ssh/sshd_config", "X11Forwarding yes\nInclude sshd_config.d/*.conf\n")          # ruta relativa a /etc/ssh
        self.escribir("/etc/ssh/sshd_config.d/90-sentinel-endurecer.conf", "PermitRootLogin no\nX11Forwarding no\nPermitEmptyPasswords no\n")
        i = self.estado("ssh-basico")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertIn("falta definir: X11Forwarding", i.detalle)
        self.assertIn("Lo anula X11Forwarding «yes» en /etc/ssh/sshd_config, línea 1", i.detalle)

    def test_sin_include_los_archivos_sueltos_no_cuentan(self):
        self.servidor()
        self.escribir("/etc/ssh/sshd_config.d/90-sentinel-endurecer.conf", "PermitRootLogin no\nX11Forwarding no\nPermitEmptyPasswords no\n")
        i = self.estado("ssh-basico")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertIn("sshd no está leyendo /etc/ssh/sshd_config.d/90-sentinel-endurecer.conf", i.detalle)

    def test_lo_que_va_dentro_de_match_no_cuenta_y_se_admiten_igual_y_comillas(self):
        self.servidor()
        self.escribir("/etc/ssh/sshd_config", 'PermitRootLogin=no\n  PermitEmptyPasswords "no"   # comentario\n# X11Forwarding no\nMatch User ana\n    X11Forwarding no\n')
        i = self.estado("ssh-basico")
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertEqual(i.detalle, "falta definir: X11Forwarding")
        self.escribir("/etc/ssh/sshd_config", "Match User ana\n    X11Forwarding yes\nMatch all\nPermitRootLogin no\nX11Forwarding no\nPermitEmptyPasswords no\n")
        self.assertEqual(self.estado("ssh-basico").codigo, en.APLICADA)

    def test_un_include_que_se_llama_a_si_mismo_no_cuelga_el_plan(self):
        self.servidor()
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config\n")
        self.assertEqual(self.estado("ssh-basico").codigo, en.PENDIENTE)


class SinAcceso(en.Contexto):
    """El panel, que corre con tu usuario: /etc/audit solo lo abre un administrador."""

    def leer_protegido(self, p):
        if p.startswith("/etc/audit/"):
            raise en.SinPermiso(p)
        return super().leer_protegido(p)


class SinPermisoTests(Base):
    def setUp(self):
        super().setUp()
        self.escribir("/usr/sbin/auditd")

    def como_usuario(self):
        return en.plan("recomendado", ["auditoria-basica"], ctx=SinAcceso(self.raiz, self.ejecutar))[0]

    def con_reglas(self):
        self.escribir("/etc/audit/rules.d/90-sentinel-endurecer.rules", en.AUDIT_REGLAS)

    def test_sin_permiso_y_sin_anotacion_no_se_inventa_que_esta_pendiente(self):
        self.con_reglas()
        i = self.como_usuario()
        self.assertEqual(i.codigo, en.SIN_COMPROBAR); self.assertIn("sudo sentinel endurecer plan", i.detalle); self.assertEqual(i.cambios, [])

    def test_usa_lo_que_anoto_el_vigilante(self):
        self.con_reglas(); en.anotar_estado(self.ctx())
        i = self.como_usuario()
        self.assertEqual(i.codigo, en.APLICADA); self.assertIn("comprobado por el vigilante", i.detalle)
        os.remove(os.path.join(self.raiz, "etc/audit/rules.d/90-sentinel-endurecer.rules")); en.anotar_estado(self.ctx())
        i = self.como_usuario()
        self.assertEqual(i.codigo, en.PENDIENTE); self.assertTrue(i.cambios)

    def test_una_anotacion_vieja_o_de_otra_version_no_vale(self):
        self.con_reglas(); en.anotar_estado(self.ctx())
        with mock.patch.object(core, "now", return_value=core.now() + en.ANOTADO_VALE + 60):
            self.assertEqual(self.como_usuario().codigo, en.SIN_COMPROBAR)
        with mock.patch.object(core, "VERSION", "0.0.0"):
            self.assertEqual(self.como_usuario().codigo, en.SIN_COMPROBAR)

    def test_aplicar_y_revertir_anotan_en_el_momento(self):
        r = en.aplicar(en.plan("recomendado", ["auditoria-basica"], ctx=self.ctx()), self.ctx())
        self.assertEqual(r["aplicadas"], ["auditoria-basica"]); self.assertEqual(self.como_usuario().codigo, en.APLICADA)
        en.revertir(ctx=self.ctx())
        self.assertEqual(self.como_usuario().codigo, en.PENDIENTE)

    def test_permiso_denegado_no_se_confunde_con_archivo_ausente(self):
        self.assertEqual(self.ctx().leer_protegido("/etc/no-existe"), "")
        with mock.patch("builtins.open", side_effect=PermissionError):
            with self.assertRaises(en.SinPermiso):
                self.ctx().leer_protegido("/etc/audit/rules.d/x.rules")

    def test_la_terminal_muestra_lo_que_no_pudo_comprobar(self):
        real = en.plan
        out = io.StringIO()
        with mock.patch.object(en, "plan", side_effect=lambda perfil, solo=None, ctx=None: real(perfil, solo, SinAcceso(self.raiz, self.ejecutar))), redirect_stdout(out):
            rc = cli.main(["endurecer", "plan", "--solo", "auditoria-basica"])
        self.assertEqual(rc, 0); self.assertIn("SIN COMPROBAR", out.getvalue()); self.assertIn("1 sin comprobar", out.getvalue())


class VigilanteTests(unittest.TestCase):
    def test_la_marca_incluye_la_ruta_real_de_los_enlaces(self):
        """En macOS /etc es un enlace a /private/etc y el vigilante mira la ruta real."""
        e = Env()
        try:
            real = e.write("private/etc/x.conf", "x"); enlace = os.path.join(e.tree, "etc")
            os.symlink(os.path.join(e.tree, "private", "etc"), enlace)
            en._marcar_cambio_propio([os.path.join(enlace, "x.conf")])
            self.assertIn(os.path.realpath(real), core.read_json(os.path.join(core.state_dir(), "self_changes.json"))["paths"])
        finally:
            e.close()

    def test_los_cambios_que_hace_el_endurecimiento_no_se_reportan_como_ataque(self):
        e = Env()
        try:
            p = e.write("etc/sysctl.d/99-sentinel-red.conf", "viejo\n")
            f = fim.Fim(e.cfg, e.alerter, e.allow); f.init()
            e.write("etc/sysctl.d/99-sentinel-red.conf", "contenido nuevo bastante más largo\n")
            core.atomic_write_json(os.path.join(core.state_dir(), "self_changes.json"), {"at": core.now(), "paths": [p]}, 0o640)
            res = f.scan()
            self.assertEqual([r["sev"] for r in res if r["path"] == p], ["info"]); self.assertIn("Sentinel", [r["detail"] for r in res if r["path"] == p][0])
            e.write("etc/sysctl.d/99-sentinel-red.conf", "otro cambio ajeno todavía más largo que los anteriores\n"); os.remove(os.path.join(core.state_dir(), "self_changes.json"))
            self.assertNotEqual([r["sev"] for r in f.scan() if r["path"] == p], ["info"])          # un cambio ajeno sigue siendo un aviso
        finally:
            e.close()


class CliTests(Base):
    """La línea de comandos nunca debe tocar el sistema real en las pruebas: `aplicar` se reemplaza por un doble y `plan` lee la raíz temporal."""

    def setUp(self):
        super().setUp()
        real = en.plan
        p = mock.patch.object(en, "plan", side_effect=lambda perfil, solo=None, ctx=None: real(perfil, solo, self.ctx()))
        p.start(); self.addCleanup(p.stop)

    def correr(self, *args, root=False):
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(core, "is_root", return_value=root), mock.patch.object(pin, "required", return_value=False), mock.patch("sys.stdin.isatty", return_value=False):
            rc = cli.main(["endurecer", *args])
        return rc, out.getvalue()

    def test_plan_explica_y_no_cambia_nada(self):
        self.sysctl(kernel__randomize_va_space="0")
        rc, out = self.correr("plan", "--perfil", "basico")
        self.assertEqual(rc, 0); self.assertIn("ENDURECIMIENTO · perfil básico", out); self.assertIn("Qué hace:", out); self.assertIn("Para qué:", out); self.assertIn("Nada se ha cambiado", out)
        self.assertNotIn("aplicada:", out)

    def test_aplicar_sin_administrador_se_niega_y_no_aplica(self):
        self.sysctl(kernel__randomize_va_space="0")
        with mock.patch.object(en, "aplicar") as ap:
            rc, out = self.correr("aplicar", "--si")
        self.assertEqual(rc, 1); ap.assert_not_called()

    def test_aplicar_como_root_muestra_el_resultado_y_como_deshacerlo(self):
        self.sysctl(kernel__randomize_va_space="0")
        res = {"aplicadas": ["kernel-proteccion"], "revertidas": [], "omitidas": [("sin-volcados", "algo")], "carpeta": "/var/lib/sentinel/endurecer/20261114-120000"}
        with mock.patch.object(en, "aplicar", return_value=res) as ap, mock.patch.object(core, "Alerter"):
            rc, out = self.correr("aplicar", "--perfil", "basico", "--si", root=True)
        self.assertEqual(rc, 0); ap.assert_called_once()
        self.assertIn("aplicada: kernel-proteccion", out); self.assertIn("omitida: sin-volcados", out); self.assertIn("sudo sentinel endurecer revertir", out)

    def test_aplicar_distingue_lo_que_sigue_pendiente(self):
        self.sysctl(kernel__randomize_va_space="0")
        res = {"aplicadas": ["kernel-red"], "revertidas": [], "omitidas": [], "sin_efecto": [("kernel-red", "Lo anula /etc/sysctl.conf (línea 2)")], "carpeta": ""}
        with mock.patch.object(en, "aplicar", return_value=res), mock.patch.object(core, "Alerter"):
            rc, out = self.correr("aplicar", "--si", root=True)
        self.assertEqual(rc, 0); self.assertIn("sigue pendiente: kernel-red — Lo anula", out); self.assertNotIn("✔ aplicada: kernel-red", out)

    def test_una_medida_que_se_deshizo_sola_hace_fallar_el_comando(self):
        self.sysctl(kernel__randomize_va_space="0")
        res = {"aplicadas": [], "revertidas": [("ssh-basico", "sshd rechaza la configuración")], "omitidas": [], "carpeta": ""}
        with mock.patch.object(en, "aplicar", return_value=res), mock.patch.object(core, "Alerter"):
            rc, out = self.correr("aplicar", "--si", root=True)
        self.assertEqual(rc, 1); self.assertIn("se deshizo sola: ssh-basico", out)

    def test_revertir_como_root(self):
        with mock.patch.object(en, "revertir", return_value={"revertidas": ["kernel-red"], "error": ""}) as rv, mock.patch.object(core, "Alerter"):
            rc, out = self.correr("revertir", root=True)
        self.assertEqual(rc, 0); rv.assert_called_once(); self.assertIn("Todo quedó como estaba", out)

    def test_aplicar_y_revertir_estan_protegidos_por_pin_y_plan_no(self):
        for accion, protegido in (("aplicar", True), ("revertir", True), ("plan", False), ("estado", False)):
            self.assertEqual(cli._protected(argparse.Namespace(fn=cli.cmd_endurecer, accion=accion)), protegido, accion)


if __name__ == "__main__":
    unittest.main()
