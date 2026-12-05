"""Auditoría de SSH con la configuración que aplica sshd: orden de los archivos, «Include», «Match», valores por defecto y `sshd -T`."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import Env  # noqa: F401  (prepara la ruta del paquete)
from sentinel import audit, endurecer as en, plataforma


CONTEXTO = en.Contexto


class Base(unittest.TestCase):
    def setUp(self):
        self.raiz = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.raiz, True)
        self.sshd_t = None                       # salida simulada de `sshd -T` (None: el comando falla)
        self.llamadas = []
        self.root = False
        for p in (mock.patch.object(plataforma, "ES_MAC", False), mock.patch.object(audit, "_svc", return_value="active"),
                  mock.patch.object(audit.endurecer, "Contexto", lambda raiz="/", ejecutar=None: CONTEXTO(self.raiz if raiz == "/" else raiz, ejecutar or self.ejecutar)),
                  mock.patch.object(en.os, "geteuid", lambda: 0 if self.root else 1000)):
            p.start(); self.addCleanup(p.stop)

    def ejecutar(self, cmd, timeout=30):
        self.llamadas.append(cmd)
        return (0, self.sshd_t) if self.sshd_t is not None else (255, "error")

    def escribir(self, ruta, texto):
        p = os.path.join(self.raiz, ruta.lstrip("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(texto)

    def ssh(self):
        return audit.c_ssh({})


UBUNTU = "Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\nPermitRootLogin prohibit-password\n"


class AuditoriaArchivosTests(Base):
    def test_sin_servidor(self):
        self.assertEqual(self.ssh()[0], audit.INFO)

    def test_cloud_init_en_yes_no_es_endurecido(self):
        """El «Include» de Ubuntu va primero: el archivo de la carpeta manda sobre lo que el principal escribe más abajo."""
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n")
        self.escribir("/etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n")
        est, msg, _ = self.ssh()
        self.assertEqual(est, audit.FAIL); self.assertIn("acepta contraseñas", msg)

    def test_endurecido_de_verdad(self):
        self.escribir("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n")
        self.escribir("/etc/ssh/sshd_config.d/90.conf", "PasswordAuthentication no\nPermitRootLogin no\n")
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_include_relativo(self):
        self.escribir("/etc/ssh/sshd_config", "Include sshd_config.d/*.conf\nPasswordAuthentication yes\n")
        self.escribir("/etc/ssh/sshd_config.d/a.conf", "PasswordAuthentication no\n")
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_sin_include_la_carpeta_no_cuenta(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\n")
        self.escribir("/etc/ssh/sshd_config.d/a.conf", "PasswordAuthentication yes\n")
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_un_valor_dentro_de_match_no_cuenta(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nPermitRootLogin no\nMatch Address 10.0.0.0/8\n    PasswordAuthentication yes\n    PermitRootLogin yes\n")
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_sin_definir_se_usan_los_valores_por_defecto(self):
        """Sin ninguna línea, sshd acepta contraseñas (valor compilado), pero no deja entrar a root con contraseña."""
        self.escribir("/etc/ssh/sshd_config", "# nada\n")
        est, msg, _ = self.ssh()
        self.assertEqual(est, audit.FAIL); self.assertIn("acepta contraseñas", msg); self.assertNotIn("root", msg)

    def test_root_en_yes(self):
        self.escribir("/etc/ssh/sshd_config", "PermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n")
        self.assertIn("root", self.ssh()[1])

    def test_no_llama_a_sshd_sin_root(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\n")
        self.ssh()
        self.assertEqual(self.llamadas, [])


class AuditoriaPamTests(Base):
    def test_kbdinteractive_y_pam_aceptan_contrasenas_aunque_password_este_en_no(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication yes\nUsePAM yes\nPermitRootLogin no\n")
        est, msg, _ = self.ssh()
        self.assertEqual(est, audit.FAIL); self.assertIn("PAM", msg)

    def test_kbdinteractive_por_defecto_con_usepam_de_ubuntu_sin_la_linea_de_kbd(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nUsePAM yes\nPermitRootLogin no\n")          # sin KbdInteractive escrito: vale yes
        self.assertEqual(self.ssh()[0], audit.FAIL)

    def test_ubuntu_de_fabrica_con_password_no_es_solo_llave(self):
        self.escribir("/etc/ssh/sshd_config", UBUNTU + "PasswordAuthentication no\n")          # el «KbdInteractiveAuthentication no» de fábrica cierra la vía de PAM
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_sin_pam_el_teclado_interactivo_no_acepta_contrasenas(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nPermitRootLogin no\n")          # UsePAM por defecto: no
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_el_nombre_antiguo_tambien_cierra_la_via(self):
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication no\nChallengeResponseAuthentication no\nUsePAM yes\nPermitRootLogin no\n")
        self.assertEqual(self.ssh()[0], audit.OK)

    def test_con_sshd_t_tambien(self):
        self.root = True
        self.sshd_t = "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication yes\nusepam yes\n"
        self.escribir("/etc/ssh/sshd_config", "x\n")
        self.assertEqual(self.ssh()[0], audit.FAIL)


class SshdTTests(Base):
    def setUp(self):
        super().setUp()
        self.root = True
        self.escribir("/etc/ssh/sshd_config", "PasswordAuthentication yes\n")          # el archivo dice una cosa; sshd -T manda

    def test_con_root_usa_sshd_t_y_normaliza_los_nombres(self):
        self.sshd_t = "port 22\npermitrootlogin no\npasswordauthentication no\nchallengeresponseauthentication no\nusepam yes\n"
        self.assertEqual(self.ssh()[0], audit.OK)
        self.assertEqual(self.llamadas[0], ["sshd", "-T"])

    def test_sshd_t_manda_sobre_los_archivos(self):
        self.sshd_t = "port 22\npermitrootlogin no\npasswordauthentication yes\n"
        self.assertEqual(self.ssh()[0], audit.FAIL)

    def test_si_sshd_falla_sin_c_reintenta_con_c(self):
        salidas = [(255, "Match requires -C"), (0, "port 22\npermitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\n")]
        with mock.patch.object(self, "ejecutar", side_effect=lambda c, t=30: salidas.pop(0)) as m:
            ef, origen = en.ssh_efectiva(en.Contexto(self.raiz, m), "PasswordAuthentication", "UsePAM")
        self.assertEqual(origen, "sshd -T"); self.assertEqual(ef["usepam"], "yes")
        self.assertIn("user=root,host=localhost,addr=127.0.0.1", m.call_args_list[1].args[0])

    def test_si_sshd_falla_del_todo_se_leen_los_archivos(self):
        self.sshd_t = None
        ef, origen = en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "PasswordAuthentication")
        self.assertEqual((origen, ef["passwordauthentication"]), ("archivos", "yes"))
        self.assertGreaterEqual(len(self.llamadas), 2)

    def test_salida_vacia_de_sshd_no_vale(self):
        self.sshd_t = ""
        self.assertEqual(en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "PasswordAuthentication")[1], "archivos")


class ValoresPorDefectoTests(Base):
    def test_linux_usepam_no_y_kbd_yes(self):
        self.escribir("/etc/ssh/sshd_config", "# vacío\n")
        ef, _ = en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "UsePAM", "KbdInteractiveAuthentication", "ChallengeResponseAuthentication", "PermitRootLogin")
        self.assertEqual((ef["usepam"], ef["kbdinteractiveauthentication"], ef["permitrootlogin"]), ("no", "yes", "prohibit-password"))

    def test_macos_usepam_yes_por_defecto(self):
        self.escribir("/etc/ssh/sshd_config", "# vacío\n")
        with mock.patch.object(plataforma, "ES_MAC", True):
            ef, _ = en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "UsePAM")
        self.assertEqual(ef["usepam"], "yes")

    def test_el_nombre_antiguo_es_el_mismo_ajuste(self):
        self.escribir("/etc/ssh/sshd_config", "ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n")
        ef, _ = en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "KbdInteractiveAuthentication")
        self.assertEqual(ef["kbdinteractiveauthentication"], "no")          # gana la primera aparición de cualquiera de los dos nombres

    def test_ubuntu_de_fabrica(self):
        self.escribir("/etc/ssh/sshd_config", UBUNTU)
        ef, _ = en.ssh_efectiva(en.Contexto(self.raiz, self.ejecutar), "KbdInteractiveAuthentication", "UsePAM", "PasswordAuthentication")
        self.assertEqual((ef["kbdinteractiveauthentication"], ef["usepam"], ef["passwordauthentication"]), ("no", "yes", "yes"))


if __name__ == "__main__":
    unittest.main()
