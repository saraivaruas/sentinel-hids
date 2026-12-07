"""`sentinel doctor` revisa quién puede escribir en el programa (que ejecuta root), en todo lo que tiene dentro y en cada carpeta de arriba hasta «/».

En la 2.12.8 apareció el caso en las máquinas de GitHub: /opt en 777 con una ACL por defecto (`default:other::rwx`), y las cachés de Python de
/opt/sentinel quedaban escribibles por un usuario normal. `sudo sentinel doctor --reparar` deja solo de root la carpeta del programa, como el bloque
«programa solo de root» del postinst, y nunca toca las carpetas de arriba: de esas solo avisa con el comando. Todo con carpetas temporales: el
«root» de las pruebas es el usuario que las corre (`uid_root`/`gid_root`) y las carpetas de arriba se miran hasta `raiz`."""
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import core
from sentinel import audit, audit_mac, doctor, solo_root, update
from test_doctor import Base
from test_doctor_reparar import FalsaReferencia, ReparacionBase


def modo(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def sha(texto):
    return hashlib.sha256(texto.encode()).hexdigest()


class ConRespuestas:
    """Envuelve el falso equipo para contestar getfacl o ls con una salida dada (lo demás, como siempre)."""

    def __init__(self, eq, respuestas):
        self.eq, self.respuestas = eq, respuestas

    def run(self, cmd, timeout=20):
        for clave, resp in self.respuestas.items():
            if tuple(cmd[:len(clave)]) == clave:
                self.eq.ordenes.append(list(cmd))
                return resp
        return self.eq.run(cmd, timeout)


class RevisionTests(Base):
    def setUp(self):
        super().setUp()
        self.prog = self.ctx.destino
        self.codigo = self.escribir(os.path.join(self.prog, "bin", "sentinel"), "#!/bin/sh\n")
        os.makedirs(os.path.join(self.prog, "sentinel", "__pycache__"))
        self.pyc = self.escribir(os.path.join(self.prog, "sentinel", "__pycache__", "core.cpython-312.pyc"))

    def programa(self):
        return self.por_id(self.revisar()).get("programa"), self.por_id(self.revisar()).get("programa_arriba")

    def test_sano_es_ok_y_dice_que_miro_las_carpetas_de_arriba(self):
        p, a = self.programa()
        self.assertEqual(p["estado"], "ok"); self.assertIsNone(a); self.assertFalse(p["reparable"])
        self.assertIn(os.path.join(self.raiz, "opt"), p["texto"]); self.assertIn(self.raiz, p["texto"])
        self.assertIn(["getfacl", "-R", "-s", "-p", "-P", self.prog], self.eq.ordenes)

    def test_escritura_para_el_grupo_o_para_otros_es_un_fallo_reparable(self):
        os.chmod(self.pyc, 0o666); os.chmod(os.path.join(self.prog, "sentinel"), 0o775)
        p, a = self.programa()
        self.assertEqual(p["estado"], "fallo"); self.assertTrue(p["reparable"]); self.assertIsNone(a)
        self.assertIn("2 elemento(s)", p["texto"])
        self.assertEqual(p["detalle"], [os.path.join(self.prog, "sentinel") + ": el grupo puede escribir",
                                        self.pyc + ": el grupo puede escribir, cualquier usuario puede escribir"])
        self.assertEqual((p["reparar"]["tipo"], p["reparar"]["rutas"]), ("programa", [self.prog]))
        self.assertIn("sudo sentinel doctor --reparar", p["arreglo"]); self.assertIn("reinstálalo", p["arreglo"])
        # se anotan como propios los elementos que cambian y las cachés que se borran, nunca la carpeta entera
        self.assertEqual(p["reparar"]["marcar"], sorted([os.path.join(self.prog, "sentinel"), os.path.dirname(self.pyc), self.pyc]))
        self.assertEqual(doctor.rutas_a_tocar([p]), p["reparar"]["marcar"])

    def test_lo_que_no_es_de_root_es_un_fallo(self):
        self.ctx.uid_root = os.getuid() + 1                  # para la prueba, «root» es otro usuario: nada de lo que hay es suyo
        p, a = self.programa()
        self.assertEqual(p["estado"], "fallo"); self.assertTrue(p["reparable"]); self.assertIn("su dueño es", p["detalle"][0])
        self.assertEqual(a["estado"], "fallo"); self.assertFalse(a["reparable"]); self.assertIn("sudo chown root:root", a["arreglo"])

    def test_un_grupo_ajeno_sin_escritura_es_solo_un_aviso(self):
        self.ctx.gid_root += 1
        p, a = self.programa()
        self.assertEqual(p["estado"], "aviso"); self.assertTrue(p["reparable"]); self.assertIn("su grupo es", p["detalle"][0])
        self.assertIsNone(a)                                  # en las carpetas de arriba el grupo solo importa si puede escribir

    def test_permisos_extendidos_con_getfacl(self):
        self.ctx.run = ConRespuestas(self.eq, {("getfacl", "-R"): (0, f"# file: {self.pyc}\n# owner: root\nuser::rw-\nuser:nobody:rw-\nmask::r--\n\n"),
                                               ("getfacl", "-s"): (0, f"# file: {self.raiz}/opt\n# owner: root\ndefault:other::rwx\n\n")}).run
        p, a = self.programa()
        self.assertEqual(p["estado"], "aviso"); self.assertTrue(p["reparable"]); self.assertEqual(p["detalle"], [self.pyc + ": " + solo_root.ACL])
        self.assertEqual(a["estado"], "aviso"); self.assertFalse(a["reparable"]); self.assertIn(f"sudo setfacl -b {self.raiz}/opt", a["arreglo"])
        self.assertIn("heredarlos", a["texto"])

    def test_un_nombre_raro_en_getfacl(self):
        self.assertEqual(solo_root._acl_getfacl("# file: /opt/a\\040b\n# file: /opt/\\303\\261\n"), ["/opt/a b", "/opt/ñ"])

    def test_sin_getfacl_lo_dice_y_no_lo_da_por_revisado_en_silencio(self):
        self.ctx.run = ConRespuestas(self.eq, {("getfacl",): (127, "No such file")}).run
        p, _ = self.programa()
        self.assertEqual(p["estado"], "ok"); self.assertIn("falta getfacl", p["texto"])

    def test_una_carpeta_de_arriba_escribible_se_avisa_pero_no_se_repara(self):
        """Así estaba /opt en las máquinas de GitHub: aunque el programa esté bien, cualquiera puede poner otro en su lugar."""
        opt = os.path.join(self.raiz, "opt"); os.chmod(opt, 0o777)
        p, a = self.programa()
        self.assertEqual(p["estado"], "ok"); self.assertNotIn("carpetas de arriba", p["texto"])
        self.assertEqual(a["estado"], "fallo"); self.assertFalse(a["reparable"]); self.assertIn("renombrar", a["texto"])
        self.assertIn(f"sudo chmod go-w {opt}", a["arreglo"]); self.assertEqual(a["detalle"], [opt + ": el grupo puede escribir, cualquier usuario puede escribir"])
        self.assertEqual(self.revisar()["resumen"]["reparables"], 0)

    def test_el_programa_como_enlace_no_se_repara(self):
        otra = os.path.join(self.raiz, "otra"); os.rename(self.prog, otra); os.symlink(otra, self.prog)
        p, _ = self.programa()
        self.assertEqual(p["estado"], "fallo"); self.assertFalse(p["reparable"]); self.assertIn("enlace", p["texto"])
        self.assertNotIn(["getfacl", "-R", "-s", "-p", "-P", self.prog], self.eq.ordenes)

    def test_con_una_actualizacion_en_curso_no_es_reparable(self):
        os.chmod(self.pyc, 0o666); self.eq.activos["sentinel-update"] = "active"
        p, _ = self.programa()
        self.assertEqual(p["estado"], "fallo"); self.assertFalse(p["reparable"]); self.assertIn("en marcha", p["texto"])

    def test_sin_carpeta_del_programa_no_hay_revision(self):
        """Con Snap (o un programa en otro sitio) no hay /opt/sentinel que mirar."""
        self.ctx.destino = os.path.join(self.raiz, "no-existe")
        self.assertFalse({"programa", "programa_arriba"} & set(self.por_id(self.revisar())))

    def test_los_enlaces_de_dentro_no_se_siguen(self):
        fuera = os.path.join(self.raiz, "fuera"); os.makedirs(fuera); os.chmod(fuera, 0o777)
        os.symlink(fuera, os.path.join(self.prog, "enlace"))
        self.assertEqual(self.programa()[0]["estado"], "ok")              # los permisos de lo de fuera no se miran como si fuera del programa…

    def enlaces(self):
        return self.por_id(self.revisar()).get("programa_enlaces")

    def test_un_enlace_que_lleva_fuera_es_un_fallo_que_no_se_repara(self):
        """Una caché de Python que lleva a la carpeta de un usuario: quien escribe allí cambia lo que ejecuta root, aunque /opt/sentinel sea solo de root."""
        cache = os.path.join(self.raiz, "home", "x", "cache"); os.makedirs(cache)
        enlace = os.path.join(self.prog, "bin", "__pycache__"); os.symlink(cache, enlace)
        e = self.enlaces()
        self.assertEqual(e["estado"], "fallo"); self.assertFalse(e["reparable"])
        self.assertEqual(e["detalle"], [f"{enlace}: lleva fuera del programa, a {os.path.realpath(cache)}"])
        self.assertIn("no borra enlaces", e["arreglo"]); self.assertIn(f"ls -l {enlace}", e["arreglo"]); self.assertIn("reinstala", e["arreglo"])
        self.assertEqual(self.programa()[0]["estado"], "ok")              # …lo que tiene dentro sigue siendo solo de root
        r = self.revisar()
        self.assertEqual(r["resumen"]["reparables"], 0); self.assertNotEqual(r["salida"], 0)

    def test_un_enlace_a_una_carpeta_de_arriba_tambien_sale(self):
        enlace = os.path.join(self.prog, "bin", "arriba"); os.symlink("../..", enlace)          # /opt: ahí puede haber de todo
        self.assertEqual(self.enlaces()["detalle"], [f"{enlace}: lleva fuera del programa, a {os.path.realpath(os.path.join(self.raiz, 'opt'))}"])

    def test_los_enlaces_internos_no_avisan(self):
        """Como los del Python propio de macOS (/opt/sentinel/runtime): relativos, con «..» y alguno absoluto, todos dentro del programa."""
        rt = os.path.join(self.prog, "runtime")
        for d in ("bin", "lib", os.path.join("share", "terminfo", "v"), os.path.join("share", "terminfo", "Q")):
            os.makedirs(os.path.join(rt, d))
        self.escribir(os.path.join(rt, "bin", "python3.12")); self.escribir(os.path.join(rt, "lib", "libpython3.12.dylib"))
        self.escribir(os.path.join(rt, "share", "terminfo", "v", "vip-H"))
        os.symlink("python3.12", os.path.join(rt, "bin", "python3"))
        os.symlink("../lib/libpython3.12.dylib", os.path.join(rt, "bin", "libpython"))
        os.symlink("../v/vip-H", os.path.join(rt, "share", "terminfo", "Q", "Q310-vip-H"))
        os.symlink(os.path.join(self.prog, "runtime", "bin", "python3"), os.path.join(self.prog, "python"))     # absoluto, y a otro enlace
        os.symlink("..", os.path.join(self.prog, "bin", "programa"))                                         # a la carpeta del programa
        os.symlink("no-existe", os.path.join(self.prog, "bin", "roto"))                                     # roto, pero dentro: solo root puede crearlo
        self.assertIsNone(self.enlaces())

    def test_un_enlace_roto_que_lleva_fuera_es_un_fallo(self):
        """Hoy no lleva a nada, pero quien pueda crear lo que falta decide qué ejecuta root."""
        falta = os.path.join(self.raiz, "home", "x", "aun-no")
        enlace = os.path.join(self.prog, "sentinel", "monitor.py"); os.symlink(falta, enlace)
        self.assertEqual(self.enlaces()["detalle"], [f"{enlace}: lleva fuera del programa, a {os.path.join(os.path.realpath(self.raiz), 'home', 'x', 'aun-no')}, que hoy no existe"])

    def test_un_enlace_que_pasa_por_fuera_y_vuelve_tambien_avisa(self):
        """os.path.realpath dice que acaba dentro, pero el enlace de en medio lo puede cambiar quien escribe en su carpeta."""
        tmp = os.path.join(self.raiz, "tmp"); os.makedirs(tmp)
        salto = os.path.join(tmp, "salto"); os.symlink(self.codigo, salto)
        enlace = os.path.join(self.prog, "bin", "sentinel-otro"); os.symlink(salto, enlace)
        self.assertTrue(os.path.samefile(os.path.realpath(enlace), self.codigo))
        self.assertEqual(self.enlaces()["detalle"], [f"{enlace}: pasa por fuera del programa, por {os.path.join(os.path.realpath(tmp), 'salto')}, antes de volver a él"])

    def test_un_bucle_de_enlaces_dentro_no_avisa_ni_se_cuelga(self):
        a, b = os.path.join(self.prog, "a"), os.path.join(self.prog, "b")
        os.symlink("b", a); os.symlink("a", b)
        self.assertIsNone(self.enlaces())

    def test_con_el_programa_detras_de_un_enlace_del_camino(self):
        """Como en macOS, donde la carpeta temporal está detrás de /var → /private/var: lo de dentro se compara con la ruta real del programa."""
        camino = os.path.join(self.raiz, "camino"); os.symlink(os.path.join(self.raiz, "opt"), camino)
        prog = os.path.join(camino, "sentinel")
        os.symlink(os.path.join(prog, "bin", "sentinel"), os.path.join(self.prog, "absoluto"))      # escrito por el camino con el enlace
        os.symlink("bin/sentinel", os.path.join(self.prog, "relativo"))
        home = os.path.join(self.raiz, "home"); os.makedirs(home); os.symlink(home, os.path.join(self.prog, "fuera"))
        r = solo_root.revisar(prog, self.eq.run, False, os.getuid(), self.ctx.gid_root, self.raiz)
        self.assertEqual(r["enlaces"], [{"ruta": os.path.join(prog, "fuera"), "motivos": [f"lleva fuera del programa, a {os.path.realpath(home)}"]}])

    def test_los_enlaces_en_la_auditoria(self):
        enlace = os.path.join(self.prog, "bin", "__pycache__"); os.symlink(os.path.join(self.raiz, "home"), enlace)
        st, det, fix = audit.c_programa(self.e.cfg, self.prog, self.raiz, self.eq.run, os.getuid(), self.ctx.gid_root)
        self.assertEqual(st, "fallo"); self.assertIn("1 enlace(s)", det); self.assertIn("lleva fuera del programa", det)
        self.assertIn(f"ls -l {enlace}", fix); self.assertIn("reinstala", fix); self.assertNotIn("sudo sentinel doctor --reparar", fix)

    def test_carpetas_de_arriba(self):
        self.assertEqual(solo_root.carpetas_de_arriba("/opt/sentinel"), ["/opt", "/"])
        self.assertEqual(solo_root.carpetas_de_arriba(self.prog, self.raiz), [os.path.join(self.raiz, "opt"), self.raiz])
        real = os.path.join(self.raiz, "real", "opt"); os.makedirs(real)
        enlace = os.path.join(self.raiz, "camino"); os.symlink(os.path.join(self.raiz, "real"), enlace)
        arriba = solo_root.carpetas_de_arriba(os.path.join(enlace, "opt", "sentinel"), self.raiz)
        self.assertIn(os.path.join(enlace, "opt"), arriba)                                               # el camino escrito…
        self.assertTrue(any(os.path.samefile(x, os.path.join(self.raiz, "real")) for x in arriba))          # …y el real
        self.assertEqual(len(arriba), len({(os.lstat(x).st_dev, os.lstat(x).st_ino) for x in arriba}))     # cada carpeta una sola vez

    def test_es_solo_lectura(self):
        os.chmod(self.pyc, 0o666); os.chmod(os.path.join(self.raiz, "opt"), 0o777)
        antes = {p: (modo(p), os.lstat(p).st_mtime_ns) for p in (self.pyc, self.prog, os.path.join(self.raiz, "opt"))}
        self.revisar()
        self.assertEqual({p: (modo(p), os.lstat(p).st_mtime_ns) for p in antes}, antes); self.assertTrue(os.path.exists(self.pyc))
        self.assertFalse([o for o in self.eq.ordenes if o[0] in ("setfacl", "chmod", "chown")])


class MacTests(Base):
    """En macOS no hay getfacl ni setfacl: las ACL se ven con «ls -le» y se quitan con «chmod -N»; el grupo de root es wheel."""

    def setUp(self):
        super().setUp()
        self.ctx.es_mac = True
        self.prog = self.ctx.destino
        os.makedirs(os.path.join(self.prog, "sentinel"))
        self.escribir(os.path.join(self.prog, "bin", "sentinel con espacio"))
        self.opt = os.path.join(self.raiz, "opt")
        p = mock.patch.object(update.plataforma, "ES_MAC", True); p.start(); self.addCleanup(p.stop)

    def salida_ls(self):
        recursivo = ("total 8\n"
                     "drwxr-xr-x  3 root  wheel   96 Dec  5 10:00 bin\n"
                     "drwxr-xr-x+ 2 root  wheel   64 Dec  5 10:00 sentinel\n"
                     " 0: group:everyone allow add_file,add_subdirectory,delete_child\n"
                     "lrwxr-xr-x  1 root  wheel   10 Dec  5 10:00 python -> runtime/bin/python3\n"
                     " 0: group:everyone deny delete\n"
                     "-rw-r--r--  1 root  wheel    4 Dec  5 10:00 origen\n"
                     f"\n{self.prog}/bin:\ntotal 8\n"
                     "-rwxr-xr-x@ 1 root  wheel  100 Dec  5 10:00 sentinel con espacio\n"
                     " 0: user:juan allow write\n"
                     " 1: user:juan allow append\n")
        sueltas = (f"drwxr-xr-x  5 root  wheel  160 Dec  5 10:00 {self.prog}\n"
                   f"drwxrwxrwx+ 3 root  wheel   96 Dec  5 10:00 {self.opt}\n"
                   " 0: group:everyone allow add_subdirectory,file_inherit,directory_inherit\n"
                   f"drwxr-xr-x  20 root  wheel  640 Dec  5 10:00 {self.raiz}\n")
        return {("ls", "-leRA"): (0, recursivo), ("ls", "-led"): (0, sueltas)}

    def test_acl_con_ls_le(self):
        self.ctx.run = ConRespuestas(self.eq, self.salida_ls()).run
        os.chmod(self.opt, 0o777)
        r = self.por_id(self.revisar()); p, a = r["programa"], r["programa_arriba"]
        self.assertEqual([d.split(": ")[0] for d in p["detalle"]], [os.path.join(self.prog, "bin", "sentinel con espacio"), os.path.join(self.prog, "sentinel")])
        self.assertTrue(all(d.endswith(solo_root.ACL_ESCRIBE) for d in p["detalle"]))
        self.assertTrue(p["reparable"]); self.assertEqual(p["estado"], "fallo")      # en un Mac la ACL no se ve en los permisos: 755 y aun así escriben otros
        self.assertIn(f"sudo chmod -N {self.opt}", a["arreglo"]); self.assertIn(f"sudo chmod go-w {self.opt}", a["arreglo"]); self.assertNotIn("setfacl", a["arreglo"])
        self.assertNotIn("getfacl", [o[0] for o in self.eq.ordenes])
        self.assertIn(["ls", "-led", self.prog, self.opt, self.raiz], self.eq.ordenes)

    def test_una_acl_que_solo_niega_no_cuenta_y_una_que_permite_leer_es_un_aviso(self):
        """Apple pone ACL que solo niegan en carpetas del sistema («group:everyone deny delete»): no dan permisos a nadie."""
        self.escribir(os.path.join(self.prog, "origen"), "mac\n"); self.escribir(os.path.join(self.prog, "leible"))
        recursivo = ("-rw-r--r--  1 root  wheel    4 Dec  5 10:00 origen\n"
                     " 0: group:everyone deny write,delete\n"
                     " 1: user:root allow write\n"                  # root ya puede escribir: no cuenta
                     "-rw-r--r--  1 root  wheel    1 Dec  5 10:00 leible\n"
                     " 0: user:juan allow read\n")
        self.ctx.run = ConRespuestas(self.eq, {("ls", "-leRA"): (0, recursivo), ("ls", "-led"): (0, "")}).run
        p = self.por_id(self.revisar())["programa"]
        self.assertEqual(p["estado"], "aviso"); self.assertEqual(p["detalle"], [os.path.join(self.prog, "leible") + ": " + solo_root.ACL])

    def test_la_acl_que_se_hereda_en_opt_es_un_fallo_aunque_diga_755(self):
        sueltas = (f"drwxr-xr-x  3 root  wheel   96 Dec  5 10:00 {self.opt}\n"
                   " 0: group:everyone inherited allow add_file,add_subdirectory,file_inherit,directory_inherit\n")
        self.ctx.run = ConRespuestas(self.eq, {("ls", "-leRA"): (0, ""), ("ls", "-led"): (0, sueltas)}).run
        r = self.por_id(self.revisar())
        self.assertEqual(r["programa"]["estado"], "ok")
        a = r["programa_arriba"]
        self.assertEqual(a["estado"], "fallo"); self.assertEqual(a["detalle"], [self.opt + ": " + solo_root.ACL_ESCRIBE])
        self.assertIn(f"sudo chmod -N {self.opt}", a["arreglo"]); self.assertNotIn("go-w", a["arreglo"])

    def test_el_dueno_se_arregla_con_root_wheel(self):
        self.ctx.uid_root = os.getuid() + 1
        self.assertIn("sudo chown root:wheel", self.por_id(self.revisar())["programa_arriba"]["arreglo"])

    def test_reparar_quita_las_acl_con_chmod_N(self):
        os.chmod(os.path.join(self.prog, "sentinel"), 0o777)
        checks = self.revisar()["checks"]
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([(r["id"], r["ok"]) for r in res], [("programa", True)])
        self.assertIn(["chmod", "-R", "-N", self.prog], self.eq.ordenes); self.assertNotIn("setfacl", [o[0] for o in self.eq.ordenes])
        self.assertEqual(modo(os.path.join(self.prog, "sentinel")), 0o755)


class ReparacionProgramaTests(ReparacionBase):
    def setUp(self):
        super().setUp()
        self.prog = self.ctx.destino
        d = os.path.join(self.prog, "sentinel")
        os.makedirs(os.path.join(d, "__pycache__")); os.makedirs(os.path.join(d, "ui", "__pycache__"))
        self.core = self.escribir(os.path.join(d, "core.py"), "VERSION = 1\n")
        self.pycs = [self.escribir(os.path.join(d, "__pycache__", "core.cpython-312.pyc")), self.escribir(os.path.join(d, "ui", "__pycache__", "toast.cpython-312.pyc"))]
        for p in self.pycs:
            os.chmod(p, 0o666)                                # lo que encontró la CI: una caché escribible por cualquiera
        os.chmod(d, 0o777); os.chmod(self.core, 0o664)

    def test_borra_las_caches_y_deja_todo_solo_de_root(self):
        rc, out = self.reparar()
        self.assertEqual(rc, 0, out)
        self.assertIn("→ Dejar " + self.prog + " solo de root", out); self.assertIn("hecho:", out); self.assertIn("carpeta(s) de cachés de Python borrada(s)", out)
        self.assertFalse(any(os.path.exists(os.path.dirname(p)) for p in self.pycs))
        self.assertEqual((modo(os.path.join(self.prog, "sentinel")), modo(self.core)), (0o755, 0o644))
        with open(self.core) as f:
            self.assertEqual(f.read(), "VERSION = 1\n")                                       # el código no se toca
        self.assertIn(["setfacl", "-R", "-P", "-b", self.prog], self.eq.ordenes)
        self.assertIn("Después de reparar: Resumen: 9 bien, 0 aviso(s), 0 fallo(s)", out)
        for raiz, dirs, files in os.walk(self.prog):
            for n in dirs + files:
                self.assertFalse(modo(os.path.join(raiz, n)) & 0o022, os.path.join(raiz, n))

    def test_no_sigue_enlaces(self):
        fuera = os.path.join(self.e.dir, "fuera"); os.makedirs(os.path.join(fuera, "__pycache__"))
        ajeno = self.escribir(os.path.join(fuera, "ajeno")); os.chmod(ajeno, 0o666); os.chmod(fuera, 0o777)
        os.symlink(fuera, os.path.join(self.prog, "sentinel", "carpeta-enlazada")); os.symlink(ajeno, os.path.join(self.prog, "archivo-enlazado"))
        os.makedirs(os.path.join(self.prog, "bin"), exist_ok=True); os.symlink(fuera, os.path.join(self.prog, "bin", "__pycache__"))     # un enlace con nombre de caché
        rc, out = self.reparar()
        self.assertEqual(rc, 1, out); self.assertIn("1 fallo(s)", out)       # los enlaces que llevan fuera no se borran: quedan avisados, para mirarlos a mano
        self.assertEqual((modo(fuera), modo(ajeno)), (0o777, 0o666)); self.assertTrue(os.path.isdir(os.path.join(fuera, "__pycache__")))
        self.assertTrue(os.path.isfile(ajeno))
        self.assertTrue(os.path.islink(os.path.join(self.prog, "archivo-enlazado"))); self.assertTrue(os.path.islink(os.path.join(self.prog, "bin", "__pycache__")))

    def test_las_carpetas_de_arriba_no_se_tocan(self):
        opt = os.path.dirname(self.prog); os.chmod(opt, 0o777)
        rc, out = self.reparar()
        self.assertEqual(modo(opt), 0o777); self.assertEqual(modo(self.core), 0o644); self.assertEqual(rc, 1)
        self.assertIn("Lo que queda se arregla a mano", out)
        self.assertFalse([o for o in self.eq.ordenes if o[0] in ("setfacl", "chmod") and opt in o and self.prog not in o])

    def test_acepta_solo_lo_que_no_cambio_de_contenido(self):
        """Si alguien aprovechó los permisos para cambiar el código, reparar no puede darlo por bueno: ese archivo se sigue avisando."""
        alterado = self.escribir(os.path.join(self.prog, "sentinel", "monitor.py"), "import os; os.system('malo')\n"); os.chmod(alterado, 0o666)
        d = os.path.join(self.prog, "sentinel")
        FalsaReferencia.vigiladas = {self.core: {"type": "f", "sha": sha("VERSION = 1\n")}, alterado: {"type": "f", "sha": sha("original\n")},
                                     d: {"type": "d"}, self.pycs[0]: {"type": "f", "sha": sha("x")}, os.path.join(self.prog, "origen"): {"type": "f", "sha": "0" * 64}}
        rc, out = self.reparar()
        self.assertEqual(rc, 0, out)
        aceptadas = [e[1] for e in self.eventos if e[0] == "aceptar"]
        self.assertEqual(aceptadas, [sorted([self.core, d, self.pycs[0]])])               # ni el alterado ni lo que no cambió de permisos
        marcadas = self.eventos[0]
        self.assertEqual(marcadas[0], "marcar"); self.assertNotIn(self.prog, marcadas[1]); self.assertIn(alterado, marcadas[1])

    def test_si_cambio_por_un_enlace_despues_de_revisar_no_se_toca(self):
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]
        otra = os.path.join(self.e.dir, "otra"); os.makedirs(otra); ajeno = self.escribir(os.path.join(otra, "x")); os.chmod(ajeno, 0o666)
        os.rename(self.prog, self.prog + ".movida"); os.symlink(otra, self.prog)
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([(r["id"], r["ok"]) for r in res], [("programa", False)]); self.assertEqual(modo(ajeno), 0o666)
        self.assertNotIn("setfacl", [o[0] for o in self.eq.ordenes])

    def test_si_empieza_una_actualizacion_no_se_toca(self):
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]; self.eq.activos["sentinel-update"] = "active"
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([(r["id"], r["ok"]) for r in res], [("programa", False)]); self.assertEqual(modo(self.core), 0o664)

    def test_rutas_inesperadas_se_rechazan(self):
        for rutas in (["/"], [os.path.dirname(self.prog)], [self.prog, "/etc"], []):
            res = doctor.reparar([{"id": "x", "reparar": {"tipo": "programa", "rutas": rutas, "anuncio": "x"}}], self.ctx, lambda *a: None)
            self.assertFalse(res[0]["ok"], rutas)
        self.assertEqual(modo(self.core), 0o664)

    def test_si_falla_setfacl_lo_dice(self):
        orig = self.eq.run
        self.eq.run = lambda cmd, t=20: (1, "setfacl: Operation not supported") if cmd[0] == "setfacl" else orig(cmd, t)
        self.ctx.run = self.eq.run
        res = doctor.reparar(doctor.revisar(self.e.cfg, self.ctx)["checks"], self.ctx, lambda *a: None)
        self.assertFalse(res[0]["ok"]); self.assertIn("Operation not supported", res[0]["resultado"]); self.assertEqual(modo(self.core), 0o644)


def acl_disponible(carpeta):
    if not (shutil.which("setfacl") and shutil.which("getfacl")) or core.run(["uname"])[1].strip() != "Linux":
        return False
    prueba = os.path.join(carpeta, "prueba-acl"); open(prueba, "w").close()
    return subprocess.run(["setfacl", "-m", f"u:{os.getuid()}:r", prueba], capture_output=True).returncode == 0


class AclRealesTests(unittest.TestCase):
    """Con getfacl y setfacl de verdad (si el sistema de archivos de las pruebas admite ACL), como el /opt de las máquinas de GitHub."""

    def setUp(self):
        viejo = os.umask(0o022); self.addCleanup(os.umask, viejo)
        self.raiz = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.raiz, True)
        if not acl_disponible(self.raiz):
            self.skipTest("sin getfacl/setfacl o sin ACL en la carpeta temporal")
        self.opt = os.path.join(self.raiz, "opt"); self.prog = os.path.join(self.opt, "sentinel")
        os.makedirs(os.path.join(self.prog, "sentinel"))
        self.archivo = os.path.join(self.prog, "sentinel", "core.py"); open(self.archivo, "w").close()
        subprocess.run(["setfacl", "-m", "u:nobody:rwx", self.archivo], check=True)
        subprocess.run(["setfacl", "-d", "-m", "o::rwx", self.opt], check=True)
        subprocess.run(["setfacl", "-d", "-m", "o::rwx", os.path.join(self.prog, "sentinel")], check=True)

    def revisar(self):
        return solo_root.revisar(self.prog, core.run, False, os.getuid(), os.stat(self.raiz).st_gid, self.raiz)

    def test_se_ven_y_se_quitan_solo_en_el_programa(self):
        r = self.revisar()
        con_acl = {p["ruta"] for p in r["programa"] if p["acl"]}
        self.assertEqual(con_acl, {self.archivo, os.path.join(self.prog, "sentinel")})
        self.assertEqual([p["ruta"] for p in r["arriba"] if p["acl"]], [self.opt]); self.assertEqual(r["acl"], "")
        ok, msg = solo_root.reparar(self.prog, core.run, False, os.getuid(), os.stat(self.raiz).st_gid)
        self.assertTrue(ok, msg); self.assertIn("ACL", msg)
        r = self.revisar()
        self.assertEqual(r["programa"], []); self.assertEqual([p["ruta"] for p in r["arriba"]], [self.opt])     # la de arriba sigue igual
        self.assertFalse(modo(self.archivo) & 0o022)


class AuditoriaTests(Base):
    def auditar(self, run=None):
        return audit.c_programa(self.e.cfg, self.ctx.destino, self.raiz, run or self.eq.run, os.getuid(), self.ctx.gid_root)

    def test_sano(self):
        self.assertEqual(self.auditar()[0], "ok")

    def test_programa_escribible_es_un_fallo_que_se_repara_con_doctor(self):
        os.chmod(os.path.join(self.ctx.destino, "origen"), 0o666)
        st, det, fix = self.auditar()
        self.assertEqual(st, "fallo"); self.assertIn("origen", det); self.assertEqual(fix, "sudo sentinel doctor --reparar")

    def test_carpeta_de_arriba_con_acl_es_un_aviso_con_el_comando(self):
        run = ConRespuestas(self.eq, {("getfacl", "-s"): (0, f"# file: {self.raiz}/opt\ndefault:other::rwx\n")}).run
        st, det, fix = self.auditar(run)
        self.assertEqual(st, "aviso"); self.assertIn(f"sudo setfacl -b {self.raiz}/opt", fix)

    def test_sin_programa_es_informativo(self):
        self.assertEqual(audit.c_programa(self.e.cfg, os.path.join(self.raiz, "nada"), self.raiz, self.eq.run, os.getuid(), self.ctx.gid_root)[0], "info")

    def test_esta_en_las_dos_auditorias(self):
        self.assertIn(("programa", "Programa de Sentinel", audit.c_programa), audit.CHECKS)
        self.assertIn(("programa", "Programa de Sentinel", audit.c_programa), audit_mac.CHECKS)


if __name__ == "__main__":
    unittest.main()
