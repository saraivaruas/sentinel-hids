"""Comprueba firmas OpenPGP separadas hechas con claves Ed25519, sin `gpg` (macOS no lo trae). Solo verifica: no firma ni maneja claves secretas.

Admite exactamente lo que usa Sentinel para publicar: clave pública v4 EdDSA (algoritmo 22) que firma con su clave principal, firma v4 de un archivo
binario con SHA-256, SHA-384 o SHA-512, ambas en texto («armored»). Cualquier otra cosa se rechaza. La parte Ed25519 sigue el RFC 8032.

Las autofirmas de las claves se comprueban con la criptografía (como hace gpg al importar), y `continuidad` decide si una clave nueva puede sustituir
a la instalada (solo si viene certificada por ella). El archivo de claves puede traer varias claves públicas (la vigente y la siguiente, en una transición) y el `.asc` varias firmas. Se acepta si al menos
una firma verifica con una clave del archivo y NINGUNA firma hecha por una clave del archivo falla (alterada, hecha antes de existir la clave,
caducada, con la clave revocada o caducada, o con un subpaquete crítico desconocido). Las firmas de claves que no están en el archivo se ignoran.
Las claves de publicación no deben usar subclave de firma: no se admiten, solo firma la clave principal."""
from __future__ import annotations

import base64
import hashlib
import time

# ---------------------------------------------------------------------------- Ed25519 (RFC 8032)
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
RAIZ_M1 = pow(2, (P - 1) // 4, P)


def _sumar(a, b):
    e = (a[1] - a[0]) * (b[1] - b[0]) % P
    f = (a[1] + a[0]) * (b[1] + b[0]) % P
    g = 2 * a[3] * b[3] * D % P
    h = 2 * a[2] * b[2] % P
    x, y, z, t = f - e, h - g, h + g, f + e
    return x * y % P, z * t % P, y * z % P, x * t % P


def _multiplicar(n: int, punto):
    r = (0, 1, 1, 0)
    while n:
        if n & 1:
            r = _sumar(r, punto)
        punto = _sumar(punto, punto)
        n >>= 1
    return r


def _punto(datos: bytes):
    """El punto de la curva escrito en 32 bytes, o None si no es válido."""
    if len(datos) != 32:
        return None
    y = int.from_bytes(datos, "little")
    signo, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if signo else (0, y, 1, 0)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * RAIZ_M1 % P
    if (x * x - x2) % P:
        return None
    if x & 1 != signo:
        x = P - x
    return x, y, 1, x * y % P


_BY = 4 * pow(5, P - 2, P) % P
BASE = _punto(_BY.to_bytes(32, "little"))


def ed25519_valida(publica: bytes, mensaje: bytes, firma: bytes) -> bool:
    if len(firma) != 64:
        return False
    a, r, s = _punto(publica), _punto(firma[:32]), int.from_bytes(firma[32:], "little")
    if a is None or r is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(firma[:32] + publica + mensaje).digest(), "little") % L
    izq, der = _multiplicar(s, BASE), _sumar(r, _multiplicar(h, a))
    return (izq[0] * der[2] - der[0] * izq[2]) % P == 0 and (izq[1] * der[2] - der[1] * izq[2]) % P == 0


# ---------------------------------------------------------------------------- formato OpenPGP (RFC 4880)
OID_ED25519 = bytes.fromhex("2b06010401da470f01")
HUELLAS_HASH = {8: hashlib.sha256, 9: hashlib.sha384, 10: hashlib.sha512}
EDDSA = 22
# Tipos de subpaquete que se entienden (RFC 4880 y 9580). Uno CRÍTICO (bit 0x80) de otro tipo hace inválida la firma, como en gpg.
SUBPAQUETES_CONOCIDOS = frozenset((2, 3, 4, 5, 6, 7, 9, 10, 11, 12, 16, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39))


class Invalido(ValueError):
    pass


def _tomar(datos: bytes, i: int, n: int) -> bytes:
    if n < 0 or i + n > len(datos):
        raise Invalido("datos cortados")
    return datos[i:i + n]


def desarmar(texto: bytes) -> bytes:
    """El contenido binario de uno o varios bloques «-----BEGIN PGP …-----»."""
    salida, dentro, cabecera, b64 = b"", False, False, []
    for linea in texto.decode("ascii", "replace").splitlines():
        linea = linea.strip()
        if linea.startswith("-----BEGIN PGP "):
            dentro, cabecera, b64 = True, True, []
        elif dentro and linea.startswith("-----END PGP "):
            try:
                salida += base64.b64decode("".join(b64), validate=True)
            except ValueError as e:
                raise Invalido("texto dañado") from e
            dentro = False
        elif dentro and cabecera:
            if not linea:
                cabecera = False
            elif ":" not in linea:                    # sin líneas de cabecera ni separador
                cabecera = False; b64.append(linea)
        elif dentro and not linea.startswith("="):    # «=xxxx» es la suma de control del texto
            b64.append(linea)
    if not salida:
        raise Invalido("no hay ningún bloque OpenPGP")
    return salida


def paquetes(datos: bytes):
    """(tipo, contenido) de cada paquete."""
    i = 0
    while i < len(datos):
        c = datos[i]; i += 1
        if not c & 0x80:
            raise Invalido("paquete desconocido")
        if c & 0x40:                                  # formato nuevo
            tipo = c & 0x3F
            n = _tomar(datos, i, 1)[0]; i += 1
            if 192 <= n < 224:
                n = ((n - 192) << 8) + _tomar(datos, i, 1)[0] + 192; i += 1
            elif n == 255:
                n = int.from_bytes(_tomar(datos, i, 4), "big"); i += 4
            elif n >= 224:
                raise Invalido("longitud parcial")
        else:
            tipo, forma = (c >> 2) & 0x0F, c & 3
            if forma == 3:
                raise Invalido("longitud indefinida")
            ancho = 1 << forma
            n = int.from_bytes(_tomar(datos, i, ancho), "big"); i += ancho
        yield tipo, _tomar(datos, i, n)
        i += n


def _subpaquetes(datos: bytes, criticos: bool = False) -> dict:
    out, i = {}, 0
    while i < len(datos):
        n = datos[i]; i += 1
        if 192 <= n < 255:
            n = ((n - 192) << 8) + _tomar(datos, i, 1)[0] + 192; i += 1
        elif n == 255:
            n = int.from_bytes(_tomar(datos, i, 4), "big"); i += 4
        cuerpo = _tomar(datos, i, n); i += n
        if not cuerpo:
            raise Invalido("subpaquete vacío")
        if criticos and cuerpo[0] & 0x80 and cuerpo[0] & 0x7F not in SUBPAQUETES_CONOCIDOS:
            raise Invalido("subpaquete crítico desconocido")
        out.setdefault(cuerpo[0] & 0x7F, cuerpo[1:])
    return out


def _mpi(datos: bytes, i: int):
    bits = int.from_bytes(_tomar(datos, i, 2), "big")
    n = (bits + 7) // 8
    return _tomar(datos, i + 2, n), i + 2 + n


def _firma(cuerpo: bytes) -> dict:
    if _tomar(cuerpo, 0, 6)[0] != 4:
        raise Invalido("versión de firma no admitida")
    fin = 6 + int.from_bytes(cuerpo[4:6], "big")
    firmados = _subpaquetes(_tomar(cuerpo, 6, fin - 6), criticos=True)
    n = int.from_bytes(_tomar(cuerpo, fin, 2), "big")
    libres = _subpaquetes(_tomar(cuerpo, fin + 2, n))
    i = fin + 2 + n
    emisor = firmados.get(33, b"")[1:] or firmados.get(16) or libres.get(16) or libres.get(33, b"")[1:]
    return {"tipo": cuerpo[1], "algoritmo": cuerpo[2], "hash": cuerpo[3], "firmado": cuerpo[:fin], "sub": firmados, "emisor": emisor,
            "inicio": _tomar(cuerpo, i, 2), "resto": cuerpo[i + 2:]}


def _clave(cuerpo: bytes) -> dict | None:
    """La clave pública principal, o None si es de un tipo que no se admite."""
    if len(cuerpo) < 7 or cuerpo[0] != 4 or cuerpo[5] != EDDSA:
        return None
    n = cuerpo[6]
    if _tomar(cuerpo, 7, n) != OID_ED25519:
        return None
    punto, _ = _mpi(cuerpo, 7 + n)
    if len(punto) != 33 or punto[0] != 0x40:
        return None
    huella = hashlib.sha1(b"\x99" + len(cuerpo).to_bytes(2, "big") + cuerpo).digest()
    return {"publica": punto[1:], "huella": huella, "creada": int.from_bytes(cuerpo[1:5], "big"), "revocada": False, "ultima": -1, "caduca": 0,
            "cuerpo": cuerpo}


def _firma_segura(cuerpo: bytes) -> dict | None:
    """Como `_firma`, pero una firma que no se entiende (versión distinta, subpaquete crítico desconocido, cortada) simplemente no cuenta."""
    try:
        return _firma(cuerpo)
    except (Invalido, IndexError, ValueError):
        return None


def _dato_clave(cuerpo: bytes) -> bytes:
    return b"\x99" + len(cuerpo).to_bytes(2, "big") + cuerpo


def _dato_usuario(uid: bytes) -> bytes:
    return b"\xb4" + len(uid).to_bytes(4, "big") + uid


def _es_de(emisor: bytes, huella: bytes) -> bool:
    """¿El emisor que dice la firma (huella de 20 bytes o identificador de 8) es esta clave?"""
    return (len(emisor) == 20 and emisor == huella) or (len(emisor) == 8 and emisor == huella[-8:])


def _fecha_de(f: dict, tipo: int) -> int:
    v = f["sub"].get(tipo, b"")
    return int.from_bytes(v, "big") if len(v) == 4 else 0


def _firma_buena(f: dict, publica: bytes, prefijo: bytes) -> bool:
    """¿La firma `f` (v4, EdDSA, resumen admitido) verifica con la clave pública `publica` sobre `prefijo` (lo que firma: la clave, o la clave y el usuario)?"""
    if f["algoritmo"] != EDDSA or f["hash"] not in HUELLAS_HASH:
        return False
    try:
        cola = b"\x04\xff" + len(f["firmado"]).to_bytes(4, "big")
        resumen = HUELLAS_HASH[f["hash"]](prefijo + f["firmado"] + cola).digest()
        r, i = _mpi(f["resto"], 0)
        s, _ = _mpi(f["resto"], i)
    except (Invalido, IndexError, ValueError):
        return False
    if resumen[:2] != f["inicio"] or len(r) > 32 or len(s) > 32:
        return False
    return ed25519_valida(publica, resumen, r.rjust(32, b"\0") + s.rjust(32, b"\0"))


def _agrupar(texto: bytes) -> list[dict]:
    """Cada clave principal con sus firmas directas y sus usuarios (con las firmas de cada uno). Las subclaves, los atributos de usuario y sus firmas
    no cuentan; los paquetes de confianza se ignoran."""
    out, grupo, sitio = [], None, None
    for tipo, cuerpo in paquetes(desarmar(texto)):
        if tipo == 12:
            continue
        if tipo == 6:
            k = _clave(cuerpo)
            grupo = {"clave": k, "directas": [], "usuarios": []} if k else None
            sitio = grupo["directas"] if grupo else None
            if grupo:
                out.append(grupo)
        elif tipo == 13 and grupo:
            grupo["usuarios"].append({"uid": cuerpo, "firmas": []})
            sitio = grupo["usuarios"][-1]["firmas"]
        elif tipo == 2:
            f = _firma_segura(cuerpo) if sitio is not None else None
            if f:
                sitio.append(f)
        else:                                         # subclave, atributo de usuario u otra cosa: lo que sigue no se toma
            sitio = None
    unidos = {}                                       # la misma clave dos veces en el archivo (como al importar): se juntan sus firmas
    for g in out:
        previo = unidos.setdefault(g["clave"]["huella"], g)
        if previo is not g:
            previo["directas"] += g["directas"]
            for u in g["usuarios"]:
                igual = next((x for x in previo["usuarios"] if x["uid"] == u["uid"]), None)
                if igual:
                    igual["firmas"] += u["firmas"]
                else:
                    previo["usuarios"].append(u)
    return list(unidos.values())


def _evaluar(g: dict) -> dict | None:
    """Comprueba las autofirmas de una clave (como hace gpg al importarla). La clave, o None si ningún usuario tiene una autofirma válida."""
    k = g["clave"]
    base = _dato_clave(k["cuerpo"])

    def propia(f: dict, prefijo: bytes) -> bool:
        return ((not f["emisor"] or _es_de(f["emisor"], k["huella"])) and _fecha_de(f, 2) >= k["creada"] and _fecha_de(f, 2) > 0
                and _firma_buena(f, k["publica"], prefijo))

    vigentes, usuarios = [], []
    for u in g["usuarios"]:
        pref = base + _dato_usuario(u["uid"])
        certs = [f for f in u["firmas"] if f["tipo"] in (0x10, 0x11, 0x12, 0x13) and propia(f, pref)]
        anuladas = [_fecha_de(f, 2) for f in u["firmas"] if f["tipo"] == 0x30 and propia(f, pref)]
        valido = bool(certs) and not (anuladas and max(anuladas) >= max(_fecha_de(f, 2) for f in certs))
        usuarios.append({"uid": u["uid"], "firmas": u["firmas"], "valido": valido})
        if valido:
            vigentes += certs
    if not vigentes:
        return None
    vigentes += [f for f in g["directas"] if f["tipo"] == 0x1F and propia(f, base)]
    k = dict(k, usuarios=usuarios)
    k["revocada"] = any(f["tipo"] == 0x20 and propia(f, base) for f in g["directas"])
    for f in vigentes:
        creada = _fecha_de(f, 2)
        if creada >= k["ultima"]:                     # manda la autofirma válida más reciente
            dura = _fecha_de(f, 9)
            k.update(ultima=creada, caduca=k["creada"] + dura if dura else 0)
    return k


def claves(texto: bytes) -> list[dict]:
    """Las claves principales del archivo con su caducidad y revocación. Las autofirmas se comprueban con la criptografía, como hace gpg al importar:
    una autofirma que no vale se ignora, y una clave sin ningún usuario con autofirma válida no cuenta. Cada clave trae también `usuarios`."""
    return [k for k in (_evaluar(g) for g in _agrupar(texto)) if k]


def _vigente(k: dict, ahora: float) -> bool:
    return not k["revocada"] and not (k["caduca"] and k["caduca"] <= ahora)


def _certifica(f: dict, certificador: dict, k: dict, u: dict, ahora: float) -> bool:
    """¿`f` es una certificación vigente de `certificador` sobre el usuario `u` de la clave `k`, que nadie anuló?"""
    if f["tipo"] not in (0x10, 0x11, 0x12, 0x13) or not f["emisor"] or not _es_de(f["emisor"], certificador["huella"]):
        return False
    creada, dura = _fecha_de(f, 2), _fecha_de(f, 3)
    if not creada or creada < certificador["creada"] or creada < k["creada"] or creada > ahora or (dura and creada + dura <= ahora):
        return False
    prefijo = _dato_clave(k["cuerpo"]) + _dato_usuario(u["uid"])
    if not _firma_buena(f, certificador["publica"], prefijo):
        return False
    for a in u["firmas"]:                             # la anulación (0x30) del mismo certificador, igual o más reciente, la deja sin efecto
        if (a["tipo"] == 0x30 and a["emisor"] and _es_de(a["emisor"], certificador["huella"]) and _fecha_de(a, 2) >= creada
                and _firma_buena(a, certificador["publica"], prefijo)):
            return False
    return True


def continuidad(instalado: bytes, nuevo: bytes, ahora: float | None = None) -> tuple[bool, str]:
    """(válida, motivo). ¿Puede un equipo que tiene el archivo de claves `instalado` aceptar `nuevo` como su archivo de claves?

    Sí si `nuevo` trae al menos una clave vigente y cada clave suya que el equipo aún no conoce viene certificada (firma 0x10 a 0x13 sobre uno de sus
    usuarios) por una clave vigente de `instalado`. Las claves que ya estaban pueden cambiar sus autofirmas (renovar la caducidad, revocarse) y se
    pueden quitar claves. Así una publicación alterada no puede traer claves propias, pero la clave del autor puede rotarse."""
    ahora = time.time() if ahora is None else ahora
    try:
        viejas = claves(instalado)
    except (Invalido, IndexError, ValueError):
        viejas = []
    if not viejas:
        return False, "la clave de firma instalada en este equipo no es válida"
    try:
        nuevas = claves(nuevo)
    except (Invalido, IndexError, ValueError):
        return False, "el archivo de claves de la versión nueva está dañado"
    if not any(_vigente(k, ahora) for k in nuevas):
        return False, "no trae ninguna clave de firma vigente (este equipo no podría comprobar más actualizaciones)"
    certificadores = [k for k in viejas if _vigente(k, ahora)]
    conocidas = {k["huella"] for k in viejas}
    for k in nuevas:
        if k["huella"] in conocidas:
            continue
        if not any(_certifica(f, c, k, u, ahora) for u in k["usuarios"] if u["valido"] for f in u["firmas"] for c in certificadores):
            return False, f"trae una clave nueva ({k['huella'].hex().upper()}) que no viene certificada por ninguna clave vigente de este equipo"
    return True, ""


def verificar(datos: bytes, firma: bytes, clave: bytes, ahora: float | None = None) -> tuple[bool, str]:
    """(válida, motivo). Válida si al menos una firma de `firma` es de una clave vigente de `clave` (que puede traer varias) y verifica `datos`
    exactamente, y ninguna firma hecha por una clave de `clave` falla. Las firmas de claves que no están en `clave` se ignoran."""
    ahora = time.time() if ahora is None else ahora
    valida = False
    try:
        disponibles = claves(clave)
        if not disponibles:
            return False, "la clave pública instalada no es válida"
        for tipo, cuerpo in paquetes(desarmar(firma)):
            if tipo != 2:
                continue
            f = _firma(cuerpo)
            if f["tipo"] != 0 or f["algoritmo"] != EDDSA or f["hash"] not in HUELLAS_HASH:
                continue
            duenas = [k for k in disponibles if f["emisor"] and k["huella"].endswith(f["emisor"])]
            if not duenas:
                continue                                  # firma de una clave que no está en el archivo: ni cuenta ni estorba
            creada = int.from_bytes(f["sub"].get(2, b""), "big")
            dura = int.from_bytes(f["sub"].get(3, b""), "big")
            if not creada or (dura and creada + dura <= ahora):
                return False, "una de las firmas está caducada o sin fecha"
            cola = b"\x04\xff" + len(f["firmado"]).to_bytes(4, "big")
            resumen = HUELLAS_HASH[f["hash"]](datos + f["firmado"] + cola).digest()
            r, i = _mpi(f["resto"], 0)
            s, _ = _mpi(f["resto"], i)
            if resumen[:2] != f["inicio"] or len(r) > 32 or len(s) > 32:
                return False, "la firma NO es válida o no es de la clave de Sentinel"
            for k in duenas:
                if k["revocada"] or (k["caduca"] and k["caduca"] <= ahora):
                    return False, "la clave que hizo una de las firmas está revocada o caducada"
                if creada < k["creada"]:
                    return False, "una firma es anterior a la creación de su clave"
                if not ed25519_valida(k["publica"], resumen, r.rjust(32, b"\0") + s.rjust(32, b"\0")):
                    return False, "la firma NO es válida o no es de la clave de Sentinel"
            valida = True
    except (Invalido, IndexError, ValueError):
        return False, "la firma o la clave están dañadas"
    if valida:
        return True, "firma verificada"
    return False, "la firma NO es válida o no es de la clave de Sentinel"
