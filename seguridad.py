# Protecciones que comparten el emisor, el receptor y la interfaz grafica:
#   - Firma digital del encabezado (quien lo mando y que nadie lo cambio)
#   - Fecha e identificador unico de cada paquete (para que no se pueda repetir uno viejo)
#   - Limites de tamano y de tiempo al recibir (para que no se pueda trabar el receptor)
#   - Nombre seguro para guardar el archivo recibido sin pisar otros archivos

import json
import os
import re
import tempfile
import threading
import time

import cripto

VIGENCIA = 10 * 60  # segundos que un paquete es valido (tolera relojes un poco desfasados)
TAMANO_MAXIMO = 1024 * 1024 * 1024  # 1 GB de mensaje original
TAMANO_MAXIMO_CIFRADO = TAMANO_MAXIMO + 32  # + IV (16) + relleno (hasta 16)
TIEMPO_MAXIMO_PAQUETE = 30 * 60  # segundos maximos para recibir un paquete completo


# ------------------------- FIRMA DEL ENCABEZADO -------------------------

def _datos_a_firmar(encabezado):
    # Se firma TODO el encabezado menos la firma misma, en un orden fijo
    campos = {clave: valor for clave, valor in encabezado.items() if clave != "firma"}
    return json.dumps(campos, sort_keys=True).encode()


def firmar_encabezado(encabezado, llave_privada, llave_publica_texto):
    # Agrega la llave publica del emisor, la fecha, un id unico y la firma
    encabezado["llave_publica_emisor"] = llave_publica_texto
    encabezado["fecha"] = int(time.time())
    encabezado["id"] = os.urandom(16).hex()
    encabezado["firma"] = cripto.firmar(_datos_a_firmar(encabezado), llave_privada).hex()
    return encabezado


def firma_correcta(encabezado):
    try:
        firma = bytes.fromhex(encabezado["firma"])
        llave = encabezado["llave_publica_emisor"]
    except Exception:
        return False
    return isinstance(llave, str) and cripto.firma_valida(_datos_a_firmar(encabezado), firma, llave)


# ------------------------- NOMBRE Y TIPO CIFRADOS -------------------------

def cifrar_meta(nombre_archivo, es_texto, llave):
    # El nombre del archivo y si es texto viajan cifrados con la misma llave de Camellia
    return cripto.cifrar_bytes_camellia(
        json.dumps({"nombre_archivo": nombre_archivo, "es_texto": es_texto}).encode(), llave)


def descifrar_meta(meta_cifrada, llave):
    # Devuelve (nombre_archivo, es_texto). Lanza error si no se puede descifrar o viene mal.
    meta = json.loads(cripto.descifrar_bytes_camellia(meta_cifrada, llave))
    nombre_archivo, es_texto = meta["nombre_archivo"], meta["es_texto"]
    if not isinstance(nombre_archivo, str) or not isinstance(es_texto, bool):
        raise ValueError("nombre o tipo invalido")
    return nombre_archivo, es_texto


# ------------------------- PAQUETES REPETIDOS (REPLAY) -------------------------

class RegistroIds:
    # Guarda los id de los paquetes ya recibidos durante su vigencia (tambien en disco,
    # asi un paquete viejo no se puede repetir aunque se reinicie el receptor)

    def __init__(self, ruta):
        self._ruta = ruta
        self._candado = threading.Lock()
        try:
            with open(ruta, "r") as archivo:
                self._ids = {str(k): int(v) for k, v in json.load(archivo).items()}
        except Exception:
            self._ids = {}

    def es_nuevo(self, id_paquete, fecha):
        # Devuelve True y lo anota si nunca se habia visto; False si es repetido
        with self._candado:
            ahora = time.time()
            self._ids = {k: v for k, v in self._ids.items() if ahora - v <= 2 * VIGENCIA}
            if id_paquete in self._ids:
                return False
            self._ids[id_paquete] = fecha
            with open(self._ruta, "w") as archivo:
                json.dump(self._ids, archivo)
            return True


def revisar_autenticidad(encabezado, mac, registro_ids, revisar_llave):
    # Revisa firma, llave conocida, vigencia y que no sea repetido.
    # Devuelve (None, None) si todo esta bien, o (mensaje de error, reenviar).
    if not firma_correcta(encabezado):
        return "ALERTA: la firma del emisor no es valida (el paquete fue alterado o es falso)", True

    if revisar_llave(mac, encabezado["llave_publica_emisor"]) not in ("nueva", "igual"):
        return ("ALERTA: la llave del emisor no es la que se conocia para su MAC (posible suplantacion). "
                "Si el emisor cambio su llave a proposito, borra su MAC y registrala otra vez"), False

    fecha = encabezado.get("fecha")
    id_paquete = encabezado.get("id")
    if not isinstance(fecha, int) or not isinstance(id_paquete, str) or abs(time.time() - fecha) > VIGENCIA:
        return "ALERTA: el paquete esta vencido (posible repeticion) o los relojes de las PCs no coinciden", False
    if not registro_ids.es_nuevo(id_paquete, fecha):
        return "ALERTA: este paquete ya se habia recibido antes (ataque de repeticion)", False

    return None, None


# ------------------------- RECEPCION CON LIMITES -------------------------

class PaqueteDemasiadoGrande(Exception):
    pass


def rutas_de_paquete(carpeta):
    # Archivos propios de cada conexion (asi dos paquetes al mismo tiempo no se mezclan)
    descriptor, ruta_cifrado = tempfile.mkstemp(prefix="paquete_", suffix=".cifrado", dir=carpeta)
    os.close(descriptor)
    return ruta_cifrado, ruta_cifrado[:-len(".cifrado")] + ".tmp"


def copiar_con_limite(lector, ruta_salida, limite=TAMANO_MAXIMO_CIFRADO, tiempo_maximo=TIEMPO_MAXIMO_PAQUETE,
                      al_avanzar=None):
    # Igual que shutil.copyfileobj, pero corta si llega mas de lo permitido o si tarda demasiado
    inicio = time.time()
    total = 0
    with open(ruta_salida, "wb") as salida:
        while True:
            bloque = lector.read(cripto.BLOQUE)
            if not bloque:
                return total
            total += len(bloque)
            if total > limite:
                raise PaqueteDemasiadoGrande("el paquete es mas grande de lo permitido")
            if time.time() - inicio > tiempo_maximo:
                raise TimeoutError("el paquete tardo demasiado en llegar")
            salida.write(bloque)
            if al_avanzar:
                al_avanzar(total)


def descartar(conexion, limite=1024 * 1024):
    # Lee y tira lo que mando una conexion rechazada, pero solo hasta cierto limite
    conexion.settimeout(5)
    total = 0
    try:
        while total < limite:
            parte = conexion.recv(65536)
            if not parte:
                break
            total += len(parte)
    except OSError:
        pass


# ------------------------- GUARDAR EL ARCHIVO RECIBIDO -------------------------

RESERVADOS = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def nombre_seguro(nombre):
    # Quita carpetas, caracteres que Windows no permite (incluido ":" de los flujos alternos)
    # y nombres reservados como CON o NUL
    nombre = re.split(r"[\\/]", str(nombre))[-1]
    nombre = re.sub(r'[<>:"|?*\x00-\x1f]', "_", nombre).strip(" .")
    if nombre.split(".")[0].upper() in RESERVADOS:
        nombre = "_" + nombre
    return nombre[:200] or "archivo_recibido"


def guardar_sin_sobrescribir(ruta_origen, carpeta, nombre):
    # Mueve el archivo a la carpeta; si ya existe uno con ese nombre usa "nombre (1).ext", "(2)"...
    base, extension = os.path.splitext(nombre_seguro(nombre))
    for numero in range(0, 1000):
        candidato = os.path.join(carpeta, base + (f" ({numero})" if numero else "") + extension)
        try:
            os.rename(ruta_origen, candidato)  # en Windows falla si ya existe, asi no se pisa nada
            return candidato
        except FileExistsError:
            continue
    raise OSError("no se encontro un nombre libre para guardar el archivo")
