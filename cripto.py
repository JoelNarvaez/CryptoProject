# Funciones de cifrado y hashes que usan el emisor y el receptor.
# Los archivos se procesan por bloques de 1 MB para aguantar archivos de hasta 1 GB
# sin llenar la memoria RAM.

import ctypes
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import padding as relleno_rsa
from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia

BLOQUE = 1024 * 1024  # 1 MB


# ------------------------- HASHES -------------------------

def hash_de_archivo(ruta, algoritmo):
    # Lee el archivo por bloques y va alimentando el hash
    with open(ruta, "rb") as archivo:
        while True:
            bloque = archivo.read(BLOQUE)
            if not bloque:
                break
            algoritmo.update(bloque)
    return algoritmo.hexdigest()


def sha384_mensaje(ruta, nombre_archivo, es_texto):
    # SHA-384 del mensaje original JUNTO con su nombre y su tipo (texto o archivo).
    # El nombre y el tipo viajan cifrados (meta_cifrada); al meterlos tambien en este hash,
    # el paso 13 confirma que llegaron igual que como salieron.
    algoritmo = hashlib.sha384()
    algoritmo.update(json.dumps([nombre_archivo, es_texto]).encode() + b"\n")
    return hash_de_archivo(ruta, algoritmo)


def sha512_archivo(ruta):
    return hash_de_archivo(ruta, hashlib.sha512())


def blake2(datos):
    return hashlib.blake2b(datos).hexdigest()


def huella(llave_publica_texto):
    # Resumen corto de la llave publica (para mostrarla y compararla sin pegar todo el PEM)
    resumen = hashlib.sha256(llave_publica_texto.encode()).hexdigest()[:24].upper()
    return ":".join(resumen[i:i + 2] for i in range(0, len(resumen), 2))


# ------------------------- PASSWORD DEL USUARIO -------------------------

def derivar_llave(password_usuario):
    # El password que escribe el usuario NUNCA se usa directo.
    # Se mezcla con una "sal" aleatoria usando PBKDF2 (200,000 vueltas de SHA-256)
    # y el resultado es la llave de Camellia (32 bytes = 256 bits).
    # Como la sal cambia en cada envio, la llave sale distinta aunque el password sea el mismo.
    sal = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=sal, iterations=200_000)
    return kdf.derive(password_usuario.encode())


# ------------------------- CAMELLIA (simetrico) -------------------------

def cifrar_archivo_camellia(ruta_entrada, ruta_salida, llave):
    # El IV es un valor aleatorio de 16 bytes que se escribe al inicio del archivo cifrado
    iv = os.urandom(16)
    cifrador = Cipher(Camellia(llave), modes.CBC(iv)).encryptor()
    # Camellia cifra en bloques de 16 bytes, asi que al final se rellena (PKCS7)
    rellenador = padding.PKCS7(128).padder()

    with open(ruta_entrada, "rb") as entrada, open(ruta_salida, "wb") as salida:
        salida.write(iv)
        while True:
            bloque = entrada.read(BLOQUE)
            if not bloque:
                break
            salida.write(cifrador.update(rellenador.update(bloque)))
        salida.write(cifrador.update(rellenador.finalize()) + cifrador.finalize())


def descifrar_archivo_camellia(ruta_entrada, ruta_salida, llave):
    with open(ruta_entrada, "rb") as entrada, open(ruta_salida, "wb") as salida:
        iv = entrada.read(16)
        descifrador = Cipher(Camellia(llave), modes.CBC(iv)).decryptor()
        quitador = padding.PKCS7(128).unpadder()  # quita el relleno que se puso al cifrar
        while True:
            bloque = entrada.read(BLOQUE)
            if not bloque:
                break
            salida.write(quitador.update(descifrador.update(bloque)))
        salida.write(quitador.update(descifrador.finalize()) + quitador.finalize())


def cifrar_bytes_camellia(datos, llave):
    # Igual que con archivos, pero para datos chicos en memoria (el nombre y el tipo del mensaje)
    iv = os.urandom(16)
    cifrador = Cipher(Camellia(llave), modes.CBC(iv)).encryptor()
    rellenador = padding.PKCS7(128).padder()
    return iv + cifrador.update(rellenador.update(datos) + rellenador.finalize()) + cifrador.finalize()


def descifrar_bytes_camellia(datos_cifrados, llave):
    descifrador = Cipher(Camellia(llave), modes.CBC(datos_cifrados[:16])).decryptor()
    quitador = padding.PKCS7(128).unpadder()
    return quitador.update(descifrador.update(datos_cifrados[16:]) + descifrador.finalize()) + quitador.finalize()


# ------------------------- RSA (asimetrico) -------------------------
# La llave PUBLICA cifra y solo la llave PRIVADA puede descifrar.

# Configuracion de RSA (OAEP con SHA-256), igual para cifrar y descifrar
RELLENO_RSA = relleno_rsa.OAEP(
    mgf=relleno_rsa.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


# ------------------------- LLAVE PRIVADA EN DISCO -------------------------
# La llave privada se guarda cifrada con DPAPI de Windows: solo el mismo usuario de Windows,
# en la misma PC, la puede abrir. Si alguien copia el archivo a otra PC, no le sirve.

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(datos, proteger):
    entrada_buffer = ctypes.create_string_buffer(datos, len(datos))
    entrada = _Blob(len(datos), ctypes.cast(entrada_buffer, ctypes.POINTER(ctypes.c_char)))
    salida = _Blob()
    funcion = ctypes.windll.crypt32.CryptProtectData if proteger else ctypes.windll.crypt32.CryptUnprotectData
    if not funcion(ctypes.byref(entrada), None, None, None, None, 0, ctypes.byref(salida)):
        raise OSError("DPAPI no pudo procesar la llave")
    try:
        return ctypes.string_at(salida.pbData, salida.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(salida.pbData)


def _proteger(datos):
    return _dpapi(datos, True) if os.name == "nt" else datos


def _desproteger(datos):
    return _dpapi(datos, False) if os.name == "nt" else datos


def cargar_llaves(archivo_privada):
    # Si ya existe la llave privada la lee; si no existe o esta danada, crea una nueva.
    # La llave vieja sin proteger (llave_privada.pem) se borra: estuvo en el historial de git,
    # asi que ya no es secreta y hay que usar una nueva.
    vieja = os.path.join(os.path.dirname(archivo_privada), "llave_privada.pem")
    if os.path.exists(vieja):
        os.remove(vieja)

    try:
        with open(archivo_privada, "rb") as archivo:
            llave_privada = serialization.load_pem_private_key(_desproteger(archivo.read()), password=None)
    except Exception:
        llave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = llave_privada.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        # Se escribe primero a un temporal y luego se reemplaza, para no dejar un archivo a medias
        with open(archivo_privada + ".tmp", "wb") as archivo:
            archivo.write(_proteger(pem))
        os.replace(archivo_privada + ".tmp", archivo_privada)

    # La llave publica se saca de la privada y se pasa a texto para enviarla
    llave_publica_texto = llave_privada.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    return llave_privada, llave_publica_texto


def cifrar_rsa(datos, llave_publica_texto):
    llave_publica = serialization.load_pem_public_key(llave_publica_texto.encode())
    return llave_publica.encrypt(datos, RELLENO_RSA)


def descifrar_rsa(datos_cifrados, llave_privada):
    return llave_privada.decrypt(datos_cifrados, RELLENO_RSA)


# ------------------------- FIRMA DIGITAL (RSA-PSS) -------------------------
# El emisor firma con SU llave privada y el receptor verifica con la llave publica del emisor.
# Asi el receptor sabe QUIEN mando el paquete y que nadie cambio nada de lo firmado.

RELLENO_FIRMA = relleno_rsa.PSS(mgf=relleno_rsa.MGF1(hashes.SHA256()), salt_length=relleno_rsa.PSS.MAX_LENGTH)


def firmar(datos, llave_privada):
    return llave_privada.sign(datos, RELLENO_FIRMA, hashes.SHA256())


def firma_valida(datos, firma, llave_publica_texto):
    try:
        llave_publica = serialization.load_pem_public_key(llave_publica_texto.encode())
        llave_publica.verify(firma, datos, RELLENO_FIRMA, hashes.SHA256())
        return True
    except Exception:
        return False
