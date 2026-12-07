# Funciones de cifrado y hashes que usan el emisor y el receptor.
# Los archivos se procesan por bloques de 1 MB para aguantar archivos de hasta 1 GB
# sin llenar la memoria RAM.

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
    # El nombre y el tipo viajan sin cifrar en el encabezado; al meterlos en este hash,
    # si alguien los cambia en el camino, el paso 13 lo detecta.
    # El atacante no puede recalcular este hash porque no conoce el mensaje original.
    algoritmo = hashlib.sha384()
    algoritmo.update(json.dumps([nombre_archivo, es_texto]).encode() + b"\n")
    return hash_de_archivo(ruta, algoritmo)


def sha512_archivo(ruta):
    return hash_de_archivo(ruta, hashlib.sha512())


def blake2(datos):
    return hashlib.blake2b(datos).hexdigest()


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


# ------------------------- RSA (asimetrico) -------------------------
# La llave PUBLICA cifra y solo la llave PRIVADA puede descifrar.

# Configuracion de RSA (OAEP con SHA-256), igual para cifrar y descifrar
RELLENO_RSA = relleno_rsa.OAEP(
    mgf=relleno_rsa.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


def cargar_llaves(archivo_privada):
    # Si ya existe la llave privada la lee; si no existe o esta danada, crea una nueva
    try:
        with open(archivo_privada, "rb") as archivo:
            llave_privada = serialization.load_pem_private_key(archivo.read(), password=None)
    except Exception:
        llave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(archivo_privada, "wb") as archivo:
            archivo.write(llave_privada.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))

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
