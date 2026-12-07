# CryptoLink - PROXY ATACANTE (solo para pruebas del equipo)
#
# Simula lo que va a hacer el profe: se pone en medio del emisor y el receptor,
# altera el paquete y se lo pasa al receptor. Sirve para comprobar que el receptor
# detecta la alteracion, borra todo y pide que se repita la comunicacion.
#
#     EMISOR  --(IP de esta PC)-->  PROXY  --(IP del receptor)-->  RECEPTOR
#
# Uso, en la PC que hace de "profe":
#     python pruebas\proxy_atacante.py
#
# Requisitos:
#   - El emisor escribe la IP de ESTA PC (no la del receptor) y debe tener registrada su MAC.
#   - El receptor debe tener registrada la MAC de ESTA PC (ve la conexion como si viniera de aqui).
#   - En esta PC no debe estar iniciado el receptor: los dos usan el puerto 5050.

import argparse
import hashlib
import ipaddress
import json
import os
import random
import shutil
import socket
import sys
import tempfile
import time

# Para el ataque 9 el proxy arma un paquete falso con las mismas funciones del proyecto
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

PUERTO = 5050
TIEMPO_ESPERA = 120
BLOQUE = 1024 * 1024
TAMANO_MAXIMO_ENCABEZADO = 1024 * 1024

# opcion: (que hace, que deberia pasar en el receptor)
ATAQUES = {
    "0": ("Sin ataque, solo reenviar", "Llega normal: SISTEMA LISTO"),
    "1": ("Alterar el password cifrado", "Lo detecta el paso 9 (BLAKE2)"),
    "2": ("Alterar un byte al azar del mensaje cifrado", "Lo detecta el paso 11 (SHA-512)"),
    "3": ("Alterar el mensaje cifrado y recalcular su SHA-512", "Lo detecta la firma del emisor"),
    "4": ("Alterar el SHA-384 que viaja en el encabezado", "Lo detecta la firma del emisor"),
    "5": ("Romper el encabezado (mandar basura)", "El receptor dice que el paquete llego danado"),
    "6": ("Cambiar la llave publica por una del atacante",
          "El emisor lo detecta si ya conocia la llave; si es la primera vez, falla el paso 12"),
    "7": ("Alterar el nombre/tipo cifrado (meta_cifrada)", "Lo detecta la firma del emisor"),
    "8": ("Repetir: reenviar una copia del paquete despues", "El original llega bien; la copia se rechaza"),
    "9": ("Paquete falso completo, firmado por el atacante",
          "El original llega bien; el falso se rechaza (llave del emisor desconocida)"),
}


def huella(llave_publica_texto):
    # Igual que en app.py, para poder comparar con lo que muestra la interfaz
    resumen = hashlib.sha256(llave_publica_texto.encode()).hexdigest()[:24].upper()
    return ":".join(resumen[i:i + 2] for i in range(0, len(resumen), 2))


def llave_del_atacante():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def sha512_archivo(ruta):
    h = hashlib.sha512()
    with open(ruta, "rb") as archivo:
        for bloque in iter(lambda: archivo.read(BLOQUE), b""):
            h.update(bloque)
    return h.hexdigest()


def invertir_byte(ruta, posicion):
    # Cambia un bit del byte indicado, como lo haria alguien que manipula el paquete
    with open(ruta, "r+b") as archivo:
        archivo.seek(posicion)
        original = archivo.read(1)
        archivo.seek(posicion)
        archivo.write(bytes([original[0] ^ 1]))


def alterar_paquete(ataque, encabezado, ruta_datos):
    # Devuelve la linea de encabezado (bytes) que se le manda al receptor
    tamano = os.path.getsize(ruta_datos)

    if ataque == "1":
        password = bytearray.fromhex(encabezado["password_cifrado"])
        password[0] ^= 1
        encabezado["password_cifrado"] = password.hex()
        print("  *** Se altero el primer byte del password cifrado")

    elif ataque == "2" and tamano:
        posicion = random.randrange(tamano)
        invertir_byte(ruta_datos, posicion)
        print(f"  *** Se altero el byte {posicion:,} de {tamano:,} del mensaje cifrado")

    elif ataque == "3" and tamano:
        # Se cambia el primer byte (es parte del IV), asi el descifrado "funciona"
        # pero el primer byte del original sale distinto. Luego se tapa el rastro en el SHA-512.
        invertir_byte(ruta_datos, 0)
        encabezado["hash_sha512"] = sha512_archivo(ruta_datos)
        print("  *** Se altero el mensaje cifrado y se recalculo su SHA-512")

    elif ataque == "4":
        h = encabezado["hash_sha384"]
        encabezado["hash_sha384"] = h[:-1] + ("0" if h[-1] != "0" else "1")
        print("  *** Se cambio el SHA-384 que venia en el encabezado")

    elif ataque == "5":
        print("  *** Se reemplazo el encabezado por basura")
        return b"#### ENCABEZADO ALTERADO POR EL ATACANTE ####\n"

    elif ataque == "7":
        # El nombre y el tipo ya no viajan visibles: solo se puede alterar su version cifrada
        meta = bytearray.fromhex(encabezado["meta_cifrada"])
        meta[0] ^= 1
        encabezado["meta_cifrada"] = meta.hex()
        print("  *** Se altero el nombre/tipo cifrado (meta_cifrada)")

    return (json.dumps(encabezado) + "\n").encode()


def paquete_falso(llave_receptor):
    # Lo que haria un atacante que conoce la llave publica del receptor (es publica):
    # arma un paquete completo con SU contenido, SU llave y SUS hashes, y lo firma con SU llave privada.
    import cripto
    import seguridad
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    publica = privada.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    carpeta = tempfile.mkdtemp()
    ruta_original = os.path.join(carpeta, "falso.txt")
    ruta_cifrado = os.path.join(carpeta, "falso.cifrado")
    with open(ruta_original, "wb") as archivo:
        archivo.write(b"MENSAJE FALSO DEL ATACANTE")

    llave = os.urandom(32)
    cripto.cifrar_archivo_camellia(ruta_original, ruta_cifrado, llave)
    password_cifrado = cripto.cifrar_rsa(llave, llave_receptor)
    encabezado = {
        "tipo": "paquete",
        "meta_cifrada": seguridad.cifrar_meta("", True, llave).hex(),
        "password_cifrado": password_cifrado.hex(),
        "hash_sha384": cripto.sha384_mensaje(ruta_original, "", True),
        "hash_sha512": cripto.sha512_archivo(ruta_cifrado),
        "hash_blake2": cripto.blake2(password_cifrado),
    }
    seguridad.firmar_encabezado(encabezado, privada, publica)
    return (json.dumps(encabezado) + "\n").encode(), ruta_cifrado, carpeta


def reenviar_al_receptor(destino, puerto, linea, ruta_datos):
    # Manda el encabezado y los datos al receptor y regresa su respuesta tal cual (bytes)
    with socket.create_connection((destino, puerto), timeout=TIEMPO_ESPERA) as conexion:
        conexion.sendall(linea)
        with open(ruta_datos, "rb") as archivo:
            conexion.sendfile(archivo)
        conexion.shutdown(socket.SHUT_WR)
        partes = []
        while True:
            parte = conexion.recv(65536)
            if not parte:
                break
            partes.append(parte)
        return b"".join(partes)


def atender(cliente, origen, config, estado):
    cliente.settimeout(TIEMPO_ESPERA)
    lector = cliente.makefile("rb")
    linea = lector.readline(TAMANO_MAXIMO_ENCABEZADO)
    try:
        encabezado = json.loads(linea)
    except Exception:
        encabezado = None
    tipo = encabezado.get("tipo") if isinstance(encabezado, dict) else None

    # Ataca todos los paquetes, o solo hasta que pase el primero
    atacar = config.ataque != "0" and (config.aplicar == "todos" or estado["paquetes"] == 0)

    with tempfile.TemporaryDirectory() as carpeta:
        # Lo que venga despues del encabezado (el archivo cifrado) se guarda en disco
        ruta_datos = os.path.join(carpeta, "datos")
        with open(ruta_datos, "wb") as archivo:
            shutil.copyfileobj(lector, archivo, BLOQUE)

        if tipo == "pedir_llave":
            print(f"\n{origen} pidio la llave publica -> se la pido al receptor")
        elif tipo == "paquete":
            estado["paquetes"] += 1
            print(f"\nPaquete #{estado['paquetes']} de {origen}: "
                  f"{os.path.getsize(ruta_datos):,} bytes cifrados")
            if atacar and config.ataque in ("1", "2", "3", "4", "5", "7"):
                linea = alterar_paquete(config.ataque, encabezado, ruta_datos)
            else:
                print("  Se reenvia sin cambios")
        else:
            print(f"\nConexion de {origen} con un encabezado que no se entiende; se reenvia igual")

        try:
            respuesta = reenviar_al_receptor(config.receptor, config.puerto_receptor, linea, ruta_datos)
        except Exception as error:
            print("  No se pudo conectar con el receptor:", error)
            respuesta = json.dumps({"estado": f"El proxy no pudo conectar con el receptor: {error}",
                                    "reenviar": False}).encode()

        # Ataques 8 y 9: el paquete real ya paso; ahora el atacante manda uno extra por su cuenta
        if tipo == "paquete" and atacar and config.ataque in ("8", "9"):
            mostrar_respuesta("  Respuesta al paquete REAL:", respuesta)
            time.sleep(1)
            try:
                if config.ataque == "8":
                    print("  *** Se manda OTRA VEZ la misma copia del paquete (replay)")
                    extra = reenviar_al_receptor(config.receptor, config.puerto_receptor, linea, ruta_datos)
                elif estado.get("llave_receptor"):
                    print("  *** Se manda un paquete FALSO firmado con la llave del atacante")
                    linea_falsa, ruta_falsa, carpeta_falsa = paquete_falso(estado["llave_receptor"])
                    try:
                        extra = reenviar_al_receptor(config.receptor, config.puerto_receptor, linea_falsa, ruta_falsa)
                    finally:
                        shutil.rmtree(carpeta_falsa, ignore_errors=True)
                else:
                    extra = b'{"estado": "No se conocia la llave del receptor"}'
                mostrar_respuesta("  Respuesta al paquete del ATACANTE:", extra)
            except Exception as error:
                print("  No se pudo mandar el paquete extra:", error)

    # Ataque 6: el emisor recibe la llave del atacante en lugar de la del receptor
    if tipo == "pedir_llave":
        try:
            datos = json.loads(respuesta)
        except Exception:
            datos = {}
        if "llave_publica" in datos:
            estado["llave_receptor"] = datos["llave_publica"]
            print("  Huella de la llave REAL del receptor:", huella(datos["llave_publica"]))
            if atacar and config.ataque == "6":
                datos["llave_publica"] = estado["llave_falsa"]
                respuesta = json.dumps(datos).encode()
                print("  *** Se le entrego al emisor la llave FALSA:", huella(estado["llave_falsa"]))
        else:
            print("  Respuesta del receptor:", datos.get("estado", respuesta[:200]))
    elif not (tipo == "paquete" and atacar and config.ataque in ("8", "9")):
        mostrar_respuesta("  Respuesta del receptor:", respuesta)

    cliente.sendall(respuesta)


def mostrar_respuesta(titulo, respuesta):
    try:
        print(titulo, json.loads(respuesta).get("estado"))
    except Exception:
        print(titulo, "(no es JSON)", respuesta[:200])


def preguntar(config):
    if not config.receptor:
        while True:
            ip = input("IP del receptor real: ").strip()
            try:
                ipaddress.ip_address(ip)
                config.receptor = ip
                break
            except ValueError:
                print("Esa IP no es valida. Ejemplo: 192.168.43.20")

    if config.ataque not in ATAQUES:
        print("\nQue ataque quieres hacer?")
        for opcion, (texto, efecto) in ATAQUES.items():
            print(f"  {opcion}) {texto:<52} -> {efecto}")
        while config.ataque not in ATAQUES:
            config.ataque = input("Opcion: ").strip()

    if config.ataque != "0" and config.aplicar not in ("primero", "todos"):
        print("\nA que paquetes se aplica?")
        print("  1) Solo al primero  (el emisor reintenta y el segundo llega bien)")
        print("  2) A todos          (los 3 intentos fallan y el mensaje no se entrega)")
        opcion = ""
        while opcion not in ("1", "2"):
            opcion = input("Opcion: ").strip()
        config.aplicar = "primero" if opcion == "1" else "todos"


def main():
    parser = argparse.ArgumentParser(description="Proxy atacante para probar CryptoLink")
    parser.add_argument("--receptor", help="IP del receptor real")
    parser.add_argument("--ataque", help="Numero de ataque (0 a 9)")
    parser.add_argument("--aplicar", choices=["primero", "todos"], help="A que paquetes se aplica")
    parser.add_argument("--escuchar", default="0.0.0.0", help="IP donde escucha el proxy")
    parser.add_argument("--puerto", type=int, default=PUERTO, help="Puerto donde escucha el proxy")
    parser.add_argument("--puerto-receptor", type=int, default=PUERTO, help="Puerto del receptor")
    config = parser.parse_args()

    print("=========== CryptoLink - PROXY ATACANTE (pruebas) ===========")
    preguntar(config)

    estado = {"paquetes": 0, "llave_falsa": llave_del_atacante() if config.ataque == "6" else None}

    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        servidor.bind((config.escuchar, config.puerto))
    except OSError:
        print(f"El puerto {config.puerto} esta ocupado. Cierra el receptor de esta PC y vuelve a intentar.")
        return
    servidor.listen()
    servidor.settimeout(1)  # asi Ctrl+C lo detiene

    print(f"\nAtaque: {ATAQUES[config.ataque][0]}"
          + (f" ({'solo el primer paquete' if config.aplicar == 'primero' else 'todos los paquetes'})"
             if config.ataque != "0" else ""))
    print(f"Escuchando en el puerto {config.puerto} y reenviando a {config.receptor}:{config.puerto_receptor}")
    print("El emisor debe escribir la IP de ESTA PC. (Ctrl+C para detener)")

    try:
        while True:
            try:
                cliente, direccion = servidor.accept()
            except socket.timeout:
                continue
            try:
                atender(cliente, direccion[0], config, estado)
            except Exception as error:
                print("  Error con la conexion de", direccion[0], "-", error)
            finally:
                cliente.close()
    except KeyboardInterrupt:
        print("\nProxy detenido.")
    finally:
        servidor.close()


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nProxy detenido.")
