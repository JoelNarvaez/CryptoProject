# CryptoLink - RECEPTOR
# Espera paquetes del emisor, los valida y los descifra.
# Si algo viene mal, borra todo lo recibido y le pide al emisor repetir la comunicacion.

import json
import os
import shutil
import socket

import cripto
import macs
import red

CARPETA = os.path.dirname(os.path.abspath(__file__))
CARPETA_RECIBIDOS = os.path.join(CARPETA, "recibidos")
RUTA_CIFRADO = os.path.join(CARPETA_RECIBIDOS, "mensaje.cifrado")
RUTA_DESCIFRADO = os.path.join(CARPETA_RECIBIDOS, "mensaje.descifrado.tmp")
os.makedirs(CARPETA_RECIBIDOS, exist_ok=True)

llave_privada, llave_publica = cripto.cargar_llaves(os.path.join(CARPETA, "llave_privada.pem"))


def borrar_todo():
    for ruta in (RUTA_CIFRADO, RUTA_DESCIFRADO):
        if os.path.exists(ruta):
            os.remove(ruta)
    print("  Se borraron todos los archivos recibidos")


def fallo(mensaje):
    # Muestra el error, borra todo y le pide al emisor que repita la comunicacion
    print("  " + mensaje)
    borrar_todo()
    return {"estado": mensaje + ". Se borro todo.", "reenviar": True}


def procesar_paquete(encabezado):
    # Se leen los datos del encabezado. Si falta algo o viene mal, se descarta todo.
    try:
        nombre_archivo = os.path.basename(str(encabezado["nombre_archivo"]))
        es_texto = encabezado["es_texto"] is True
        password_cifrado = bytes.fromhex(encabezado["password_cifrado"])
        hash_sha384 = encabezado["hash_sha384"]
        hash_sha512 = encabezado["hash_sha512"]
        hash_blake2 = encabezado["hash_blake2"]
    except Exception:
        return fallo("ERROR: el paquete llego danado o incompleto")

    # ---------- PASO 9: validar BLAKE2 del password cifrado ----------
    print("[Paso 9] Validando BLAKE2 del password cifrado...")
    if cripto.blake2(password_cifrado) != hash_blake2:
        return fallo("ALERTA: COMUNICACION ALTERADA (BLAKE2 no coincide)")
    print("  Correcto")

    # ---------- PASO 11: validar SHA-512 del mensaje cifrado ----------
    print("[Paso 11] Validando SHA-512 del mensaje cifrado...")
    if cripto.sha512_archivo(RUTA_CIFRADO) != hash_sha512:
        return fallo("ERROR: el SHA-512 del mensaje cifrado no coincide")
    print("  Correcto")

    # ---------- PASO 12: descifrar el password con la llave PRIVADA RSA ----------
    print("[Paso 12] Descifrando el password con la llave privada RSA...")
    try:
        llave = cripto.descifrar_rsa(password_cifrado, llave_privada)
    except Exception:
        return fallo("ERROR: el password no se pudo descifrar con esta llave privada")
    print("  Correcto")

    # ---------- PASO 10: descifrar el mensaje con Camellia y borrar el cifrado ----------
    print("[Paso 10] Descifrando el mensaje con Camellia...")
    try:
        cripto.descifrar_archivo_camellia(RUTA_CIFRADO, RUTA_DESCIFRADO, llave)
    except Exception:
        return fallo("ERROR: el mensaje no se pudo descifrar")
    os.remove(RUTA_CIFRADO)
    print("  Correcto. Archivo cifrado eliminado")

    # ---------- PASO 13: validar SHA-384 del mensaje original ----------
    print("[Paso 13] Validando SHA-384 del mensaje original...")
    # Incluye el nombre y el tipo que llegaron en el encabezado: si los cambiaron, no coincide
    if cripto.sha384_mensaje(RUTA_DESCIFRADO, nombre_archivo, es_texto) != hash_sha384:
        return fallo("VULNERACION DETECTADA: el SHA-384 no coincide")
    print("  Correcto")

    if es_texto:
        with open(RUTA_DESCIFRADO, "rb") as archivo:
            texto = archivo.read(10000).decode(errors="replace")
        os.remove(RUTA_DESCIFRADO)
        print("  Mensaje recibido:", texto)
    else:
        if nombre_archivo in ("", ".", ".."):
            nombre_archivo = "archivo_recibido"
        ruta_final = os.path.join(CARPETA_RECIBIDOS, nombre_archivo)
        try:
            os.replace(RUTA_DESCIFRADO, ruta_final)
        except OSError:
            print("  No se pudo guardar el archivo (puede estar abierto en otro programa)")
            borrar_todo()
            return {"estado": "El mensaje llego integro pero no se pudo guardar", "reenviar": False}
        print("  Archivo guardado en:", ruta_final)

    print("  ===== SISTEMA LISTO: el mensaje llego integro =====")
    return {"estado": "Sistema listo, mensaje integro", "reenviar": False}


def atender(conexion, direccion):
    conexion.settimeout(red.TIEMPO_ESPERA)
    ip = direccion[0]

    # Validar la MAC de quien se conecta
    mac = red.obtener_mac(ip)
    if not macs.esta_autorizada(mac):
        print(f"\nConexion RECHAZADA de {ip} (MAC {mac}): no esta registrada")
        # Se lee y se tira lo que mando; si no, Windows corta la conexion y el emisor no ve la respuesta
        while conexion.recv(65536):
            pass
        red.responder(conexion, {"estado": "MAC no autorizada en el receptor", "reenviar": False})
        return

    # Primera linea: el encabezado JSON
    lector = conexion.makefile("rb")
    linea = lector.readline(red.TAMANO_MAXIMO_ENCABEZADO)
    try:
        encabezado = json.loads(linea)
    except Exception:
        encabezado = None  # llego danado; procesar_paquete lo detecta

    if isinstance(encabezado, dict) and encabezado.get("tipo") == "pedir_llave":
        print(f"\n{ip} (MAC {mac}) pidio la llave publica")
        red.responder(conexion, {"llave_publica": llave_publica})
        return

    # Lo demas que llega es el archivo cifrado: se guarda en disco por bloques
    print(f"\nPaquete recibido de {ip} (MAC {mac})")
    with open(RUTA_CIFRADO, "wb") as archivo:
        shutil.copyfileobj(lector, archivo, cripto.BLOQUE)
    print("  Archivo cifrado guardado:", os.path.getsize(RUTA_CIFRADO), "bytes")

    red.responder(conexion, procesar_paquete(encabezado))


def iniciar_receptor():
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        servidor.bind(("0.0.0.0", red.PUERTO))
    except OSError:
        print("El puerto", red.PUERTO, "esta ocupado. Ya hay otro receptor abierto?")
        return
    servidor.listen()
    servidor.settimeout(1)  # revisa cada segundo, asi Ctrl+C si lo detiene

    print("\nDatos de este equipo (daselos al emisor):")
    for nombre, ip, mac in red.mis_interfaces():
        print(f"  {nombre}: IP {ip}  MAC {mac}")
    if not macs.cargar():
        print("AVISO: no hay MAC registradas, se van a rechazar todas las conexiones.")
    print("Esperando conexiones en el puerto", red.PUERTO, "... (Ctrl+C para detener)")

    try:
        while True:
            try:
                conexion, direccion = servidor.accept()
            except socket.timeout:
                continue  # nadie se conecto en este segundo, se sigue esperando

            # Si llega algo raro (basura, conexion cortada, etc.) se ignora y el receptor sigue
            try:
                atender(conexion, direccion)
            except Exception as error:
                print("\nSe ignoro una conexion invalida de", direccion[0], "-", error)
                borrar_todo()
            conexion.close()
    except KeyboardInterrupt:
        print("\nReceptor detenido.")
    finally:
        servidor.close()


# ---------- Programa principal ----------
def main():
    while True:
        print("\n=========== CryptoLink - RECEPTOR ===========")
        print("  1) Iniciar receptor")
        print("  2) MAC autorizadas")
        print("  0) Salir")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            iniciar_receptor()
        elif opcion == "2":
            macs.menu()
        elif opcion == "0":
            return
        else:
            print("Opcion no valida.")


try:
    main()
except (KeyboardInterrupt, EOFError):
    print("\nPrograma cerrado.")
