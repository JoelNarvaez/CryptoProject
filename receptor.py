# CryptoLink - RECEPTOR
# Espera paquetes del emisor, los valida y los descifra.
# Si algo viene mal, borra todo lo recibido y le pide al emisor repetir la comunicacion.

import glob
import json
import os
import socket
import tempfile
import threading

import cripto
import macs
import red
import seguridad

CARPETA = os.path.dirname(os.path.abspath(__file__))
CARPETA_RECIBIDOS = os.path.join(CARPETA, "recibidos")
CONEXIONES_SIMULTANEAS = 4  # si ya hay 4 conexiones atendiendose, las demas se rechazan
os.makedirs(CARPETA_RECIBIDOS, exist_ok=True)

llave_privada, llave_publica = cripto.cargar_llaves(os.path.join(CARPETA, "llave_privada.protegida"))
ids_recibidos = seguridad.RegistroIds(os.path.join(CARPETA, "ids_recibidos.json"))
lugares = threading.BoundedSemaphore(CONEXIONES_SIMULTANEAS)


def borrar(*rutas):
    for ruta in rutas:
        if ruta and os.path.exists(ruta):
            os.remove(ruta)


def borrar_restos():
    # Archivos de paquetes que quedaron a medias (por ejemplo, si se cerro el programa a la mitad)
    for ruta in glob.glob(os.path.join(CARPETA_RECIBIDOS, "paquete_*")):
        borrar(ruta)


def fallo(mensaje, rutas, reenviar=True):
    # Muestra el error, borra todo y le pide al emisor que repita la comunicacion
    print("  " + mensaje)
    borrar(*rutas)
    print("  Se borraron todos los archivos recibidos")
    return {"estado": mensaje + ". Se borro todo.", "reenviar": reenviar}


def procesar_paquete(encabezado, mac, ruta_cifrado, ruta_descifrado):
    rutas = (ruta_cifrado, ruta_descifrado)

    # Se leen los datos del encabezado. Si falta algo o viene mal, se descarta todo.
    try:
        meta_cifrada = bytes.fromhex(encabezado["meta_cifrada"])
        password_cifrado = bytes.fromhex(encabezado["password_cifrado"])
        hash_sha384 = encabezado["hash_sha384"]
        hash_sha512 = encabezado["hash_sha512"]
        hash_blake2 = encabezado["hash_blake2"]
    except Exception:
        return fallo("ERROR: el paquete llego danado o incompleto", rutas)

    # ---------- PASO 9: validar BLAKE2 del password cifrado ----------
    print("[Paso 9] Validando BLAKE2 del password cifrado...")
    if cripto.blake2(password_cifrado) != hash_blake2:
        return fallo("ALERTA: COMUNICACION ALTERADA (BLAKE2 no coincide)", rutas)
    print("  Correcto")

    # ---------- PASO 11: validar SHA-512 del mensaje cifrado ----------
    print("[Paso 11] Validando SHA-512 del mensaje cifrado...")
    if cripto.sha512_archivo(ruta_cifrado) != hash_sha512:
        return fallo("ERROR: el SHA-512 del mensaje cifrado no coincide", rutas)
    print("  Correcto")

    # ---------- FIRMA: quien lo mando, que nadie lo cambio y que no sea repetido ----------
    # Va antes de descifrar: asi un atacante no puede usar los errores del descifrado para adivinar nada
    print("[Firma] Validando la firma y la llave del emisor...")
    error, reenviar = seguridad.revisar_autenticidad(encabezado, mac, ids_recibidos, macs.revisar_llave)
    if error:
        return fallo(error, rutas, reenviar)
    print("  Correcto. Llave del emisor:", cripto.huella(encabezado["llave_publica_emisor"]))

    # ---------- PASO 12: descifrar el password con la llave PRIVADA RSA ----------
    print("[Paso 12] Descifrando el password con la llave privada RSA...")
    try:
        llave = cripto.descifrar_rsa(password_cifrado, llave_privada)
    except Exception:
        return fallo("ERROR: el password no se pudo descifrar con esta llave privada", rutas)
    print("  Correcto")

    # ---------- PASO 10: descifrar el mensaje con Camellia y borrar el cifrado ----------
    print("[Paso 10] Descifrando el mensaje con Camellia...")
    try:
        nombre_archivo, es_texto = seguridad.descifrar_meta(meta_cifrada, llave)
        cripto.descifrar_archivo_camellia(ruta_cifrado, ruta_descifrado, llave)
    except Exception:
        return fallo("ERROR: el mensaje no se pudo descifrar", rutas)
    os.remove(ruta_cifrado)
    print("  Correcto. Archivo cifrado eliminado")

    # ---------- PASO 13: validar SHA-384 del mensaje original ----------
    print("[Paso 13] Validando SHA-384 del mensaje original...")
    # Incluye el nombre y el tipo: si no son los que mando el emisor, no coincide
    if cripto.sha384_mensaje(ruta_descifrado, nombre_archivo, es_texto) != hash_sha384:
        return fallo("VULNERACION DETECTADA: el SHA-384 no coincide", rutas)
    print("  Correcto")

    if es_texto:
        with open(ruta_descifrado, "rb") as archivo:
            texto = archivo.read(10000).decode(errors="replace")
        os.remove(ruta_descifrado)
        print("  Mensaje recibido:", texto)
    else:
        # Nunca se pisa un archivo que ya existia: si el nombre esta ocupado se usa "nombre (1).ext"
        try:
            ruta_final = seguridad.guardar_sin_sobrescribir(ruta_descifrado, CARPETA_RECIBIDOS, nombre_archivo)
        except OSError:
            print("  No se pudo guardar el archivo")
            borrar(*rutas)
            return {"estado": "El mensaje llego integro pero no se pudo guardar", "reenviar": False}
        print("  Archivo guardado en:", ruta_final)

    print("  ===== SISTEMA LISTO: el mensaje llego integro =====")
    return {"estado": "Sistema listo, mensaje integro", "reenviar": False}


def atender(conexion, direccion):
    ip = direccion[0]

    # Validar la MAC de quien se conecta
    mac = red.obtener_mac(ip)
    if not macs.esta_autorizada(mac):
        print(f"\nConexion RECHAZADA de {ip} (MAC {mac}): no esta registrada")
        # Se lee y se tira lo que mando (con limite); si no, Windows corta la conexion y el emisor no ve la respuesta
        seguridad.descartar(conexion)
        red.responder(conexion, {"estado": "MAC no autorizada en el receptor", "reenviar": False})
        return

    # Primera linea: el encabezado JSON (tiene poco tiempo para llegar)
    conexion.settimeout(red.TIEMPO_ENCABEZADO)
    lector = conexion.makefile("rb")
    linea = lector.readline(red.TAMANO_MAXIMO_ENCABEZADO)
    conexion.settimeout(red.TIEMPO_ESPERA)
    try:
        encabezado = json.loads(linea)
    except Exception:
        encabezado = None  # llego danado; procesar_paquete lo detecta

    if isinstance(encabezado, dict) and encabezado.get("tipo") == "pedir_llave":
        print(f"\n{ip} (MAC {mac}) pidio la llave publica")
        red.responder(conexion, {"llave_publica": llave_publica})
        return

    # Lo demas que llega es el archivo cifrado: se guarda en disco por bloques.
    # Cada conexion usa sus propios archivos, asi dos paquetes a la vez no se mezclan.
    print(f"\nPaquete recibido de {ip} (MAC {mac})")
    ruta_cifrado, ruta_descifrado = seguridad.rutas_de_paquete(CARPETA_RECIBIDOS)
    try:
        try:
            tamano = seguridad.copiar_con_limite(lector, ruta_cifrado)
        except seguridad.PaqueteDemasiadoGrande:
            red.responder(conexion, fallo("ERROR: el paquete es mas grande que 1 GB", (ruta_cifrado,), False))
            return
        print("  Archivo cifrado guardado:", tamano, "bytes")
        if not isinstance(encabezado, dict):
            encabezado = {}
        red.responder(conexion, procesar_paquete(encabezado, mac, ruta_cifrado, ruta_descifrado))
    finally:
        borrar(ruta_cifrado, ruta_descifrado)  # por si algo fallo a la mitad


def atender_y_cerrar(conexion, direccion):
    # Si llega algo raro (basura, conexion cortada, etc.) se ignora y el receptor sigue
    try:
        atender(conexion, direccion)
    except Exception as error:
        print("\nSe ignoro una conexion invalida de", direccion[0], "-", error)
    finally:
        conexion.close()
        lugares.release()


def iniciar_receptor():
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        servidor.bind(("0.0.0.0", red.PUERTO))
    except OSError:
        print("El puerto", red.PUERTO, "esta ocupado. Ya hay otro receptor abierto?")
        return
    servidor.listen()
    servidor.settimeout(1)  # revisa cada segundo, asi Ctrl+C si lo detiene
    borrar_restos()

    print("\nDatos de este equipo (daselos al emisor):")
    for nombre, ip, mac in red.mis_interfaces():
        print(f"  {nombre}: IP {ip}  MAC {mac}")
    print("  Huella de la llave publica:", cripto.huella(llave_publica))
    if not macs.cargar():
        print("AVISO: no hay MAC registradas, se van a rechazar todas las conexiones.")
    print("Esperando conexiones en el puerto", red.PUERTO, "... (Ctrl+C para detener)")

    try:
        while True:
            try:
                conexion, direccion = servidor.accept()
            except socket.timeout:
                continue  # nadie se conecto en este segundo, se sigue esperando

            # Cada conexion se atiende en su propio hilo: una conexion lenta no traba a las demas
            if not lugares.acquire(blocking=False):
                print("\nSe rechazo una conexion de", direccion[0], "- hay demasiadas al mismo tiempo")
                conexion.close()
                continue
            conexion.settimeout(red.TIEMPO_ESPERA)
            threading.Thread(target=atender_y_cerrar, args=(conexion, direccion), daemon=True).start()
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
