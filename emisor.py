# CryptoLink - EMISOR
# Cifra un mensaje o archivo y se lo envia al receptor.

import getpass
import ipaddress
import os

import cripto
import macs
import red
import seguridad

CARPETA = os.path.dirname(os.path.abspath(__file__))
CARPETA_TEMPORAL = os.path.join(CARPETA, "temporal")
TAMANO_MAXIMO = seguridad.TAMANO_MAXIMO
INTENTOS_MAXIMOS = 3

# El emisor tambien tiene su par de llaves: con la privada FIRMA cada paquete
llave_privada, llave_publica = cripto.cargar_llaves(os.path.join(CARPETA, "llave_privada.protegida"))


def borrar(ruta):
    if os.path.exists(ruta):
        os.remove(ruta)


# ---------- PASO 1: IP y MAC del receptor ----------
def conectar():
    # Devuelve (IP, MAC) del receptor ya validadas, o None si el usuario quiere regresar
    while True:
        ip = input("\nIP del receptor (Enter para regresar): ").strip()
        if not ip:
            return None
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            print("Esa IP no es valida. Ejemplo: 192.168.1.20")
            continue

        mac = red.obtener_mac(ip)
        if not mac:
            print("No se encontro la MAC de esa IP (revisa que esten en la misma red).")
            continue
        print("MAC del receptor:", mac)

        if not macs.esta_autorizada(mac):
            print("Esa MAC NO esta registrada. Registrala en el menu de MAC autorizadas.")
            continue
        print("MAC autorizada.")
        return ip, mac


# ---------- PASO 2: mensaje o archivo ----------
def capturar_contenido():
    # Devuelve (ruta del contenido, nombre del archivo, es_texto)
    while True:
        print("\nQue quieres enviar?")
        print("  1) Un mensaje")
        print("  2) Un archivo")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            # El mensaje se guarda en un archivo temporal para procesarlo igual que un archivo
            ruta = os.path.join(CARPETA_TEMPORAL, "mensaje.txt")
            with open(ruta, "wb") as archivo:
                archivo.write(input("Mensaje: ").encode())
            return ruta, "", True

        if opcion == "2":
            ruta = input("Ruta del archivo: ").strip().strip('"')
            if not os.path.isfile(ruta):
                print("No existe ese archivo.")
            elif os.path.getsize(ruta) > TAMANO_MAXIMO:
                print("El archivo pesa mas de 1 GB, elige uno mas chico.")
            else:
                return ruta, os.path.basename(ruta), False
            continue

        print("Opcion no valida, escribe 1 o 2.")


def pedir_password():
    # getpass no muestra lo que se escribe
    while True:
        password = getpass.getpass("Password (no se ve al escribir, minimo 8 caracteres): ")
        if len(password) < 8:
            print("Debe tener al menos 8 caracteres.")
        elif getpass.getpass("Repite el password: ") != password:
            print("No coinciden, intenta otra vez.")
        else:
            return password


# ---------- PASOS 3 a 6: hashes y cifrado ----------
def armar_paquete(ruta_contenido, nombre_archivo, es_texto, password, llave_publica_receptor):
    # Devuelve (encabezado con los hashes y la firma, ruta del archivo cifrado)

    # PASO 3: SHA-384 del mensaje original
    # (incluye el nombre y el tipo, para que no se puedan cambiar en el camino)
    hash_sha384 = cripto.sha384_mensaje(ruta_contenido, nombre_archivo, es_texto)
    print("[Paso 3] SHA-384 del mensaje original:", hash_sha384)

    # PASO 4: Camellia para el mensaje y RSA para el password
    llave = cripto.derivar_llave(password)  # el password del usuario se transforma, nunca se usa tal cual
    ruta_cifrado = os.path.join(CARPETA_TEMPORAL, "envio.cifrado")
    cripto.cifrar_archivo_camellia(ruta_contenido, ruta_cifrado, llave)
    # El nombre y el tipo tambien van cifrados, para que nadie en la red vea como se llama el archivo
    meta_cifrada = seguridad.cifrar_meta(nombre_archivo, es_texto, llave)
    password_cifrado = cripto.cifrar_rsa(llave, llave_publica_receptor)
    print("[Paso 4] Mensaje cifrado con Camellia-256:", os.path.getsize(ruta_cifrado), "bytes")
    print("[Paso 4] Password cifrado con RSA (llave publica del receptor):", len(password_cifrado), "bytes")

    # PASO 5: SHA-512 del mensaje cifrado
    hash_sha512 = cripto.sha512_archivo(ruta_cifrado)
    print("[Paso 5] SHA-512 del mensaje cifrado:", hash_sha512)

    # PASO 6: BLAKE2 del password cifrado
    hash_blake2 = cripto.blake2(password_cifrado)
    print("[Paso 6] BLAKE2 del password cifrado:", hash_blake2)

    encabezado = {
        "tipo": "paquete",
        "meta_cifrada": meta_cifrada.hex(),
        "password_cifrado": password_cifrado.hex(),
        "hash_sha384": hash_sha384,
        "hash_sha512": hash_sha512,
        "hash_blake2": hash_blake2,
    }

    # Firma digital: el receptor comprueba que lo mando este equipo y que nadie cambio nada
    seguridad.firmar_encabezado(encabezado, llave_privada, llave_publica)
    print("[Firma] Encabezado firmado con la llave privada de este equipo:", cripto.huella(llave_publica))
    return encabezado, ruta_cifrado


# ---------- Simulacion de ataque (para la demostracion) ----------
def elegir_ataque():
    print("\nSimular un ataque en el primer envio?")
    print("  0) No")
    print("  1) Alterar el password cifrado          (lo detecta BLAKE2)")
    print("  2) Alterar el mensaje cifrado           (lo detecta SHA-512)")
    print("  3) Alterar el mensaje y su SHA-512      (lo detecta la firma del emisor)")
    return input("Opcion: ").strip()


def alterar_archivo(ruta):
    # Cambia el primer byte del archivo, como lo haria un atacante en la red
    with open(ruta, "r+b") as archivo:
        primero = archivo.read(1)
        archivo.seek(0)
        archivo.write(bytes([primero[0] ^ 1]))


def simular_ataque(encabezado, ruta_cifrado, ataque):
    if ataque == "1":
        password_cifrado = bytes.fromhex(encabezado["password_cifrado"])
        alterado = bytes([password_cifrado[0] ^ 1]) + password_cifrado[1:]
        encabezado["password_cifrado"] = alterado.hex()
        print("*** ATAQUE: se altero el password cifrado ***")
    elif ataque == "2":
        alterar_archivo(ruta_cifrado)
        print("*** ATAQUE: se altero el mensaje cifrado ***")
    elif ataque == "3":
        alterar_archivo(ruta_cifrado)
        encabezado["hash_sha512"] = cripto.sha512_archivo(ruta_cifrado)
        print("*** ATAQUE: se altero el mensaje cifrado y se recalculo su SHA-512 ***")


# ---------- Envio con reintentos ----------
def enviar_con_reintentos(ip, mac, ruta_contenido, nombre_archivo, es_texto, password, ataque):
    # Si el receptor detecta algo raro, borra todo y pide que se repita la comunicacion
    for intento in range(1, INTENTOS_MAXIMOS + 1):
        print(f"\n========== Intento {intento} de {INTENTOS_MAXIMOS} ==========")

        # PASO 1: se pide la llave publica en cada intento (se reinicia la comunicacion)
        print("[Paso 1] Solicitando la llave publica...")
        try:
            respuesta = red.enviar(ip, {"tipo": "pedir_llave"})
        except Exception as error:
            print("No se pudo conectar con el receptor:", error)
            continue
        if "llave_publica" not in respuesta:
            print("El receptor no mando la llave:", respuesta.get("estado"))
            if respuesta.get("reenviar"):
                continue
            return  # por ejemplo, nuestra MAC no esta registrada en el receptor
        llave_receptor = respuesta["llave_publica"]
        if not isinstance(llave_receptor, str):
            print("El receptor mando una llave invalida.")
            continue
        print("Huella de la llave del receptor:", cripto.huella(llave_receptor))

        # Se compara con la llave que se conocia de esa MAC (si cambio, alguien se puede estar haciendo pasar)
        revision = macs.revisar_llave(mac, llave_receptor)
        if revision == "nueva":
            print("Primera vez con este equipo: compara esa huella con la que muestra el receptor.")
        elif revision != "igual":
            print("ALERTA: la llave del receptor NO es la que se conocia para su MAC.")
            print("Posible ataque de intermediario. No se envio nada.")
            print("Si el receptor cambio su llave a proposito, borra su MAC y registrala otra vez.")
            return

        encabezado, ruta_cifrado = armar_paquete(ruta_contenido, nombre_archivo, es_texto,
                                                 password, llave_receptor)
        if intento == 1:
            simular_ataque(encabezado, ruta_cifrado, ataque)

        print("Enviando...")
        try:
            respuesta = red.enviar(ip, encabezado, ruta_cifrado)
        except Exception as error:
            print("No se pudo enviar:", error)
            continue
        finally:
            borrar(ruta_cifrado)

        print("Respuesta del receptor:", respuesta.get("estado"))
        if not respuesta.get("reenviar"):
            return
        print("El receptor borro todo y pidio repetir la comunicacion.")

    print("\nNo se logro entregar el mensaje despues de", INTENTOS_MAXIMOS, "intentos.")


def enviar_mensaje():
    destino = conectar()
    if not destino:
        return
    ip, mac = destino
    ruta_contenido, nombre_archivo, es_texto = capturar_contenido()
    password = pedir_password()
    ataque = elegir_ataque()
    enviar_con_reintentos(ip, mac, ruta_contenido, nombre_archivo, es_texto, password, ataque)
    if es_texto:
        borrar(ruta_contenido)


# ---------- Programa principal ----------
def main():
    os.makedirs(CARPETA_TEMPORAL, exist_ok=True)
    while True:
        print("\n=========== CryptoLink - EMISOR ===========")
        print("  1) Enviar mensaje o archivo")
        print("  2) MAC autorizadas")
        print("  0) Salir")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            # Si algo inesperado falla, se avisa y se regresa al menu en lugar de cerrar
            try:
                enviar_mensaje()
            except Exception as error:
                print("Ocurrio un error:", error)
        elif opcion == "2":
            macs.menu()
        elif opcion == "0":
            return
        else:
            print("Opcion no valida.")


try:
    main()
except (KeyboardInterrupt, EOFError):  # Ctrl+C o se cerro la entrada
    print("\nPrograma cerrado.")
