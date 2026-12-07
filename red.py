# Funciones de red: IPs y MACs, y envio/recepcion de datos por socket.
#
# Cada conexion lleva:
#   1) Un encabezado JSON en una sola linea (termina en "\n")
#   2) Opcionalmente, los bytes del archivo cifrado
# y la otra parte contesta con un JSON.

import json
import os
import re
import socket
import subprocess

import psutil

PUERTO = 5050
TIEMPO_ESPERA = 120  # segundos maximos esperando a la otra PC
TIEMPO_ENCABEZADO = 15  # segundos maximos para que llegue el encabezado (evita conexiones que no mandan nada)
TAMANO_MAXIMO_ENCABEZADO = 1024 * 1024


def mis_interfaces():
    # Devuelve [(nombre de la tarjeta, ip, mac), ...] de las tarjetas de red encendidas.
    # Funciona aunque no haya internet (por ejemplo, conectados solo al switch del profe).
    resultado = []
    estados = psutil.net_if_stats()
    for nombre, direcciones in psutil.net_if_addrs().items():
        if nombre not in estados or not estados[nombre].isup:
            continue
        ip = None
        mac = None
        for direccion in direcciones:
            if direccion.family == socket.AF_INET:
                ip = direccion.address
            elif direccion.family == psutil.AF_LINK:
                mac = direccion.address.upper().replace("-", ":")
        # 127.x es la propia PC y 169.254.x es una IP que Windows pone cuando no hay red
        if ip and mac and not ip.startswith("127.") and not ip.startswith("169.254."):
            resultado.append((nombre, ip, mac))
    return resultado


def obtener_mac(ip):
    # Si la IP es de esta misma PC, se toma la MAC de su tarjeta de red
    for nombre, mi_ip, mi_mac in mis_interfaces():
        if ip == mi_ip or (ip.startswith("127.") and mi_mac):
            return mi_mac

    # 1) Un ping hace que Windows guarde la MAC de esa IP en su tabla ARP
    subprocess.run(["ping", "-n", "1", "-w", "1000", ip], capture_output=True)

    # 2) Se consulta la tabla ARP y se busca algo con forma de MAC (aa-bb-cc-dd-ee-ff)
    salida = subprocess.run(["arp", "-a", ip], capture_output=True, text=True, errors="ignore").stdout
    encontrada = re.search(r"([0-9a-fA-F]{2}-){5}[0-9a-fA-F]{2}", salida)

    if encontrada:
        return encontrada.group(0).upper().replace("-", ":")
    return None  # no esta en la misma red local


def enviar(ip, encabezado, ruta_archivo=None, al_avanzar=None):
    # Envia el encabezado (y el archivo si hay) y devuelve la respuesta del receptor.
    # al_avanzar(enviados, total) es opcional: la ventana lo usa para dibujar la barra de avance
    conexion = socket.create_connection((ip, PUERTO), timeout=TIEMPO_ESPERA)
    try:
        conexion.sendall((json.dumps(encabezado) + "\n").encode())
        if ruta_archivo and al_avanzar:
            total = os.path.getsize(ruta_archivo)
            enviados = 0
            with open(ruta_archivo, "rb") as archivo:
                while bloque := archivo.read(1024 * 1024):
                    conexion.sendall(bloque)
                    enviados += len(bloque)
                    al_avanzar(enviados, total)
        elif ruta_archivo:
            with open(ruta_archivo, "rb") as archivo:
                conexion.sendfile(archivo)
        conexion.shutdown(socket.SHUT_WR)  # avisa "ya termine de enviar"

        lector = conexion.makefile("rb")
        return json.loads(lector.read())
    finally:
        conexion.close()


def responder(conexion, diccionario):
    conexion.sendall(json.dumps(diccionario).encode())
