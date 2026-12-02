# Registro de MAC autorizadas.
# Solo los equipos registrados aqui pueden enviar o recibir mensajes.
# Se guardan en el archivo macs_autorizadas.json

import json
import os
import re

import red

ARCHIVO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "macs_autorizadas.json")


def normalizar(mac):
    # Acepta aa-bb-cc-dd-ee-ff o aa:bb:cc:dd:ee:ff y la deja como AA:BB:CC:DD:EE:FF.
    # Si no tiene forma de MAC regresa None.
    mac = str(mac).strip().upper().replace("-", ":")
    if re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", mac):
        return mac
    return None


def cargar():
    # Devuelve la lista [{"nombre": ..., "mac": ...}, ...]. Si el archivo no existe o esta danado, lista vacia.
    try:
        with open(ARCHIVO, "r") as archivo:
            datos = json.load(archivo)
        return [m for m in datos if isinstance(m, dict) and normalizar(m.get("mac"))]
    except Exception:
        return []


def guardar(lista):
    with open(ARCHIVO, "w") as archivo:
        json.dump(lista, archivo, indent=2)


def esta_autorizada(mac):
    if not mac:
        return False
    for registro in cargar():
        if normalizar(registro["mac"]) == normalizar(mac):
            return True
    return False


def ver():
    lista = cargar()
    if not lista:
        print("  (no hay MAC registradas)")
    for numero, registro in enumerate(lista, start=1):
        print(f"  {numero}) {registro.get('nombre', '')}  -  {registro['mac']}")


def menu():
    while True:
        print("\n----- MAC autorizadas -----")
        print("  1) Ver registradas")
        print("  2) Registrar una MAC")
        print("  3) Borrar una MAC")
        print("  4) Ver las MAC de esta PC")
        print("  0) Regresar")
        opcion = input("Opcion: ").strip()

        if opcion == "1":
            ver()

        elif opcion == "2":
            nombre = input("Nombre del equipo (ej. Profe): ").strip()
            mac = normalizar(input("MAC (ej. AA-BB-CC-DD-EE-FF): "))
            if not mac:
                print("Esa MAC no es valida.")
            elif esta_autorizada(mac):
                print("Esa MAC ya estaba registrada.")
            else:
                lista = cargar()
                lista.append({"nombre": nombre, "mac": mac})
                guardar(lista)
                print("MAC registrada.")

        elif opcion == "3":
            lista = cargar()
            ver()
            numero = input("Numero a borrar: ").strip()
            if numero.isdigit() and 1 <= int(numero) <= len(lista):
                borrada = lista.pop(int(numero) - 1)
                guardar(lista)
                print("Se borro", borrada["mac"])
            else:
                print("Numero no valido.")

        elif opcion == "4":
            for nombre, ip, mac in red.mis_interfaces():
                print(f"  {nombre}: IP {ip}  MAC {mac}")

        elif opcion == "0":
            return

        else:
            print("Opcion no valida.")
