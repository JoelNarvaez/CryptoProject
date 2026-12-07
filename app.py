# NetLock - INTERFAZ GRAFICA
# Ventana de escritorio (pywebview) que hace de emisor y de receptor al mismo tiempo.
#
# El cifrado y la red son exactamente los de la version de consola (cripto.py, red.py y macs.py).
# Lo unico que cambia es como se muestran los pasos: en lugar de print() se guardan "eventos"
# en una lista, y la pagina (carpeta interfaz/) los pide cada cuarto de segundo y los dibuja.
#
# Ejecutar con:  python app.py

import glob
import ipaddress
import json
import os
import shutil
import socket
import threading
import time
from datetime import datetime

import webview

import cripto
import macs
import red
import seguridad

CARPETA = os.path.dirname(os.path.abspath(__file__))
CARPETA_INTERFAZ = os.path.join(CARPETA, "interfaz")
CARPETA_TEMPORAL = os.path.join(CARPETA, "temporal")
CARPETA_RECIBIDOS = os.path.join(CARPETA, "recibidos")
ARCHIVO_HISTORIAL = os.path.join(CARPETA, "historial.json")
TAMANO_MAXIMO = seguridad.TAMANO_MAXIMO
CONEXIONES_SIMULTANEAS = 4  # si ya hay 4 conexiones atendiendose, las demas se rechazan
INTENTOS_MAXIMOS = 3
MAXIMO_HISTORIAL = 300  # registros que se guardan en historial.json
# Datos de la ventana (tema y rol elegidos, cache). Van fuera del proyecto, en AppData
CARPETA_DATOS_VENTANA = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"), "NetLock")

ATAQUES = {
    "1": "Se alteró el password cifrado",
    "2": "Se alteró el mensaje cifrado",
    "3": "Se alteró el mensaje cifrado y se recalculó su SHA-512",
}


def borrar(*rutas):
    for ruta in rutas:
        if ruta and os.path.exists(ruta):
            os.remove(ruta)


huella = cripto.huella


class Api:
    # Todo metodo publico de esta clase se puede llamar desde JavaScript con
    # window.pywebview.api.<metodo>(). Los atributos con "_" no se exponen.

    def __init__(self):
        self._ventana = None
        self._eventos = []
        self._candado = threading.Lock()
        self._enviando = False
        self._receptor_activo = False
        self._hilo_receptor = None
        self._llave_privada, self._llave_publica = cripto.cargar_llaves(
            os.path.join(CARPETA, "llave_privada.protegida"))
        self._ids_recibidos = seguridad.RegistroIds(os.path.join(CARPETA, "ids_recibidos.json"))
        self._lugares = threading.BoundedSemaphore(CONEXIONES_SIMULTANEAS)
        self._historial = self._leer_historial()

    # ------------------------- EVENTOS PARA LA PAGINA -------------------------

    def _emitir(self, canal, evento, texto, nivel="info", **datos):
        # canal: envio, recepcion o macs. nivel: info, ok, alerta o error
        datos.update(canal=canal, evento=evento, texto=texto, nivel=nivel,
                     hora=datetime.now().strftime("%H:%M:%S"))
        with self._candado:
            self._eventos.append(datos)

    def eventos(self):
        # La pagina llama esto cada 250 ms y se lleva los eventos nuevos
        with self._candado:
            lista, self._eventos = self._eventos, []
        return lista

    # ------------------------- HISTORIAL -------------------------
    # Solo guarda datos de la transferencia (nunca el contenido ni el password)

    def _leer_historial(self):
        try:
            with open(ARCHIVO_HISTORIAL, "r", encoding="utf-8") as archivo:
                datos = json.load(archivo)
            return [r for r in datos if isinstance(r, dict)]
        except Exception:
            return []

    def _registrar(self, **registro):
        registro["fecha"] = datetime.now().isoformat(timespec="seconds")
        with self._candado:
            self._historial.append(registro)
            self._historial = self._historial[-MAXIMO_HISTORIAL:]
            with open(ARCHIVO_HISTORIAL, "w", encoding="utf-8") as archivo:
                json.dump(self._historial, archivo, indent=2, ensure_ascii=False)

    def historial(self):
        with self._candado:
            return list(self._historial)

    def borrar_historial(self):
        with self._candado:
            self._historial = []
            borrar(ARCHIVO_HISTORIAL)
        return {"ok": True}

    # ------------------------- DATOS DE ESTE EQUIPO -------------------------

    def datos_equipo(self):
        return {
            "equipo": socket.gethostname(),
            "puerto": red.PUERTO,
            "interfaces": [{"nombre": n, "ip": ip, "mac": mac} for n, ip, mac in red.mis_interfaces()],
            "huella": huella(self._llave_publica),
            "receptor_activo": self._receptor_activo,
            "enviando": self._enviando,
        }

    def abrir_recibidos(self):
        os.makedirs(CARPETA_RECIBIDOS, exist_ok=True)
        os.startfile(CARPETA_RECIBIDOS)
        return {"ok": True}

    # ------------------------- MAC AUTORIZADAS -------------------------

    def listar_macs(self):
        # La huella completa se recorta para mostrarla (la pagina no necesita el hash entero)
        return [dict(m, huella=macs.huella_corta(m["huella"]) if m.get("huella") else "")
                for m in macs.cargar()]

    def registrar_mac(self, nombre, mac):
        mac = macs.normalizar(mac)
        if not mac:
            return {"ok": False, "mensaje": "Esa MAC no es válida. Ejemplo: AA-BB-CC-DD-EE-FF"}
        if macs.esta_autorizada(mac):
            return {"ok": False, "mensaje": "Esa MAC ya estaba registrada"}
        lista = macs.cargar()
        lista.append({"nombre": str(nombre).strip() or "Sin nombre", "mac": mac})
        macs.guardar(lista)
        self._emitir("macs", "registro", f"MAC {mac} registrada", "ok")
        return {"ok": True, "macs": self.listar_macs()}

    def borrar_mac(self, mac):
        mac = macs.normalizar(mac)
        lista = [m for m in macs.cargar() if macs.normalizar(m["mac"]) != mac]
        macs.guardar(lista)
        self._emitir("macs", "borrado", f"MAC {mac} eliminada de la lista (y la llave que se conocía de ella)", "info")
        return {"ok": True, "macs": self.listar_macs()}

    # ------------------------- EMISOR -------------------------

    def verificar_ip(self, ip):
        # PASO 1 (primera parte): IP valida, MAC encontrada y autorizada
        ip = str(ip).strip()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"ok": False, "mensaje": "Esa IP no es válida. Ejemplo: 192.168.1.20"}
        mac = red.obtener_mac(ip)
        if not mac:
            return {"ok": False, "mensaje": "No se encontró la MAC de esa IP. Revisa que estén en la misma red."}
        return {"ok": True, "ip": ip, "mac": mac, "autorizada": macs.esta_autorizada(mac)}

    def elegir_archivo(self):
        rutas = self._ventana.create_file_dialog(webview.FileDialog.OPEN)
        if not rutas:
            return None
        ruta = rutas[0]
        return {"ruta": ruta, "nombre": os.path.basename(ruta), "tamano": os.path.getsize(ruta)}

    def guardar_reporte(self, nombre, contenido_html):
        # La pagina arma el reporte (pasos, hashes, resultado) y aqui solo se guarda donde diga el usuario
        ruta = self._ventana.create_file_dialog(webview.FileDialog.SAVE, save_filename=nombre)
        if isinstance(ruta, (list, tuple)):
            ruta = ruta[0] if ruta else None
        if not ruta:
            return {"ok": False, "mensaje": "No se guardó"}
        with open(ruta, "w", encoding="utf-8") as archivo:
            archivo.write(contenido_html)
        return {"ok": True, "ruta": ruta}

    def _avisador(self, canal, total=None):
        # Devuelve una funcion que avisa el avance en bytes, como maximo 4 veces por segundo
        ultimo = [0.0]

        def avisar(hechos, total_real=total):
            ahora = time.time()
            if ahora - ultimo[0] >= 0.25 or (total_real and hechos >= total_real):
                ultimo[0] = ahora
                self._emitir(canal, "progreso", f"{hechos:,} bytes", bytes=hechos, total=total_real)
        return avisar

    def enviar(self, datos):
        # Valida lo que mando la pagina y arranca el envio en otro hilo
        # (asi la ventana no se congela mientras se cifra un archivo grande)
        if self._enviando:
            return {"ok": False, "mensaje": "Ya hay un envío en curso"}

        destino = self.verificar_ip(datos.get("ip", ""))
        if not destino["ok"]:
            return destino
        if not destino["autorizada"]:
            return {"ok": False, "mensaje": f"La MAC {destino['mac']} no está registrada. Regístrala en MAC autorizadas."}

        password = str(datos.get("password", ""))
        if len(password) < 8:
            return {"ok": False, "mensaje": "El password debe tener al menos 8 caracteres"}

        # PASO 2: mensaje o archivo
        if datos.get("modo") == "archivo":
            ruta = str(datos.get("ruta", ""))
            if not os.path.isfile(ruta):
                return {"ok": False, "mensaje": "No existe ese archivo"}
            if os.path.getsize(ruta) > TAMANO_MAXIMO:
                return {"ok": False, "mensaje": "El archivo pesa más de 1 GB, elige uno más chico"}
            contenido = (ruta, os.path.basename(ruta), False)
        else:
            mensaje = str(datos.get("mensaje", ""))
            if not mensaje.strip():
                return {"ok": False, "mensaje": "Escribe el mensaje que quieres enviar"}
            # El mensaje se guarda en un archivo temporal para procesarlo igual que un archivo
            os.makedirs(CARPETA_TEMPORAL, exist_ok=True)
            ruta = os.path.join(CARPETA_TEMPORAL, "mensaje_interfaz.txt")
            with open(ruta, "wb") as archivo:
                archivo.write(mensaje.encode())
            contenido = (ruta, "", True)

        ataque = str(datos.get("ataque", "0"))
        self._enviando = True
        threading.Thread(target=self._enviar_con_reintentos,
                         args=(destino["ip"], destino["mac"], *contenido, password, ataque),
                         daemon=True).start()
        return {"ok": True}

    def _paso_envio(self, paso, estado, texto, valor=None):
        nivel = {"ok": "ok", "error": "error"}.get(estado, "info")
        self._emitir("envio", "paso", texto, nivel, paso=paso, estado=estado, valor=valor)

    def _enviar_con_reintentos(self, ip, mac, ruta_contenido, nombre_archivo, es_texto, password, ataque):
        # Si el receptor detecta algo raro, borra todo y pide que se repita la comunicacion
        inicio = time.time()
        tamano = os.path.getsize(ruta_contenido)
        entregado = False
        alteraciones = 0
        intento = 0
        estado_final = f"No se logró entregar el mensaje después de {INTENTOS_MAXIMOS} intentos"
        try:
            for intento in range(1, INTENTOS_MAXIMOS + 1):
                self._emitir("envio", "intento", f"Intento {intento} de {INTENTOS_MAXIMOS} hacia {ip}",
                             intento=intento, maximo=INTENTOS_MAXIMOS)
                # El ataque se simula solo en el primer intento, para ver que se detecta y se recupera
                respuesta = self._un_intento(ip, mac, ruta_contenido, nombre_archivo, es_texto, password,
                                             ataque if intento == 1 else "0")
                if respuesta is None:
                    continue  # no hubo conexion, se reintenta
                if respuesta.get("reenviar"):
                    alteraciones += 1
                    self._emitir("envio", "reenvio", "El receptor borró todo y pidió repetir la comunicación", "alerta")
                    continue
                estado_final = respuesta.get("estado", "Sin respuesta del receptor")
                entregado = estado_final.startswith("Sistema listo")
                break
        except Exception as error:
            estado_final = f"Ocurrió un error: {error}"
        finally:
            if es_texto:
                borrar(ruta_contenido)
            self._enviando = False

        self._registrar(rol="enviado", tipo="texto" if es_texto else "archivo", nombre=nombre_archivo,
                        bytes=tamano, ip=ip, mac=mac, resultado="ok" if entregado else "fallo",
                        paso_fallo=None, intentos=intento, alteraciones=alteraciones,
                        detalle=estado_final, duracion=round(time.time() - inicio, 2))
        self._emitir("envio", "fin", estado_final, "ok" if entregado else "error",
                     ok=entregado, intentos=intento, alteraciones=alteraciones)

    def _un_intento(self, ip, mac, ruta_contenido, nombre_archivo, es_texto, password, ataque):
        # Hace los pasos 1 a 6 y el envio. Devuelve la respuesta del receptor, o None si no hubo conexion.

        # PASO 1: se pide la llave publica en cada intento (se reinicia la comunicacion)
        self._paso_envio(1, "activo", "Solicitando la llave pública del receptor…")
        try:
            respuesta = red.enviar(ip, {"tipo": "pedir_llave"})
        except Exception as error:
            self._paso_envio(1, "error", f"No se pudo conectar con el receptor: {error}")
            return None
        if "llave_publica" not in respuesta:
            self._paso_envio(1, "error", f"El receptor no mandó la llave: {respuesta.get('estado')}")
            return respuesta  # por ejemplo, nuestra MAC no esta registrada en el receptor
        llave_publica = respuesta["llave_publica"]
        if not isinstance(llave_publica, str):
            self._paso_envio(1, "error", "El receptor mandó una llave inválida")
            return None

        # Se compara con la llave que se conocía de esa MAC (si cambió, alguien se puede estar haciendo pasar)
        revision = macs.revisar_llave(mac, llave_publica)
        if revision not in ("nueva", "igual"):
            mensaje = ("ALERTA: la llave del receptor NO es la que se conocía para su MAC (posible ataque de "
                       "intermediario). No se envió nada. Si el receptor cambió su llave a propósito, "
                       "quita su MAC y regístrala otra vez")
            self._paso_envio(1, "error", mensaje, huella(llave_publica))
            return {"estado": mensaje, "reenviar": False}
        if revision == "nueva":
            self._paso_envio(1, "ok", "Llave recibida por PRIMERA vez: compara la huella con la del receptor",
                             huella(llave_publica))
        else:
            self._paso_envio(1, "ok", "Llave pública RSA-2048 recibida (es la que se conocía)", huella(llave_publica))

        # PASO 2: el contenido ya se capturo en la pagina
        tamano = os.path.getsize(ruta_contenido)
        descripcion = "Mensaje de texto" if es_texto else nombre_archivo
        self._paso_envio(2, "ok", f"{descripcion} · {tamano:,} bytes")

        # PASO 3: SHA-384 del mensaje original
        self._paso_envio(3, "activo", "Calculando SHA-384 del original…")
        # (incluye el nombre y el tipo, para que no se puedan cambiar en el camino)
        hash_sha384 = cripto.sha384_mensaje(ruta_contenido, nombre_archivo, es_texto)
        self._paso_envio(3, "ok", "SHA-384 del mensaje original", hash_sha384)

        # PASO 4: Camellia para el mensaje y RSA para el password
        self._paso_envio(4, "activo", "Derivando la llave con PBKDF2 y cifrando con Camellia-256…")
        llave = cripto.derivar_llave(password)  # el password del usuario se transforma, nunca se usa tal cual
        ruta_cifrado = os.path.join(CARPETA_TEMPORAL, "envio_interfaz.cifrado")
        cripto.cifrar_archivo_camellia(ruta_contenido, ruta_cifrado, llave)
        # El nombre y el tipo tambien van cifrados, para que nadie en la red vea como se llama el archivo
        meta_cifrada = seguridad.cifrar_meta(nombre_archivo, es_texto, llave)
        password_cifrado = cripto.cifrar_rsa(llave, llave_publica)
        self._paso_envio(4, "ok", f"Mensaje cifrado con Camellia-256 ({os.path.getsize(ruta_cifrado):,} bytes) "
                                  f"y llave cifrada con RSA ({len(password_cifrado)} bytes)")

        # PASO 5: SHA-512 del mensaje cifrado
        self._paso_envio(5, "activo", "Calculando SHA-512 del cifrado…")
        hash_sha512 = cripto.sha512_archivo(ruta_cifrado)
        self._paso_envio(5, "ok", "SHA-512 del mensaje cifrado", hash_sha512)

        # PASO 6: BLAKE2 del password cifrado
        hash_blake2 = cripto.blake2(password_cifrado)
        self._paso_envio(6, "ok", "BLAKE2 del password cifrado", hash_blake2)

        encabezado = {
            "tipo": "paquete",
            "meta_cifrada": meta_cifrada.hex(),
            "password_cifrado": password_cifrado.hex(),
            "hash_sha384": hash_sha384,
            "hash_sha512": hash_sha512,
            "hash_blake2": hash_blake2,
        }

        # Firma digital: el receptor comprueba que lo mando este equipo y que nadie cambio nada
        seguridad.firmar_encabezado(encabezado, self._llave_privada, self._llave_publica)
        self._paso_envio("firma", "ok", "Encabezado firmado con la llave privada de este equipo",
                         huella(self._llave_publica))
        self._simular_ataque(encabezado, ruta_cifrado, ataque)

        self._paso_envio(7, "activo", f"Enviando {os.path.getsize(ruta_cifrado):,} bytes cifrados a {ip}…")
        try:
            respuesta = red.enviar(ip, encabezado, ruta_cifrado, self._avisador("envio"))
        except Exception as error:
            self._paso_envio(7, "error", f"No se pudo enviar: {error}")
            return None
        finally:
            borrar(ruta_cifrado)

        estado = respuesta.get("estado", "Sin respuesta")
        self._paso_envio(7, "error" if respuesta.get("reenviar") else "ok", f"Respuesta del receptor: {estado}")
        return respuesta

    def _simular_ataque(self, encabezado, ruta_cifrado, ataque):
        # Igual que en emisor.py: cambia un bit, como lo haria un atacante en la red
        if ataque not in ATAQUES:
            return
        if ataque == "1":
            password_cifrado = bytes.fromhex(encabezado["password_cifrado"])
            encabezado["password_cifrado"] = (bytes([password_cifrado[0] ^ 1]) + password_cifrado[1:]).hex()
        else:
            with open(ruta_cifrado, "r+b") as archivo:
                primero = archivo.read(1)
                archivo.seek(0)
                archivo.write(bytes([primero[0] ^ 1]))
            if ataque == "3":
                encabezado["hash_sha512"] = cripto.sha512_archivo(ruta_cifrado)
        self._emitir("envio", "ataque", f"ATAQUE SIMULADO: {ATAQUES[ataque]}", "alerta", ataque=ataque)

    # ------------------------- RECEPTOR -------------------------

    def iniciar_receptor(self):
        if self._receptor_activo:
            return {"ok": True}
        servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            servidor.bind(("0.0.0.0", red.PUERTO))
        except OSError:
            servidor.close()
            return {"ok": False, "mensaje": f"El puerto {red.PUERTO} está ocupado. ¿Ya hay otro receptor abierto?"}
        servidor.listen()
        servidor.settimeout(1)  # revisa cada segundo si se pidio detenerlo
        os.makedirs(CARPETA_RECIBIDOS, exist_ok=True)
        # Archivos de paquetes que quedaron a medias (por ejemplo, si se cerro el programa a la mitad)
        borrar(*glob.glob(os.path.join(CARPETA_RECIBIDOS, "paquete_*")))

        self._receptor_activo = True
        self._hilo_receptor = threading.Thread(target=self._esperar_conexiones, args=(servidor,), daemon=True)
        self._hilo_receptor.start()
        self._emitir("recepcion", "estado", f"Receptor escuchando en el puerto {red.PUERTO}", "ok", activo=True)
        if not macs.cargar():
            self._emitir("recepcion", "aviso", "No hay MAC registradas: se van a rechazar todas las conexiones", "alerta")
        return {"ok": True}

    def detener_receptor(self):
        self._receptor_activo = False
        if self._hilo_receptor:
            self._hilo_receptor.join(timeout=3)  # espera a que suelte el puerto
            self._hilo_receptor = None
        return {"ok": True}

    def _esperar_conexiones(self, servidor):
        try:
            while self._receptor_activo:
                try:
                    conexion, direccion = servidor.accept()
                except socket.timeout:
                    continue  # nadie se conecto en este segundo
                # Cada conexion se atiende en su propio hilo: una conexion lenta no traba a las demas
                if not self._lugares.acquire(blocking=False):
                    self._emitir("recepcion", "invalida",
                                 f"Se rechazó una conexión de {direccion[0]}: hay demasiadas al mismo tiempo", "alerta")
                    conexion.close()
                    continue
                conexion.settimeout(red.TIEMPO_ESPERA)
                threading.Thread(target=self._atender_y_cerrar, args=(conexion, direccion), daemon=True).start()
        finally:
            servidor.close()
            self._receptor_activo = False
            self._emitir("recepcion", "estado", "Receptor detenido", "info", activo=False)

    def _atender_y_cerrar(self, conexion, direccion):
        # Si llega algo raro (basura, conexion cortada, etc.) se ignora y el receptor sigue
        try:
            self._atender(conexion, direccion)
        except Exception as error:
            self._emitir("recepcion", "invalida", f"Se ignoró una conexión inválida de {direccion[0]}: {error}", "alerta")
        finally:
            conexion.close()
            self._lugares.release()

    def _atender(self, conexion, direccion):
        ip = direccion[0]

        # Validar la MAC de quien se conecta
        mac = red.obtener_mac(ip)
        if not macs.esta_autorizada(mac):
            self._emitir("recepcion", "rechazo", f"Conexión RECHAZADA de {ip} (MAC {mac}): no está registrada",
                         "error", ip=ip, mac=mac)
            # Se lee y se tira lo que mando (con limite); si no, Windows corta la conexion y el emisor no ve la respuesta
            seguridad.descartar(conexion)
            red.responder(conexion, {"estado": "MAC no autorizada en el receptor", "reenviar": False})
            self._registrar(rol="recibido", tipo="", nombre="", bytes=0, ip=ip, mac=mac, resultado="rechazado",
                            paso_fallo=None, intentos=1, detalle="MAC no autorizada", duracion=0)
            return

        # Primera linea: el encabezado JSON (tiene poco tiempo para llegar)
        conexion.settimeout(red.TIEMPO_ENCABEZADO)
        lector = conexion.makefile("rb")
        linea = lector.readline(red.TAMANO_MAXIMO_ENCABEZADO)
        conexion.settimeout(red.TIEMPO_ESPERA)
        try:
            encabezado = json.loads(linea)
        except Exception:
            encabezado = None  # llego danado; _procesar_paquete lo detecta

        if isinstance(encabezado, dict) and encabezado.get("tipo") == "pedir_llave":
            self._emitir("recepcion", "llave", f"{ip} (MAC {mac}) pidió la llave pública", ip=ip, mac=mac)
            red.responder(conexion, {"llave_publica": self._llave_publica})
            return

        # Lo demas que llega es el archivo cifrado: se guarda en disco por bloques.
        # Cada conexion usa sus propios archivos, asi dos paquetes a la vez no se mezclan.
        inicio = time.time()
        self._emitir("recepcion", "paquete", f"Paquete recibido de {ip} (MAC {mac})", ip=ip, mac=mac)
        rutas = seguridad.rutas_de_paquete(CARPETA_RECIBIDOS)
        try:
            try:
                tamano = seguridad.copiar_con_limite(lector, rutas[0], al_avanzar=self._avisador("recepcion"))
            except seguridad.PaqueteDemasiadoGrande:
                respuesta, registro = self._fallo(None, "ERROR: el paquete es más grande que 1 GB",
                                                  {"tipo": "", "nombre": ""}, rutas, reenviar=False)
                red.responder(conexion, respuesta)
                self._registrar(rol="recibido", bytes=0, ip=ip, mac=mac, intentos=1,
                                detalle=respuesta["estado"], duracion=round(time.time() - inicio, 2), **registro)
                return
            self._emitir("recepcion", "guardado", f"Archivo cifrado guardado: {tamano:,} bytes", bytes=tamano)

            respuesta, registro = self._procesar_paquete(encabezado if isinstance(encabezado, dict) else {}, mac, rutas)
            red.responder(conexion, respuesta)
            self._registrar(rol="recibido", bytes=tamano, ip=ip, mac=mac, intentos=1,
                            detalle=respuesta["estado"], duracion=round(time.time() - inicio, 2), **registro)
        finally:
            borrar(*rutas)  # por si algo fallo a la mitad

    def _paso_recepcion(self, paso, estado, texto, valor=None, **datos):
        # datos: por ejemplo esperado/calculado, para que la ventana compare las dos huellas
        nivel = {"ok": "ok", "error": "error"}.get(estado, "info")
        self._emitir("recepcion", "paso", texto, nivel, paso=paso, estado=estado, valor=valor, **datos)

    def _fallo(self, paso, mensaje, registro, rutas, reenviar=True, **datos):
        # Muestra el error, borra todo y (si sirve de algo) le pide al emisor que repita la comunicacion
        self._paso_recepcion(paso, "error", mensaje, **datos)
        borrar(*rutas)
        final = ". Se borró todo y se pidió reenviar." if reenviar else ". Se borró todo."
        self._emitir("recepcion", "fin", mensaje + final, "error", ok=False, paso=paso)
        registro.update(resultado="alterado" if paso else "fallo", paso_fallo=paso)
        return {"estado": mensaje + ". Se borro todo.", "reenviar": reenviar}, registro

    def _procesar_paquete(self, encabezado, mac, rutas):
        # Devuelve (respuesta para el emisor, datos para el historial)
        ruta_cifrado, ruta_descifrado = rutas
        registro = {"tipo": "", "nombre": "", "resultado": "ok", "paso_fallo": None}

        # Se leen los datos del encabezado. Si falta algo o viene mal, se descarta todo.
        try:
            meta_cifrada = bytes.fromhex(encabezado["meta_cifrada"])
            password_cifrado = bytes.fromhex(encabezado["password_cifrado"])
            hash_sha384 = encabezado["hash_sha384"]
            hash_sha512 = encabezado["hash_sha512"]
            hash_blake2 = encabezado["hash_blake2"]
        except Exception:
            return self._fallo(None, "ERROR: el paquete llegó dañado o incompleto", registro, rutas)

        # PASO 9: validar BLAKE2 del password cifrado
        self._paso_recepcion(9, "activo", "Validando BLAKE2 del password cifrado…")
        calculado = cripto.blake2(password_cifrado)
        if calculado != hash_blake2:
            return self._fallo(9, "ALERTA: COMUNICACIÓN ALTERADA (BLAKE2 no coincide)", registro, rutas,
                               esperado=hash_blake2, calculado=calculado)
        self._paso_recepcion(9, "ok", "BLAKE2 correcto", hash_blake2, esperado=hash_blake2, calculado=calculado)

        # PASO 11: validar SHA-512 del mensaje cifrado
        self._paso_recepcion(11, "activo", "Validando SHA-512 del mensaje cifrado…")
        calculado = cripto.sha512_archivo(ruta_cifrado)
        if calculado != hash_sha512:
            return self._fallo(11, "ERROR: el SHA-512 del mensaje cifrado no coincide", registro, rutas,
                               esperado=hash_sha512, calculado=calculado)
        self._paso_recepcion(11, "ok", "SHA-512 correcto", hash_sha512, esperado=hash_sha512, calculado=calculado)

        # FIRMA: quien lo mando, que nadie lo cambio y que no sea un paquete repetido.
        # Va antes de descifrar: asi un atacante no puede usar los errores del descifrado para adivinar nada
        self._paso_recepcion("firma", "activo", "Validando la firma y la llave del emisor…")
        error, reenviar = seguridad.revisar_autenticidad(encabezado, mac, self._ids_recibidos, macs.revisar_llave)
        if error:
            return self._fallo("firma", error, registro, rutas, reenviar)
        self._paso_recepcion("firma", "ok", "Firma correcta: el paquete es de un emisor conocido y no es repetido",
                             huella(encabezado["llave_publica_emisor"]))

        # PASO 12: descifrar el password con la llave PRIVADA RSA
        self._paso_recepcion(12, "activo", "Descifrando el password con la llave privada RSA…")
        try:
            llave = cripto.descifrar_rsa(password_cifrado, self._llave_privada)
        except Exception:
            return self._fallo(12, "ERROR: el password no se pudo descifrar con esta llave privada", registro, rutas)
        self._paso_recepcion(12, "ok", "Llave de Camellia recuperada con RSA")

        # PASO 10: descifrar el mensaje (y su nombre y tipo) con Camellia y borrar el cifrado
        self._paso_recepcion(10, "activo", "Descifrando el mensaje con Camellia…")
        try:
            nombre_archivo, es_texto = seguridad.descifrar_meta(meta_cifrada, llave)
            cripto.descifrar_archivo_camellia(ruta_cifrado, ruta_descifrado, llave)
        except Exception:
            return self._fallo(10, "ERROR: el mensaje no se pudo descifrar", registro, rutas)
        os.remove(ruta_cifrado)
        registro.update(tipo="texto" if es_texto else "archivo", nombre=nombre_archivo)
        self._paso_recepcion(10, "ok", "Mensaje descifrado. Archivo cifrado eliminado")

        # PASO 13: validar SHA-384 del mensaje original
        self._paso_recepcion(13, "activo", "Validando SHA-384 del mensaje original…")
        # Incluye el nombre y el tipo: si no son los que mando el emisor, no coincide
        calculado = cripto.sha384_mensaje(ruta_descifrado, nombre_archivo, es_texto)
        if calculado != hash_sha384:
            return self._fallo(13, "VULNERACIÓN DETECTADA: el SHA-384 no coincide", registro, rutas,
                               esperado=hash_sha384, calculado=calculado)
        self._paso_recepcion(13, "ok", "SHA-384 correcto: el mensaje llegó íntegro", hash_sha384,
                             esperado=hash_sha384, calculado=calculado)

        if es_texto:
            with open(ruta_descifrado, "rb") as archivo:
                texto = archivo.read(10000).decode(errors="replace")
            os.remove(ruta_descifrado)
            self._emitir("recepcion", "fin", "Mensaje recibido íntegro", "ok", ok=True, mensaje=texto)
        else:
            # Nunca se pisa un archivo que ya existia: si el nombre esta ocupado se usa "nombre (1).ext"
            try:
                ruta_final = seguridad.guardar_sin_sobrescribir(ruta_descifrado, CARPETA_RECIBIDOS, nombre_archivo)
            except OSError:
                borrar(*rutas)
                self._emitir("recepcion", "fin", "Llegó íntegro pero no se pudo guardar", "error", ok=False, paso=None)
                registro.update(resultado="fallo")
                return {"estado": "El mensaje llego integro pero no se pudo guardar", "reenviar": False}, registro
            self._emitir("recepcion", "fin", f"Archivo recibido íntegro: {os.path.basename(ruta_final)}", "ok", ok=True,
                         archivo=os.path.basename(ruta_final), ruta=ruta_final, bytes=os.path.getsize(ruta_final))

        # Mismo texto que receptor.py, asi el emisor de consola tambien lo entiende
        return {"estado": "Sistema listo, mensaje integro", "reenviar": False}, registro


def borrar_cache_de_ventana():
    # La ventana guarda una copia de los archivos de interfaz/ y a veces muestra la version vieja
    # despues de actualizar el proyecto. Se borra esa copia al abrir; el tema y el rol no se pierden.
    shutil.rmtree(os.path.join(CARPETA_DATOS_VENTANA, "EBWebView", "Default", "Cache"), ignore_errors=True)


def main():
    os.makedirs(CARPETA_TEMPORAL, exist_ok=True)
    os.makedirs(CARPETA_RECIBIDOS, exist_ok=True)
    borrar_cache_de_ventana()
    api = Api()
    api._ventana = webview.create_window(
        "NetLock", os.path.join(CARPETA_INTERFAZ, "index.html"), js_api=api,
        width=1380, height=880, min_size=(1100, 720), background_color="#F6F7F3",
    )
    # private_mode=False para que la ventana recuerde el tema y el rol elegidos
    webview.start(private_mode=False, storage_path=CARPETA_DATOS_VENTANA)
    api.detener_receptor()


if __name__ == "__main__":
    main()
