# CryptoLink: guía completa del proyecto

Sistema de comunicación segura punto a punto entre dos equipos de la misma red.

> **Uso interno del equipo.** Esta guía explica todo el sistema en texto plano. No la suban junto al programa en la liga de entrega. Para el punto 14 de la rúbrica ("documentación segura") se entrega aparte una versión protegida.

---

## Índice

1. Qué es CryptoLink
2. Conceptos que hay que dominar
3. Arquitectura: archivos y carpetas
4. Cómo viajan los datos por la red
5. El emisor paso a paso
6. El receptor paso a paso
7. Relación entre la rúbrica y el código
8. Registro de MAC autorizadas
9. Reenvío automático
10. Simulador de ataques
11. Por qué el programa no truena
12. Instalación
13. Cómo probarlo
14. Consideraciones importantes
15. Limitaciones de seguridad (para la defensa)
16. Preguntas probables del profe
17. Modificaciones típicas que puede pedir el profe
18. Glosario

---

## 1. Qué es CryptoLink

CryptoLink son dos programas de consola escritos en Python:

- **Emisor** (`emisor.py`): toma un mensaje o un archivo de cualquier tipo, lo cifra y se lo manda a otra PC.
- **Receptor** (`receptor.py`): espera en la red, recibe el paquete, revisa que nadie lo haya alterado y, solo si todo está bien, lo descifra y lo guarda.

El sistema cuida tres cosas:

| Propiedad | Qué significa | Con qué se logra |
|---|---|---|
| **Confidencialidad** | Nadie más puede leer el mensaje | Camellia-256 (mensaje) + RSA-2048 (password) |
| **Integridad** | Si alguien cambia un solo bit, se detecta | SHA-384, SHA-512 y BLAKE2 |
| **Control de acceso** | Solo equipos registrados participan | Registro de MAC autorizadas |

---

## 2. Conceptos que hay que dominar

### 2.1 Cifrado simétrico (Camellia)

Usa **la misma llave para cifrar y descifrar**. Es muy rápido, así que sirve para archivos grandes (hasta 1 GB en este proyecto). Su problema es cómo hacerle llegar la llave a la otra persona sin que nadie la vea.

Usamos **Camellia-256 en modo CBC**:

- **256** es el tamaño de la llave en bits (32 bytes).
- **CBC** (Cipher Block Chaining) cifra en bloques de 16 bytes, y cada bloque se mezcla con el anterior. Por eso un cambio en un bloque afecta a los siguientes.
- **IV** (vector de inicialización): 16 bytes aleatorios que se usan para el primer bloque. Hace que cifrar el mismo archivo dos veces dé resultados distintos. No es secreto y va al inicio del archivo cifrado.
- **Relleno PKCS7**: si el archivo no mide un múltiplo de 16 bytes, se completa. Al descifrar se quita. Si el relleno no cuadra, el descifrado falla, y eso también delata datos alterados.

### 2.2 Cifrado asimétrico (RSA)

Usa **dos llaves distintas**:

- **Llave pública:** se puede compartir con cualquiera y **solo sirve para cifrar**.
- **Llave privada:** nunca sale de la PC del receptor y **es la única que puede descifrar**.

RSA es lento y solo cifra datos pequeños (con 2048 bits, unos 190 bytes como máximo). Por eso **no se usa para el archivo**, solo para el password de Camellia, que mide 32 bytes. Usamos **RSA-2048 con relleno OAEP y SHA-256**, que es el relleno seguro recomendado.

> **Pregunta clásica:** "¿Con la llave pública se descifra el password?" **No.** La pública cifra y la privada descifra.

### 2.3 Cifrado híbrido

Es la combinación de los dos anteriores, y así funcionan HTTPS, WhatsApp y PGP:

1. El archivo se cifra con Camellia, que es rápido.
2. La llave de Camellia se cifra con RSA, que resuelve cómo hacerla llegar.
3. El receptor usa su llave privada para recuperar la llave de Camellia, y con ella descifra el archivo.

### 2.4 Hashes (SHA-384, SHA-512, BLAKE2)

Un hash es una **huella digital** de unos datos:

- Siempre mide lo mismo, sin importar el tamaño de lo que entra.
- Si cambia **un solo bit** de la entrada, el hash cambia por completo.
- No se puede regresar del hash a los datos originales.

Se usan para comprobar que nada se alteró. El emisor calcula el hash, el receptor lo vuelve a calcular y los compara. Si no coinciden, alguien tocó los datos.

| Hash | Sobre qué se calcula | Para qué |
|---|---|---|
| SHA-384 | El mensaje **original** (antes de cifrar), junto con su **nombre** y si es **texto o archivo** | Confirmar al final que lo descifrado es exactamente lo que se envió, con el mismo nombre y tipo |
| SHA-512 | El mensaje **cifrado** | Detectar alteraciones en el camino **antes** de descifrar |
| BLAKE2b | El **password cifrado** | Detectar si alteraron el password cifrado |

### 2.5 PBKDF2 y la sal (el password del usuario)

El profe pidió que el usuario escriba un password y que **nunca se use tal cual**. Por eso:

1. El usuario escribe su password. No se ve en pantalla, debe tener mínimo 8 caracteres y se confirma dos veces.
2. Se genera una **sal**: 16 bytes aleatorios, distintos en cada envío.
3. **PBKDF2** mezcla password y sal aplicando SHA-256 **200,000 veces**. El resultado son 32 bytes, que son la llave real de Camellia.

Gracias a esto:

- La llave de Camellia **nunca es el password escrito**.
- Aunque se escriba el mismo password dos veces, **la llave sale diferente** porque la sal cambia.
- Las 200,000 vueltas hacen muy lento probar passwords a la fuerza.
- El password original **nunca viaja por la red ni se guarda**. Lo que viaja, cifrado con RSA, es la llave derivada.

### 2.6 IP, MAC y ARP

- **IP:** la dirección lógica de la PC en la red (por ejemplo `192.168.1.20`). Puede cambiar.
- **MAC:** la dirección física de la tarjeta de red (por ejemplo `58:96:71:C4:F6:1C`). Viene de fábrica.
- **ARP:** el protocolo que traduce IP a MAC dentro de una red local.

Para obtener la MAC de otra PC, el programa le hace un `ping` para que Windows la anote en su tabla ARP y luego la lee con `arp -a <ip>`. **Esto solo funciona si las dos PCs están en la misma red local.**

---

## 3. Arquitectura: archivos y carpetas

```
CryptoProject/
├── emisor.py            Programa que cifra y envía
├── receptor.py          Programa que recibe, valida y descifra
├── cripto.py            Hashes, PBKDF2, Camellia y RSA
├── red.py               IPs/MACs de la PC, ARP y envío por socket
├── macs.py              Registro de MAC autorizadas (menú)
├── requirements.txt     Librerías: cryptography y psutil
│
│   (se crean solos al usarlo)
├── llave_privada.pem        Llave privada RSA del receptor. ¡NO compartir!
├── macs_autorizadas.json    Lista de MAC registradas
├── recibidos/               Archivos que llegaron bien (receptor)
└── temporal/                Archivos de trabajo del emisor (se vacía solo)
```

### Qué hace cada módulo

| Archivo | Funciones principales |
|---|---|
| `cripto.py` | `sha384_mensaje`, `sha512_archivo`, `blake2`, `derivar_llave`, `cifrar_archivo_camellia`, `descifrar_archivo_camellia`, `cargar_llaves`, `cifrar_rsa`, `descifrar_rsa` |
| `red.py` | `mis_interfaces` (IP y MAC de esta PC), `obtener_mac` (MAC de otra IP), `enviar` (manda y espera respuesta), `responder` |
| `macs.py` | `normalizar`, `cargar`, `guardar`, `esta_autorizada`, `menu` |
| `emisor.py` | `conectar`, `capturar_contenido`, `pedir_password`, `armar_paquete`, `simular_ataque`, `enviar_con_reintentos` |
| `receptor.py` | `atender` (cada conexión), `procesar_paquete` (pasos 9 a 13), `fallo`, `borrar_todo`, `iniciar_receptor` |

### Diagrama general

```
        PC EMISORA                                         PC RECEPTORA
 ┌──────────────────────────┐                    ┌──────────────────────────────┐
 │ 1. IP -> MAC -> ¿registr.│ ── pedir_llave ──> │ ¿MAC del emisor registrada?  │
 │                          │ <── llave pública ─│                              │
 │ 2. Mensaje o archivo     │                    │                              │
 │ 3. SHA-384(original)     │                    │                              │
 │ 4. password -> PBKDF2    │                    │                              │
 │    -> llave Camellia     │                    │                              │
 │    Camellia(archivo)     │                    │                              │
 │    RSA_pub(llave)        │                    │                              │
 │ 5. SHA-512(cifrado)      │                    │                              │
 │ 6. BLAKE2(pass cifrado)  │ ── paquete ──────> │ 9.  BLAKE2 ok?               │
 │                          │                    │ 11. SHA-512 ok?              │
 │                          │                    │ 12. RSA_priv -> llave        │
 │                          │                    │ 10. Camellia -> original     │
 │                          │                    │     (borra el cifrado)       │
 │                          │                    │ 13. SHA-384 ok? -> LISTO     │
 │ Si pide reenvío, repite  │ <── respuesta ──── │ Si algo falla: borra todo    │
 │ (máximo 3 intentos)      │                    │ y pide reenvío               │
 └──────────────────────────┘                    └──────────────────────────────┘
```

---

## 4. Cómo viajan los datos por la red

- **Protocolo:** TCP, **puerto 5050** (constante `PUERTO` en `red.py`).
- Cada conexión envía:
  1. Un **encabezado JSON en una sola línea**, terminado en salto de línea.
  2. Si es un paquete, enseguida van los **bytes del archivo cifrado**, enviados directo desde el disco.
- El emisor avisa que terminó (`shutdown`) y el receptor contesta con otro JSON.

Hay dos tipos de petición:

**a) Pedir la llave pública**

```json
{"tipo": "pedir_llave"}
```

Respuesta: `{"llave_publica": "-----BEGIN PUBLIC KEY----- ..."}`, o un rechazo si la MAC no está registrada.

**b) Enviar un paquete**

```json
{
  "tipo": "paquete",
  "nombre_archivo": "reporte.pdf",
  "es_texto": false,
  "password_cifrado": "8f3a...(512 caracteres hex = 256 bytes)",
  "hash_sha384": "f3ce6d...",
  "hash_sha512": "9a24e5...",
  "hash_blake2": "1c7b0d..."
}
```

A esto le siguen los bytes del archivo cifrado: 16 de IV más el contenido cifrado.

Respuesta: `{"estado": "Sistema listo, mensaje integro", "reenviar": false}`, o un error con `"reenviar": true`.

> **¿Por qué los hashes viajan junto al mensaje?** El profe dijo que nosotros decidimos cómo mandarlos. Un atacante podría cambiar un hash, pero entonces no coincidiría con los datos y se detecta. Para "arreglar" el SHA-384 necesitaría conocer el mensaje original, y no puede descifrarlo sin la llave privada.
>
> **¿Y el nombre del archivo y `es_texto`?** Viajan sin cifrar en el encabezado, así que un atacante los puede cambiar (por ejemplo `tarea.pdf` → `virus.exe`). Por eso el SHA-384 se calcula sobre el nombre, el tipo y el contenido juntos: si cambian el nombre o el tipo, el paso 13 lo detecta como vulneración.

---

## 5. El emisor paso a paso

Al abrir `python emisor.py` aparece el menú:

```
1) Enviar mensaje o archivo
2) MAC autorizadas
0) Salir
```

### Paso 1: intercambio y red (`conectar` y `enviar_con_reintentos`)

1. Pide la **IP del receptor** y valida que tenga formato de IP.
2. **Captura la MAC** del receptor con ping + ARP (`red.obtener_mac`).
3. **Valida la MAC:** si no está en `macs_autorizadas.json`, se niega a continuar.
4. **Solicita la llave pública** al receptor. Se pide de nuevo en cada intento.

### Paso 2: captura del contenido (`capturar_contenido`)

- **Opción 1, mensaje:** se escribe y se guarda en `temporal/mensaje.txt` para procesarlo igual que un archivo. Se borra al terminar.
- **Opción 2, archivo:** cualquier extensión (pdf, jpg, mp4, zip, exe…) de hasta **1 GB**. Se puede pegar la ruta con o sin comillas.

Luego pide el **password** (`pedir_password`).

### Paso 3: SHA-384 del original (`armar_paquete`)

`cripto.sha384_mensaje(ruta, nombre_archivo, es_texto)` mete primero el nombre y el tipo, luego lee el archivo en bloques de 1 MB y calcula la huella.

### Paso 4: cifrado simétrico y asimétrico (`armar_paquete`)

1. `cripto.derivar_llave(password)` obtiene la llave de 256 bits con PBKDF2 y una sal nueva.
2. `cripto.cifrar_archivo_camellia(...)` cifra a `temporal/envio.cifrado` (IV + datos).
3. `cripto.cifrar_rsa(llave, llave_publica)` cifra la llave con la pública del receptor y da 256 bytes.

### Paso 5: SHA-512 del mensaje cifrado

`cripto.sha512_archivo("temporal/envio.cifrado")`.

### Paso 6: BLAKE2 del password cifrado

`cripto.blake2(password_cifrado)`.

### Envío (`enviar_con_reintentos`)

Manda el encabezado y el archivo, **borra el archivo cifrado temporal** y muestra la respuesta. Si el receptor pide reenvío, repite desde el paso 1 (ver sección 9).

---

## 6. El receptor paso a paso

Al abrir `python receptor.py` y elegir **1) Iniciar receptor**, muestra la IP y la MAC de cada tarjeta de red (esos datos se le dan al emisor) y se queda esperando.

Por cada conexión (`atender`):

1. Saca la MAC de quien se conecta. **Si no está registrada, la rechaza.**
2. Lee el encabezado. Si es `pedir_llave`, responde con la llave pública.
3. Si es un paquete, guarda los bytes cifrados en `recibidos/mensaje.cifrado`.
4. Llama a `procesar_paquete`, que hace los pasos de validación.

### El orden de las validaciones

La rúbrica enumera los pasos 9, 10, 11, 12 y 13, pero el sistema los ejecuta en este orden: **9 → 11 → 12 → 10 → 13**.

**Motivo:** nunca se descifra algo sin antes comprobar que no fue alterado. Primero se revisan los hashes de lo cifrado (9 y 11), que son baratos y no requieren llaves. Solo si pasan, se usa la llave privada (12) y se descifra (10). Se cumplen todos los puntos de la rúbrica, en un orden más seguro. Cada línea en pantalla dice su número de paso.

| Orden | Paso | Qué hace | Si falla |
|---|---|---|---|
| 1 | **9** | BLAKE2 del password cifrado contra el hash recibido | "ALERTA: COMUNICACIÓN ALTERADA", borra todo, pide reenvío |
| 2 | **11** | SHA-512 del archivo cifrado contra el hash recibido | Error, borra todo, pide reenvío |
| 3 | **12** | Descifra el password (la llave de Camellia) con la **llave privada** RSA | Error, borra todo, pide reenvío |
| 4 | **10** | Descifra el archivo con Camellia y **elimina el archivo cifrado** | Error, borra todo, pide reenvío |
| 5 | **13** | SHA-384 de lo descifrado contra el hash del original | "VULNERACIÓN DETECTADA", borra todo, pide reenvío |
| ✓ | | Muestra el mensaje o guarda el archivo en `recibidos/` | **"SISTEMA LISTO"** |

`borrar_todo()` elimina `mensaje.cifrado` y `mensaje.descifrado.tmp`. Lo descifrado se escribe primero en un `.tmp` y **solo se renombra a su nombre real si pasa el SHA-384**. Así nunca queda un archivo alterado en `recibidos/`.

---

## 7. Relación entre la rúbrica y el código

| Punto | Requisito | Dónde está |
|---|---|---|
| 1 | Pedir IP, capturar MAC, solicitar llave pública | `emisor.conectar`, `red.obtener_mac`, `enviar_con_reintentos` (Paso 1) |
| 2 | Mensaje o documento de cualquier extensión | `emisor.capturar_contenido` |
| 3 | SHA-384 del original | `armar_paquete` → `cripto.sha384_mensaje` |
| 4 | Camellia al mensaje, RSA al password | `armar_paquete` → `derivar_llave`, `cifrar_archivo_camellia`, `cifrar_rsa` |
| 5 | SHA-512 del cifrado | `armar_paquete` → `cripto.sha512_archivo` |
| 6 | BLAKE2 del password cifrado | `armar_paquete` → `cripto.blake2` |
| 9 | Validar BLAKE2, alertar y borrar | `receptor.procesar_paquete` (Paso 9) |
| 10 | Descifrar password y mensaje, borrar el cifrado | `procesar_paquete` (Pasos 12 y 10) |
| 11 | Validar SHA-512, error y borrar | `procesar_paquete` (Paso 11) |
| 12 | Usar la llave privada | `cripto.descifrar_rsa` con `llave_privada.pem` |
| 13 | Validar SHA-384: listo o vulneración | `procesar_paquete` (Paso 13) |

Extras que pidió el profe en clase: registro de MAC (`macs.py`), archivos de hasta 1 GB (proceso por bloques), password escrito por el usuario (PBKDF2), y borrar todo y pedir reenvío (`fallo` + `enviar_con_reintentos`).

---

## 8. Registro de MAC autorizadas

Está en la opción **2) MAC autorizadas**, en ambos programas:

```
1) Ver registradas
2) Registrar una MAC      (nombre + MAC, acepta AA-BB-.. o AA:BB:..)
3) Borrar una MAC
4) Ver las MAC de esta PC
0) Regresar
```

- Se guardan en `macs_autorizadas.json`, uno por carpeta del programa.
- **Receptor:** rechaza cualquier conexión cuya MAC no esté en su lista, incluso pedir la llave.
- **Emisor:** no envía a un receptor cuya MAC no esté en su lista.
- Si el archivo se daña o se borra, se trata como lista vacía y se rechaza todo, sin tronar.

> **El profe va a dar su IP y su MAC para "ser parte del juego".** Regístrenla en el emisor y en el receptor. Si mete su proxy entre ustedes, el receptor verá la MAC del profe y no la del emisor.

---

## 9. Reenvío automático

Cuando el receptor detecta cualquier problema:

1. Borra todo lo que recibió de esa comunicación.
2. Contesta `"reenviar": true`.
3. El emisor muestra "El receptor borró todo y pidió repetir la comunicación" e inicia otro intento: **vuelve a pedir la llave pública**, deriva una llave nueva con otra sal, cifra de nuevo y reenvía.
4. Hay un máximo de **3 intentos** (`INTENTOS_MAXIMOS` en `emisor.py`). Si los 3 fallan, avisa que no se pudo entregar.

El ataque simulado solo se aplica al **primer intento**. Así, en la demo se ve el ciclo completo: alteración, detección, borrado, reenvío y entrega correcta.

No se reintenta cuando el problema no se arregla repitiendo, por ejemplo una MAC no registrada.

---

## 10. Simulador de ataques

Antes de enviar, el emisor pregunta:

| Opción | Qué altera | Quién lo detecta | Por qué |
|---|---|---|---|
| 1 | Primer byte del **password cifrado** | **BLAKE2** (paso 9) | El hash BLAKE2 se calculó con el password sin alterar |
| 2 | Primer byte del **archivo cifrado** | **SHA-512** (paso 11) | El SHA-512 se calculó con el archivo sin alterar |
| 3 | Primer byte del archivo cifrado **y recalcula el SHA-512** | **SHA-384** (paso 13) | Es un atacante astuto que tapa su rastro en el SHA-512. Ese byte es parte del IV, así que el descifrado "funciona" pero el primer byte del original sale cambiado. No puede recalcular el SHA-384 sin conocer el original. |

La opción 3 demuestra por qué conviene validar en varias capas.

---

## 11. Por qué el programa no truena

Todo se probó con casos maliciosos y errores del usuario:

- **El receptor nunca se cae:** cada conexión va dentro de un `try/except`. Con basura, conexiones vacías, JSON roto, campos faltantes, hex inválido o nombres tipo `../../archivo`, responde con un error, borra lo recibido y sigue escuchando.
- **El emisor nunca se cae:** valida la IP, la ruta, el tamaño, las opciones de menú y el password. Los errores de red cuentan como un intento fallido, y cualquier error inesperado regresa al menú.
- **Ctrl+C:** cierra limpio con "Programa cerrado" o "Receptor detenido".
- **Puerto ocupado** (dos receptores abiertos): muestra un mensaje claro.
- **Llave privada dañada:** se genera una nueva automáticamente.
- **Nombres peligrosos:** `os.path.basename` impide guardar fuera de `recibidos/`.
- **Conexión colgada:** después de 120 segundos sin datos (`TIEMPO_ESPERA`), se suelta.

---

## 12. Instalación

Se necesita **Python 3.10 o superior** en Windows. En cada PC:

```
cd ruta\a\CryptoProject
pip install -r requirements.txt
```

Esto instala `cryptography` (Camellia, RSA y PBKDF2) y `psutil` (IP y MAC de las tarjetas de red).

---

## 13. Cómo probarlo

### 13.1 Prueba rápida en una sola PC

Sirve para practicar sin otra computadora.

1. Abran **dos terminales** en la carpeta del proyecto.
2. **Terminal 1:** `python receptor.py` → opción `2` → opción `4` para ver las MAC de esta PC → opción `2` para **registrar la primera MAC de la lista** → `0` → opción `1) Iniciar receptor`.
3. **Terminal 2:** `python emisor.py` → opción `2` → registren **la misma MAC** → `0`.
4. En el emisor, opción `1`, IP `127.0.0.1`, y luego mensaje, password y ataque `0`.
5. En el receptor deben aparecer los pasos 9, 11, 12, 10 y 13 y "SISTEMA LISTO".

> Con `127.0.0.1` el sistema usa la MAC de la **primera tarjeta** que aparece en "Ver las MAC de esta PC". Por eso hay que registrar esa.

### 13.2 Prueba real con dos PCs y un hotspot

1. Conecten **las dos PCs al mismo hotspot o switch**.
2. **PC receptora:** `python receptor.py` → `2` → `4` y anoten la **IP y MAC de la tarjeta conectada al hotspot** (normalmente "Wi-Fi").
3. **PC emisora:** `python emisor.py` → `2` → `4` y anoten su MAC de Wi-Fi.
4. Registren **la MAC de la otra PC** en cada programa:
   - En el receptor, la MAC del emisor.
   - En el emisor, la MAC del receptor.
5. Receptor → `1) Iniciar receptor`. La primera vez, Windows pregunta por el firewall: **permitir, con "Redes públicas" marcado**.
6. Emisor → `1`, escriban la IP del receptor y envíen un mensaje.
7. Prueben un **archivo** (un PDF o una foto) y revisen que se abra bien en `recibidos/` del receptor.

### 13.3 Probar los ataques

Repitan el envío eligiendo los ataques `1`, `2` y `3`. En cada caso el **intento 1** debe fallar en el paso correspondiente con "Se borraron todos los archivos recibidos", y el **intento 2** debe terminar en "SISTEMA LISTO".

### 13.4 Probar archivos grandes

Envíen un archivo de 500 MB a 1 GB (un video, un ISO). Por Wi-Fi puede tardar algunos minutos. En una sola PC, 1 GB tarda unos 50 segundos.

### 13.5 Probar el rechazo de MAC

Borren en el receptor la MAC del emisor (`2` → `3`) e intenten enviar. Debe decir "MAC no autorizada en el receptor" y no reintentar.

### 13.6 Checklist del día de la demo

- [ ] `pip install -r requirements.txt` hecho en todas las PCs
- [ ] Todas en la misma red (switch del profe o hotspot)
- [ ] Firewall: Python permitido en red **pública y privada**
- [ ] MAC del profe registrada en **emisor y receptor**
- [ ] MAC de cada compañero registrada donde corresponda
- [ ] IPs anotadas (pueden cambiar si se reconectan)
- [ ] Probado un envío normal y un ataque antes de que llegue el profe
- [ ] Espacio libre en disco: al menos 3 veces el tamaño del archivo más grande

---

## 14. Consideraciones importantes

**Red**

- **Misma red local obligatoria.** ARP no cruza routers. Si no encuentra la MAC, casi siempre es porque están en redes distintas.
- **Aislamiento de clientes:** algunos hotspots de celular o redes de la escuela impiden que los dispositivos se vean entre sí. Si el `ping` no responde, usen otro hotspot o el switch del profe.
- **Sin internet funciona igual.** La IP y la MAC se leen de las tarjetas de red.
- **La IP puede cambiar** al reconectarse. Revísenla con la opción 4 antes de cada demo.

**MAC**

- **MAC aleatoria de Windows y celulares:** Windows puede usar una MAC aleatoria por red (Configuración → Wi-Fi → "Direcciones de hardware aleatorias"). Registren la que muestra el programa **estando conectados a la red de la demo**, o desactiven esa opción.
- **Tarjetas virtuales:** si tienen VirtualBox, WSL o VPN, aparecen más tarjetas. Usen la que tenga la IP de la red de la demo.

**Firewall y antivirus**

- Windows pide permiso la primera vez que el receptor escucha. Si se dio "Cancelar", vayan a *Firewall de Windows Defender → Permitir una aplicación* y habiliten Python.
- Algunos antivirus (por ejemplo McAfee) bloquean puertos. Si no conecta y todo lo demás está bien, revísenlo.

**Archivos y disco**

- Durante un envío de 1 GB se usan hasta ~3 GB de disco: el original, el cifrado temporal y, en el receptor, el cifrado y el descifrado.
- Si llega un archivo con el **mismo nombre** que otro en `recibidos/`, se reemplaza.
- Si el archivo de destino está **abierto en otro programa**, no se puede reemplazar. El receptor avisa y lo borra.
- Los mensajes de texto se muestran hasta 10,000 caracteres.

**Llaves**

- `llave_privada.pem` es **secreta**. No la suban a Drive ni la compartan. Si se borra, se genera otra. No pasa nada grave, porque el emisor pide la llave pública en cada intento.
- La llave privada se guarda **sin password** en disco para mantener el código simple. Ver la sección 15.

---

## 15. Limitaciones de seguridad (para la defensa)

Conocer las debilidades propias demuestra dominio del tema. Estas son las principales y cómo se resolverían:

1. **La MAC se puede falsificar** (MAC spoofing). El registro de MAC es un filtro, no una autenticación fuerte.
   *Mejora:* que cada emisor tenga su propio par RSA y **firme digitalmente** el paquete. El receptor verificaría la firma con la llave pública del emisor.
2. **No hay autenticación del emisor.** Un atacante en medio que conozca la llave pública del receptor podría mandar un paquete **completamente nuevo**, con sus propios hashes, y pasaría las validaciones. Los hashes detectan **alteraciones**, no **suplantación**.
   *Mejora:* firma digital (la misma de arriba) o un HMAC con un secreto compartido.
3. **La llave pública se recibe sin verificar.** Un atacante podría dar su propia llave pública (ataque de intermediario).
   *Mejora:* comparar la huella de la llave por otro medio (en persona) o usar certificados.
4. **Llave privada sin cifrar en disco.** Quien tenga acceso a la PC receptora puede copiarla.
   *Mejora:* guardarla cifrada con un password (`BestAvailableEncryption`).
5. **Validar antes de descifrar** sí está bien resuelto: no se usa la llave privada con datos alterados.

---

## 16. Preguntas probables del profe

**¿Por qué no cifran el archivo con RSA?**
RSA solo cifra unos 190 bytes con llave de 2048 y es muy lento. Para archivos se usa un cifrado simétrico (Camellia), y RSA solo protege la llave de Camellia. Eso es cifrado híbrido.

**¿Con qué llave se descifra el password?**
Con la **privada** del receptor. La pública solo cifra.

**¿Por qué tres hashes distintos?**
Cada uno protege una parte diferente: BLAKE2 el password cifrado, SHA-512 el archivo cifrado y SHA-384 el original. Con capas distintas, un atacante que logre engañar una todavía cae en otra (ver el ataque 3).

**¿Qué es la sal y para qué sirve?**
Son 16 bytes aleatorios que se mezclan con el password en PBKDF2. Hacen que la llave sea distinta en cada envío aunque el password sea el mismo, y evitan ataques con tablas precalculadas.

**¿Por qué 200,000 iteraciones?**
Para que cada intento de adivinar el password sea lento. Para el usuario no se nota (una fracción de segundo), pero a un atacante que prueba millones de passwords lo frena muchísimo.

**¿Qué pasa si cambio un solo bit del paquete?**
Cambia el hash correspondiente por completo, la validación falla, se borra todo y se pide reenvío.

**¿Por qué el orden 9 → 11 → 12 → 10 → 13?**
Para no descifrar nada sin antes verificar su integridad. Así la llave privada nunca se usa con datos manipulados.

**¿Cómo obtienen la MAC de la otra PC?**
Con un `ping` a su IP, que llena la tabla ARP, y luego leyendo `arp -a`. Solo funciona en la misma red local.

**¿Qué es el IV y por qué no es secreto?**
Es un valor aleatorio que hace que el mismo archivo cifrado dos veces dé resultados distintos. No es secreto porque sin la llave no sirve de nada. Va al inicio del archivo cifrado.

**¿Por qué Camellia y no AES?**
Lo pide la rúbrica. Camellia tiene el mismo nivel de seguridad que AES (bloques de 128 bits, llaves de hasta 256), está aprobado por ISO/IEC y NESSIE, y lo usa TLS.

---

## 17. Modificaciones típicas que puede pedir el profe

| Cambio | Dónde |
|---|---|
| Cambiar el puerto | `red.py` → `PUERTO = 5050` |
| Más o menos intentos de reenvío | `emisor.py` → `INTENTOS_MAXIMOS = 3` |
| Cambiar el tamaño máximo de archivo | `emisor.py` → `TAMANO_MAXIMO` |
| RSA de 4096 bits | `cripto.py` → `key_size=2048` en `cargar_llaves` (borrar `llave_privada.pem` para que se regenere) |
| Más iteraciones de PBKDF2 | `cripto.py` → `iterations=200_000` en `derivar_llave` |
| Largo mínimo del password | `emisor.py` → `if len(password) < 8` en `pedir_password` |
| Cambiar un hash (ej. SHA-384 por SHA3-384) | `cripto.py` → `sha384_mensaje` usa `hashlib.sha384()`; cambiarlo por `hashlib.sha3_384()` |
| Usar BLAKE2s en lugar de BLAKE2b | `cripto.py` → `blake2` usa `hashlib.blake2b`; cambiar a `hashlib.blake2s` |
| Cambiar Camellia por AES | `cripto.py` → importar `AES` de `cryptography.hazmat.primitives.ciphers.algorithms` y reemplazar `Camellia(llave)` por `AES(llave)` en las dos funciones |
| Agregar otro ataque | `emisor.py` → `elegir_ataque` (agregar la opción) y `simular_ataque` (agregar el `elif`) |
| Cambiar el tiempo de espera | `red.py` → `TIEMPO_ESPERA = 120` |

> **Consejo:** después de cualquier cambio, hagan un envío normal y un ataque para confirmar que todo sigue bien. Si cambian algo del cifrado, el cambio debe hacerse igual en el emisor y en el receptor (las dos PCs con el mismo código).

---

## 18. Glosario

| Término | Significado |
|---|---|
| **ARP** | Protocolo que traduce una IP a su MAC dentro de la red local |
| **BLAKE2b** | Función hash moderna y rápida (salida de 512 bits) |
| **CBC** | Modo de cifrado por bloques encadenados |
| **Cifrado híbrido** | Simétrico para los datos + asimétrico para la llave |
| **Hash** | Huella digital de tamaño fijo; cambia por completo con un bit distinto |
| **IV** | Vector de inicialización; valor aleatorio público para CBC |
| **JSON** | Formato de texto para datos estructurados (llaves y valores) |
| **MAC address** | Dirección física de una tarjeta de red |
| **OAEP** | Relleno seguro para RSA; hace que cifrar lo mismo dé resultados distintos |
| **PBKDF2** | Función que convierte un password en una llave, aplicando un hash miles de veces |
| **PEM** | Formato de texto para guardar llaves (`-----BEGIN ...-----`) |
| **PKCS7** | Relleno para completar el último bloque de 16 bytes |
| **Sal** | Bytes aleatorios que se mezclan con el password para que la llave sea única |
| **Socket** | Punto de conexión de red entre dos programas |
| **TCP** | Protocolo de red que garantiza que los datos lleguen completos y en orden |
