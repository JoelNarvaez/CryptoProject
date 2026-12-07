// CryptoLink - logica de la interfaz
// Python hace todo el cifrado y la red (app.py). Esta pagina solo:
//   1) llama a window.pywebview.api.<metodo>() cuando el usuario hace algo
//   2) pide los eventos nuevos cada 250 ms y los dibuja (pasos, mensajes, alertas)
'use strict';

const api = () => window.pywebview.api;
const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => document.querySelectorAll(selector);

const estado = {
  equipo: null,
  macs: [],
  historial: [],
  registro: [],
  filtro: 'todo',
  receptorActivo: false,
  enviando: false,
  modo: 'mensaje',
  ataque: '0',
  archivo: null,
  macsPropias: new Set(),
};

const PAGINAS = {
  panel: ['Inicio', 'Resumen de tu actividad y estado del equipo'],
  enviar: ['Enviar', 'Cifra y manda un mensaje o archivo a otro equipo'],
  recibir: ['Recibir', 'Espera y revisa los mensajes o archivos que te manden'],
  macs: ['Equipos autorizados', 'Gestiona los equipos que pueden comunicarse contigo'],
  registro: ['Registro', 'Historial de lo que ha pasado en esta sesión'],
  config: ['Configuración', 'Ajustes generales de CryptoLink'],
};

const ROLES = { emisor: 'Enviar', receptor: 'Recibir', ambos: 'Enviar y recibir' };

const PASOS_ENVIO = [
  { id: 1, corto: 'Llave', titulo: 'Llave pública del receptor', detalle: 'Se la pides al otro equipo', icono: 'i-llave' },
  { id: 2, corto: 'Contenido', titulo: 'Tu mensaje o archivo', detalle: 'Tal cual lo escribiste', icono: 'i-archivo' },
  { id: 3, corto: 'SHA-384', titulo: 'Huella del original', detalle: 'SHA-384', icono: 'i-hash' },
  { id: 4, corto: 'Cifrado', titulo: 'Cifrado', detalle: 'PBKDF2 → Camellia-256 · llave con RSA', icono: 'i-candado' },
  { id: 5, corto: 'SHA-512', titulo: 'Huella del cifrado', detalle: 'SHA-512', icono: 'i-hash' },
  { id: 6, corto: 'BLAKE2', titulo: 'Huella de la llave cifrada', detalle: 'BLAKE2b', icono: 'i-hash' },
  { id: 'firma', corto: 'Firma', titulo: 'Firma digital', detalle: 'RSA-PSS con tu llave privada', icono: 'i-sello' },
  { id: 7, corto: 'Envío', titulo: 'Envío y revisión', detalle: 'El receptor lo revisa todo', icono: 'i-enviar' },
];

const PASOS_RECEPCION = [
  { id: 'llegada', corto: 'Llegada', titulo: 'Llega el paquete', icono: 'i-paquete' },
  { id: 9, corto: 'BLAKE2', titulo: 'BLAKE2 del password cifrado', icono: 'i-hash' },
  { id: 11, corto: 'SHA-512', titulo: 'SHA-512 del mensaje cifrado', icono: 'i-hash' },
  { id: 'firma', corto: 'Firma', titulo: 'Firma del emisor', icono: 'i-sello' },
  { id: 12, corto: 'RSA', titulo: 'Descifrar password con RSA', icono: 'i-llave' },
  { id: 10, corto: 'Camellia', titulo: 'Descifrar mensaje con Camellia', icono: 'i-candado' },
  { id: 13, corto: 'SHA-384', titulo: 'SHA-384 del original', icono: 'i-hash' },
];

const DETECCIONES = [
  { paso: 9, nombre: 'BLAKE2', sub: 'la llave cifrada' },
  { paso: 11, nombre: 'SHA-512', sub: 'el archivo cifrado' },
  { paso: 'firma', nombre: 'Firma', sub: 'quién lo mandó' },
  { paso: 12, nombre: 'RSA', sub: 'abrir la llave' },
  { paso: 10, nombre: 'Camellia', sub: 'descifrar' },
  { paso: 13, nombre: 'SHA-384', sub: 'el original' },
  { paso: 'mac', nombre: 'MAC', sub: 'equipo no autorizado', rosa: true },
];

// ------------------------- utilidades -------------------------

function escapar(texto) {
  return String(texto ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function icono(nombre) {
  return `<svg><use href="#${nombre}"/></svg>`;
}

function formatoBytes(bytes) {
  if (!bytes) return '0 B';
  const unidades = ['B', 'KB', 'MB', 'GB'];
  let i = 0;
  let valor = bytes;
  while (valor >= 1024 && i < unidades.length - 1) { valor /= 1024; i++; }
  return `${valor.toFixed(i === 0 ? 0 : valor < 10 ? 2 : 1)} ${unidades[i]}`;
}

// "Hoy, 18:42", "Ayer, 09:05" o "3 dic, 16:20"
function fechaHumana(iso) {
  const fecha = new Date(iso);
  const hora = fecha.toLocaleTimeString('es-MX', { hour: '2-digit', minute: '2-digit', hour12: false });
  const hoy = new Date();
  const ayer = new Date(hoy);
  ayer.setDate(hoy.getDate() - 1);
  if (fecha.toDateString() === hoy.toDateString()) return `Hoy, ${hora}`;
  if (fecha.toDateString() === ayer.toDateString()) return `Ayer, ${hora}`;
  return `${fecha.toLocaleDateString('es-MX', { day: 'numeric', month: 'short' })}, ${hora}`;
}

function guardarPreferencia(clave, valor) {
  try { localStorage.setItem(clave, valor); } catch (e) { /* sin almacenamiento: no pasa nada */ }
}

function leerPreferencia(clave) {
  try { return localStorage.getItem(clave); } catch (e) { return null; }
}

function aviso(texto, tipo = 'info') {
  const iconos = { ok: 'i-check', error: 'i-alerta', info: 'i-escudo' };
  const caja = document.createElement('div');
  caja.className = `aviso ${tipo}`;
  caja.innerHTML = `${icono(iconos[tipo] || 'i-escudo')}<span>${escapar(texto)}</span>`;
  $('#avisos').appendChild(caja);
  setTimeout(() => {
    caja.classList.add('saliendo');
    setTimeout(() => caja.remove(), 260);
  }, tipo === 'error' ? 5200 : 3400);
}

async function copiar(texto) {
  try {
    await navigator.clipboard.writeText(texto);
    aviso('Copiado al portapapeles', 'ok');
  } catch (e) {
    aviso('No se pudo copiar', 'error');
  }
}

// Boton que necesita un segundo clic para confirmar (en vez de una ventana de confirmacion)
function confirmarConSegundoClic(boton, textoConfirmar, accion) {
  if (boton.dataset.confirmando) {
    delete boton.dataset.confirmando;
    accion();
    return;
  }
  const original = boton.innerHTML;
  boton.dataset.confirmando = '1';
  boton.innerHTML = `${icono('i-alerta')}${textoConfirmar}`;
  setTimeout(() => {
    if (boton.dataset.confirmando) {
      delete boton.dataset.confirmando;
      boton.innerHTML = original;
    }
  }, 3000);
}

// ------------------------- navegacion y tema -------------------------

function irA(pagina) {
  $$('.menu-item').forEach((b) => b.classList.toggle('activo', b.dataset.pagina === pagina));
  $$('.pagina').forEach((p) => p.classList.toggle('activa', p.id === `pagina-${pagina}`));
  $('#titulo-pagina').textContent = PAGINAS[pagina][0];
  $('#subtitulo-pagina').textContent = PAGINAS[pagina][1];
  $('.principal').scrollTop = 0;
  if (pagina === 'panel') dibujarPanel();
  if (pagina === 'recibir') $('#insignia-recibir').hidden = true;
  if (pagina === 'macs') cargarMacs(true);  // vuelve a leer la lista (y las llaves) al entrar
  if (PAGINAS_CON_DIRECCIONES.includes(pagina)) actualizarDirecciones();
}

function ponerTema(tema) {
  document.documentElement.dataset.theme = tema;
  guardarPreferencia('cryptolink-modo', tema);
  $$('#selector-tema button').forEach((b) => b.classList.toggle('activo', b.dataset.tema === tema));
}

// ------------------------- datos del equipo -------------------------

function htmlInterfaz(interfaz, conBoton) {
  const registrada = estado.macs.some((m) => m.mac === interfaz.mac);
  const boton = conBoton
    ? (registrada
      ? `<span class="estado ok">${icono('i-check')}Registrada</span>`
      : `<button class="boton boton-suave boton-chico" data-registrar-propia="${escapar(interfaz.mac)}">${icono('i-mas')}Registrar</button>`)
    : '';
  return `
    <div class="interfaz">
      <div class="interfaz-icono">${icono('i-wifi')}</div>
      <div class="interfaz-datos">
        <div class="interfaz-nombre">${escapar(interfaz.nombre)}</div>
        <div class="interfaz-valores">
          <button class="copiable" data-copiar="${escapar(interfaz.ip)}"><small>IP</small>${escapar(interfaz.ip)}${icono('i-copiar')}</button>
          <button class="copiable" data-copiar="${escapar(interfaz.mac)}"><small>MAC</small>${escapar(interfaz.mac)}${icono('i-copiar')}</button>
        </div>
      </div>
      ${boton}
    </div>`;
}

function dibujarInterfaces() {
  const interfaces = estado.equipo?.interfaces || [];
  const vacio = '<div class="vacio">No hay tarjetas de red conectadas. Conéctate al hotspot o al switch.</div>';
  $('#interfaces-panel').innerHTML = interfaces.map((i) => htmlInterfaz(i, false)).join('') || vacio;
  $('#interfaces-recibir').innerHTML = interfaces.map((i) => htmlInterfaz(i, false)).join('') || vacio;
  $('#interfaces-macs').innerHTML = interfaces.map((i) => htmlInterfaz(i, true)).join('') || vacio;
}

async function cargarEquipo() {
  estado.equipo = await api().datos_equipo();
  estado.macsPropias = new Set(estado.equipo.interfaces.map((i) => i.mac));
  $('#marca-equipo').textContent = estado.equipo.equipo;
  $('#config-equipo').textContent = estado.equipo.equipo;
  $('#huella-llave').textContent = estado.equipo.huella;
  $('#huella-llave').dataset.copiar = estado.equipo.huella;
  $('#equipo-puerto').textContent = estado.equipo.puerto;
  ponerReceptor(estado.equipo.receptor_activo);
  dibujarInterfaces();
}

// Las IP (y a veces la MAC) de esta PC cambian al pasarse a otra red (por ejemplo, al hotspot o al
// switch del profe). Se vuelven a leer para no mostrar una IP vieja. Solo se redibuja si cambiaron.
const PAGINAS_CON_DIRECCIONES = ['recibir', 'macs', 'config'];
let leyendoDirecciones = false;

async function actualizarDirecciones() {
  if (leyendoDirecciones || !estado.equipo) return;
  leyendoDirecciones = true;
  try {
    const { interfaces } = await api().datos_equipo();
    if (JSON.stringify(interfaces) === JSON.stringify(estado.equipo.interfaces)) return;
    estado.equipo.interfaces = interfaces;
    estado.macsPropias = new Set(interfaces.map((i) => i.mac));
    dibujarMacs();  // tambien redibuja las direcciones y la marca "Esta PC" de la lista
  } catch (error) {
    console.error(error);
  } finally {
    leyendoDirecciones = false;
  }
}

function paginaActual() {
  return document.querySelector('.pagina.activa')?.id.replace('pagina-', '');
}

// ------------------------- INICIO -------------------------

function saludo() {
  const hora = new Date().getHours();
  const parte = hora < 12 ? 'Buenos días' : hora < 19 ? 'Buenas tardes' : 'Buenas noches';
  return estado.equipo ? `${parte}, ${estado.equipo.equipo}` : parte;
}

function dibujarPanel() {
  $('#saludo').textContent = saludo();
  const h = estado.historial;
  const enviados = h.filter((r) => r.rol === 'enviado');
  const recibidos = h.filter((r) => r.rol === 'recibido');
  const integros = recibidos.filter((r) => r.resultado === 'ok').length;
  const alterados = recibidos.filter((r) => r.resultado === 'alterado').length;
  const rechazados = recibidos.filter((r) => r.resultado === 'rechazado').length;

  $('#stat-enviados').textContent = enviados.filter((r) => r.resultado === 'ok').length;
  $('#stat-recibidos').textContent = integros;
  $('#stat-alertas').textContent = alterados + rechazados;
  $('#stat-alertas').closest('.cifra').classList.toggle('hay', alterados + rechazados > 0);

  dibujarDona(integros, alterados + rechazados);
  dibujarDetecciones(recibidos);
  dibujarActividad(h);
}

function dibujarDona(integros, alterados) {
  // Una frase y una barra partida en dos
  const total = integros + alterados;
  if (!total) {
    $('#dona-integridad').innerHTML = '<p class="integridad-frase">Todavía no te han mandado nada.</p>';
    return;
  }
  $('#dona-integridad').innerHTML = `
    <p class="integridad-frase"><strong>${integros} de ${total}</strong>llegaron bien</p>
    <div class="barra-doble">
      ${integros ? `<i style="width:${(integros / total) * 100}%"></i>` : ''}
      ${alterados ? `<b style="width:${(alterados / total) * 100}%"></b>` : ''}
    </div>
    <div class="integridad-leyenda"><span>${integros} sin problema</span><span>${alterados} detenido(s)</span></div>`;
}

function dibujarDetecciones(recibidos) {
  const conteos = DETECCIONES.map((det) => recibidos.filter((r) =>
    det.paso === 'mac' ? r.resultado === 'rechazado' : r.resultado === 'alterado' && r.paso_fallo === det.paso).length);
  const maximo = Math.max(...conteos, 1);
  $('#detecciones').innerHTML = DETECCIONES.map((det, i) => `
    <li class="deteccion ${det.rosa ? 'rosa' : ''} ${conteos[i] ? '' : 'cero'}">
      <div><b>${det.nombre}</b><small>${det.sub}</small></div>
      <div class="deteccion-pista"><div class="deteccion-relleno" style="width:${(conteos[i] / maximo) * 100}%"></div></div>
      <div class="deteccion-num">${conteos[i]}</div>
    </li>`).join('');
}

function dibujarActividad(historial) {
  const filas = historial.slice(-5).reverse();
  $('#actividad-vacia').hidden = filas.length > 0;
  const problemas = { alterado: 'Venía alterado', rechazado: 'No estaba en tu lista', fallo: 'No se entregó' };
  $('#tabla-actividad').innerHTML = filas.map((r) => {
    const ok = r.resultado === 'ok';
    // Sin tipo: o lo rechazo la lista de MAC, o llego alterado antes de poder descifrar su nombre
    const sinTipo = r.resultado === 'rechazado' ? 'Intento de conexión' : 'Paquete';
    const titulo = !r.tipo ? sinTipo : r.tipo === 'archivo' ? `Archivo · ${r.nombre}` : 'Mensaje';
    let sub = r.rol === 'enviado' ? `Enviado a ${r.ip}` : `Recibido de ${r.ip}`;
    if (!ok) sub += ` · ${problemas[r.resultado] || 'Falló'}`;
    else if (r.alteraciones) sub += ` · al intento ${r.intentos}`;
    return `
      <li class="mov">
        <span class="mov-icono ${r.rol} ${ok ? '' : 'alerta'}">${icono(r.rol === 'enviado' ? 'i-enviar' : 'i-recibir')}</span>
        <div class="mov-texto">
          <b title="${escapar(titulo)}">${escapar(titulo)}</b>
          <small title="${escapar(r.detalle)}">${escapar(sub)}</small>
        </div>
        <div class="mov-lado">
          <span>${escapar(fechaHumana(r.fecha))}</span>
          <span class="mov-marca ${ok ? '' : 'mal'}">${icono(ok ? 'i-check' : 'i-x')}</span>
        </div>
      </li>`;
  }).join('');
}

async function recargarHistorial() {
  estado.historial = await api().historial();
  dibujarPanel();
}

// ------------------------- ENVIAR: formulario -------------------------

function cambiarModo(modo) {
  estado.modo = modo;
  $$('#selector-modo button').forEach((b) => b.classList.toggle('activo', b.dataset.modo === modo));
  $('#modo-mensaje').hidden = modo !== 'mensaje';
  $('#modo-archivo').hidden = modo !== 'archivo';
}

function contarBytes() {
  const bytes = new TextEncoder().encode($('#campo-mensaje').value).length;
  $('#contador-mensaje').textContent = `${bytes.toLocaleString('es-MX')} bytes`;
}

async function elegirArchivo() {
  const archivo = await api().elegir_archivo();
  if (!archivo) return;
  const limite = 1024 ** 3;
  if (archivo.tamano > limite) {
    aviso('El archivo pesa más de 1 GB, elige uno más chico', 'error');
    return;
  }
  estado.archivo = archivo;
  $('#archivo-nombre').textContent = archivo.nombre;
  $('#archivo-detalle').textContent = `${formatoBytes(archivo.tamano)} de 1 GB · clic para cambiarlo`;
  $('#medidor-archivo').hidden = false;
  $('#medidor-archivo-relleno').style.width = `${Math.max((archivo.tamano / limite) * 100, 1)}%`;
}

function medirPassword() {
  const p = $('#campo-password').value;
  let nivel = 0;
  if (p.length >= 8) nivel = 1;
  if (p.length >= 8 && /[a-z]/.test(p) && /[A-Z]/.test(p)) nivel = 2;
  if (nivel === 2 && /\d/.test(p)) nivel = 3;
  if (nivel === 3 && p.length >= 12 && /[^A-Za-z0-9]/.test(p)) nivel = 4;
  const textos = [
    'No viaja por la red: se convierte en la llave con PBKDF2',
    'Débil: mezcla mayúsculas y minúsculas',
    'Regular: agrega números',
    'Buena: con 12+ caracteres y símbolos sería fuerte',
    'Fuerte',
  ];
  $('#fuerza').dataset.nivel = p ? Math.max(nivel, 1) : 0;
  $('#fuerza-texto').textContent = p && p.length < 8 ? `Faltan ${8 - p.length} caracteres` : textos[nivel];
}

async function verificarIp() {
  const campo = $('#campo-ip');
  const ip = campo.value.trim();
  const caja = $('#verificacion');
  if (!ip) {
    campo.classList.add('invalida');
    campo.focus();
    return null;
  }
  const boton = $('#boton-verificar');
  boton.disabled = true;
  boton.innerHTML = `<span class="girando" style="border-color:var(--acento-borde);border-top-color:var(--acento)"></span>Buscando…`;
  try {
    const r = await api().verificar_ip(ip);
    caja.hidden = false;
    $('#ip-ok').hidden = !(r.ok && r.autorizada);
    if (!r.ok) {
      caja.className = 'verificacion error';
      caja.innerHTML = `${icono('i-alerta')}<span>${escapar(r.mensaje)}</span>`;
    } else if (!r.autorizada) {
      caja.className = 'verificacion error';
      caja.innerHTML = `${icono('i-x')}<span>MAC <code>${escapar(r.mac)}</code> no registrada</span>
        <button class="boton boton-peligro boton-chico" id="boton-ir-registrar">${icono('i-mas')}Registrarla</button>`;
      $('#boton-ir-registrar').onclick = () => {
        $('#campo-mac').value = r.mac.replace(/:/g, '-');
        irA('macs');
        abrirAgregar(true);
        $('#campo-mac-nombre').focus();
      };
    } else {
      caja.className = 'verificacion ok';
      caja.innerHTML = `${icono('i-check')}<span>MAC <code>${escapar(r.mac)}</code> autorizada</span>`;
    }
    return r;
  } finally {
    boton.disabled = false;
    boton.innerHTML = `${icono('i-buscar')}Verificar`;
  }
}

async function enviar() {
  const ip = $('#campo-ip').value.trim();
  const password = $('#campo-password').value;
  const confirmacion = $('#campo-password2').value;

  if (!ip) { $('#campo-ip').classList.add('invalida'); aviso('Escribe la IP del receptor', 'error'); return; }
  if (estado.modo === 'mensaje' && !$('#campo-mensaje').value.trim()) { aviso('Escribe el mensaje que quieres enviar', 'error'); return; }
  if (estado.modo === 'archivo' && !estado.archivo) { aviso('Selecciona un archivo', 'error'); return; }
  if (password.length < 8) { $('#campo-password').classList.add('invalida'); aviso('El password debe tener al menos 8 caracteres', 'error'); return; }
  if (password !== confirmacion) { $('#campo-password2').classList.add('invalida'); aviso('Los passwords no coinciden', 'error'); return; }

  const mensaje = $('#campo-mensaje').value;
  // Lo que se muestra en las escenas (nunca el password)
  envio.reiniciar({
    ip,
    modo: estado.modo,
    nombre: estado.modo === 'archivo' ? estado.archivo.nombre : 'Mensaje de texto',
    bytes: estado.modo === 'archivo' ? estado.archivo.tamano : new TextEncoder().encode(mensaje).length,
    vistaPrevia: estado.modo === 'mensaje' ? mensaje.slice(0, 140) : '',
    ataque: estado.ataque,
    inicio: new Date(),
  });
  envio.intento = 1;
  $('#pagina-enviar').dataset.vista = 'proceso';

  ponerEnviando(true);
  const r = await api().enviar({
    ip,
    modo: estado.modo,
    mensaje,
    ruta: estado.archivo?.ruta,
    password,
    ataque: estado.ataque,
  });
  if (!r.ok) {
    ponerEnviando(false);
    aviso(r.mensaje, 'error');
    $('#pagina-enviar').dataset.vista = 'formulario';
  }
  // Si salio bien, Python va mandando los eventos y el proceso se dibuja solo
}

function ponerEnviando(enviando) {
  estado.enviando = enviando;
  const boton = $('#boton-enviar');
  boton.disabled = enviando;
  boton.innerHTML = enviando
    ? '<span class="girando"></span><span>Cifrando y enviando…</span>'
    : `${icono('i-enviar')}<span>Cifrar y enviar</span>`;
  const insignia = $('#insignia-enviar');
  insignia.hidden = !enviando;
  insignia.classList.toggle('ocupado', enviando);
}

function dibujarMiniPasos() {
  $('#mini-pasos').innerHTML = PASOS_ENVIO.map((p) => `
    <li><span class="mp-icono">${icono(p.icono)}</span><div><b>${escapar(p.titulo)}</b><small>${escapar(p.detalle)}</small></div></li>`).join('');
}

function volverAlFormulario(limpiar) {
  if (limpiar) {
    $('#campo-mensaje').value = '';
    contarBytes();
  }
  $('#pagina-enviar').dataset.vista = 'formulario';
}

// ------------------------- REPRODUCTOR DE ESCENAS -------------------------
// Python avisa cada paso casi al instante, asi que cada evento se guarda como una "escena"
// y se muestran una por una con un tiempo minimo, para que se alcance a ver que pasa.
// Se usa igual para el envio y para la recepcion. Cada escena pertenece a un "grupo":
// en el envio es el numero de intento; en la recepcion, el numero de paquete.

const TIEMPO_ESCENA = { normal: 2300, corto: 1500, largo: 3600 };
const TIEMPO_TRABAJANDO = 900;  // cuanto se ve el "calculando…" antes del resultado
const VELOCIDADES = { lento: 1.7, normal: 1, rapido: 0.45 };

// Para presentar: velocidad y modo paso a paso (se recuerdan entre sesiones)
const presentacion = {
  velocidad: VELOCIDADES[leerPreferencia('cryptolink-velocidad')] ? leerPreferencia('cryptolink-velocidad') : 'normal',
  pasoAPaso: leerPreferencia('cryptolink-paso-a-paso') === '1',
};

class Reproductor {
  constructor(raiz, opciones) {
    this.raiz = raiz;
    this.pasos = opciones.pasos;
    this.htmlEscena = opciones.htmlEscena;
    this.cabeza = opciones.cabeza;
    this.vacio = opciones.vacio;
    this.sinTrabajo = opciones.sinTrabajo || [];
    this.reiniciar(null);

    this.el('anterior').addEventListener('click', () => this.ir(this.actual - 1));
    this.el('siguiente').addEventListener('click', () => this.ir(this.actual + 1));
    this.el('modo').addEventListener('click', () => this.seguirEnVivo());
    this.el('pasador').addEventListener('click', (ev) => {
      const boton = ev.target.closest('[data-escena]');
      if (boton && boton.dataset.escena !== '') this.ir(Number(boton.dataset.escena));
    });
  }

  el(nombre) {
    return this.raiz.querySelector(`[data-p="${nombre}"]`);
  }

  reiniciar(contexto) {
    this.contexto = contexto;
    this.escenas = [];
    this.actual = -1;   // escena en pantalla
    this.visto = -1;    // hasta donde se ha llegado "en vivo" (la fila de pasos no se adelanta a esto)
    this.desde = 0;
    this.enVivo = true;
    this.firmaDibujada = '';
    if (this.vacio) this.el('escenario').innerHTML = this.vacio();
    else this.el('escenario').innerHTML = `<div class="escena"><div class="escena-dibujo"><span class="girando grande"></span></div>
      <div class="escena-texto"><span class="escena-etiqueta">Empezando</span><h2>Preparando…</h2></div></div>`;
    this.dibujarPasador();
    this.dibujarPie();
  }

  guardar(datos) {
    const existente = this.escenas.find((e) => e.clave === datos.clave);
    if (existente) Object.assign(existente, datos);
    else this.escenas.push(datos);
    if (this.actual === -1) this.mostrar(0);
  }

  // Agrega datos a una escena que ya existe (por ejemplo, los bytes que van llegando)
  completar(clave, datos) {
    const escena = this.escenas.find((e) => e.clave === clave);
    if (escena) Object.assign(escena, datos);
  }

  get escena() {
    return this.escenas[this.actual];
  }

  esFinal(escena) {
    return escena && (escena.tipo === 'fin' || escena.tipo === 'rechazo');
  }

  duracion(escena) {
    let base = TIEMPO_ESCENA.normal;
    if (escena.tipo === 'ataque' || escena.tipo === 'reenvio') base = TIEMPO_ESCENA.largo;
    else if (this.sinTrabajo.includes(escena.paso)) base = TIEMPO_ESCENA.corto;
    return base * VELOCIDADES[presentacion.velocidad];
  }

  mostrar(indice) {
    this.actual = indice;
    this.desde = Date.now();
    if (this.enVivo) this.visto = Math.max(this.visto, indice);
    this.firmaDibujada = '';
    this.dibujar();
  }

  // Cada 200 ms: si esta "en vivo" y ya paso el tiempo de la escena, avanza a la siguiente
  avanzar() {
    if (this.actual < 0) return;
    const escena = this.escena;
    const hayOtra = this.actual < this.escenas.length - 1;
    if (this.enVivo && hayOtra && !presentacion.pasoAPaso && escena.estado !== 'activo'
        && Date.now() - this.desde >= this.duracion(escena)) {
      this.mostrar(this.actual + 1);
      return;
    }
    this.dibujar();  // solo redibuja si cambio algo
  }

  // Anterior/Siguiente, la fila de pasos o las flechas del teclado
  ir(indice) {
    if (indice < 0 || indice >= this.escenas.length) return;
    // "Siguiente" desde lo ultimo que se vio en vivo sigue en vivo (asi funciona el paso a paso)
    if (!(this.enVivo && indice === this.actual + 1)) this.enVivo = false;
    this.mostrar(indice);
  }

  seguirEnVivo() {
    if (this.enVivo) return;
    this.enVivo = true;
    this.mostrar(Math.max(this.visto, 0));
    this.desde = Date.now() - TIEMPO_TRABAJANDO;  // esa escena ya se vio: no repetir el "calculando"
  }

  // Vuelve a reproducir un grupo (un intento o un paquete) desde su primera escena
  repetir(grupo) {
    const inicio = this.escenas.findIndex((e) => e.grupo === grupo);
    if (inicio < 0) return;
    this.enVivo = true;
    this.visto = inicio;
    this.mostrar(inicio);
  }

  trabajando(escena) {
    // El paso sigue en curso, o acaba de aparecer y se muestra un momento "calculando…"
    if (escena.tipo !== 'paso') return false;
    if (escena.estado === 'activo') return true;
    const tiempo = TIEMPO_TRABAJANDO * Math.min(VELOCIDADES[presentacion.velocidad], 1.3);
    return this.enVivo && !this.sinTrabajo.includes(escena.paso) && Date.now() - this.desde < tiempo;
  }

  dibujar() {
    const escena = this.escena;
    if (!escena) return;
    const enCurso = this.trabajando(escena);
    const clave = [escena.clave, escena.estado, escena.valor, escena.calculado, enCurso].join('|');
    const completa = `${clave}|${this.enVivo}|${this.escenas.length}|${presentacion.pasoAPaso}|${this.visto}`;
    if (completa !== this.firmaDibujada) {
      if (!this.firmaDibujada.startsWith(`${clave}|`)) this.el('escenario').innerHTML = this.htmlEscena(escena, enCurso, this);
      this.firmaDibujada = completa;
      this.dibujarPasador();
      this.dibujarPie();
    }
    this.dibujarProgreso(escena);
  }

  dibujarProgreso(escena) {
    const barra = this.el('escenario').querySelector('[data-progreso]');
    if (!barra || escena.bytes === undefined) return;
    const relleno = barra.querySelector('i');
    if (escena.total) {
      const porcentaje = Math.min(100, (escena.bytes / escena.total) * 100);
      relleno.style.width = `${porcentaje}%`;
      barra.querySelector('span').textContent = `${formatoBytes(escena.bytes)} de ${formatoBytes(escena.total)} · ${Math.round(porcentaje)} %`;
    } else {
      // Al recibir no se sabe el tamano total: rayas mientras llega, barra llena cuando termina
      const listo = escena.estado === 'ok';
      barra.classList.toggle('sin-total', !listo);
      relleno.style.width = listo ? '100%' : '';
      barra.querySelector('span').textContent = `${formatoBytes(escena.bytes)} recibidos`;
    }
  }

  // Estado de cada paso del grupo tal como se ha ido MOSTRANDO (no se adelanta a lo que aun no se ve)
  estadoMostrado(grupo) {
    const vistos = {};
    const limite = Math.max(this.visto, this.actual);
    this.escenas.forEach((e, i) => {
      if (e.tipo !== 'paso' || e.grupo !== grupo || i > limite) return;
      vistos[e.paso] = { indice: i, estado: i === this.actual && this.trabajando(e) ? 'activo' : e.estado };
    });
    return vistos;
  }

  dibujarPasador() {
    const escena = this.escena;
    const grupo = escena ? escena.grupo : null;
    const vistos = escena ? this.estadoMostrado(grupo) : {};
    const listos = this.pasos.filter((p) => vistos[p.id]?.estado === 'ok').length;

    this.el('pasador').innerHTML = this.pasos.map((p) => {
      const v = vistos[p.id];
      const clase = v ? v.estado : 'pendiente';
      const viendo = escena && escena.tipo === 'paso' && escena.paso === p.id ? 'viendo' : '';
      const dibujo = clase === 'ok' ? 'i-check' : clase === 'error' ? 'i-x' : p.icono;
      return `
        <li class="${clase} ${viendo}">
          <button data-escena="${v ? v.indice : ''}" ${v ? '' : 'disabled'} title="${escapar(p.titulo)}">
            <span class="pp-icono">${icono(dibujo)}</span>${escapar(p.corto)}
          </button>
        </li>`;
    }).join('');

    const terminado = this.esFinal(escena) && escena.ok !== false;
    this.el('avance').style.width = `${terminado ? 100 : (listos / this.pasos.length) * 100}%`;
    if (escena) this.cabeza(escena, this);
  }

  dibujarPie() {
    this.el('anterior').disabled = this.actual <= 0;
    this.el('siguiente').disabled = this.actual >= this.escenas.length - 1;
    const modo = this.el('modo');
    const alFinal = this.esFinal(this.escena) && this.actual === this.escenas.length - 1;
    if (this.actual < 0) {
      modo.className = 'proceso-modo';
      modo.innerHTML = '<span class="punto"></span>Esperando';
    } else if (alFinal) {
      modo.className = 'proceso-modo';
      modo.innerHTML = 'Puedes revisar cualquier paso';
    } else if (this.enVivo) {
      modo.className = 'proceso-modo vivo';
      modo.innerHTML = presentacion.pasoAPaso
        ? '<span class="punto"></span>Paso a paso · usa Siguiente o →'
        : '<span class="punto"></span>En vivo';
    } else {
      const yaTermino = this.esFinal(this.escenas[this.visto]);
      modo.className = 'proceso-modo boton-vivo';
      modo.innerHTML = yaTermino ? `${icono('i-adelantar')}Ver resultado` : `${icono('i-play')}Seguir en vivo`;
    }
  }
}

// Controles de presentacion: estan en las dos tarjetas y se mantienen iguales
function dibujarPresentacion() {
  $$('[data-control="velocidad"] button').forEach((b) => b.classList.toggle('activo', b.dataset.vel === presentacion.velocidad));
  $$('[data-control="paso-a-paso"]').forEach((b) => b.classList.toggle('activo', presentacion.pasoAPaso));
  [envio, recepcion].forEach((r) => r.dibujarPie());
}

// ---- piezas para dibujar escenas ----

function hashCaja(titulo, valor, enCurso, extra = '') {
  if (enCurso || !valor) {
    return `<div class="hash-caja esperando"><small>${escapar(titulo)}</small><span></span><span style="width:80%"></span><span style="width:55%"></span></div>`;
  }
  return `<button class="hash-caja ${extra}" data-copiar="${escapar(valor)}" title="Clic para copiar">
    <small>${escapar(titulo)}<em>${valor.length} caracteres</em></small><span class="letras">${escapar(valor)}</span></button>`;
}

// Las dos huellas una debajo de la otra; si no coinciden, se marca desde donde cambian
function comparacion(esperado, calculado, enCurso) {
  if (enCurso || !calculado) {
    return `<div class="comparar">
      ${hashCaja('Venía en el paquete', esperado, !esperado)}
      <div class="comparar-signo">${icono('i-buscar')}</div>
      ${hashCaja('Calculada aquí con lo que llegó', null, true)}</div>`;
  }
  const iguales = esperado === calculado;
  let distinto = 0;
  while (distinto < calculado.length && calculado[distinto] === esperado[distinto]) distinto++;
  const marcado = iguales ? escapar(calculado)
    : `${escapar(calculado.slice(0, distinto))}<mark>${escapar(calculado.slice(distinto))}</mark>`;
  return `<div class="comparar ${iguales ? 'iguales' : 'distintas'}">
    ${hashCaja('Venía en el paquete', esperado, false)}
    <div class="comparar-signo">${icono(iguales ? 'i-check' : 'i-x')}<span>${iguales ? 'Coinciden' : 'No coinciden'}</span></div>
    <button class="hash-caja ${iguales ? 'bien' : 'mal'}" data-copiar="${escapar(calculado)}" title="Clic para copiar">
      <small>Calculada aquí con lo que llegó<em>${calculado.length} caracteres</em></small><span class="letras">${marcado}</span></button>
  </div>`;
}

function nodo(iconoNombre, nombre, sub, clase = '') {
  return `<div class="nodo"><div class="nodo-caja ${clase}">${icono(iconoNombre)}</div><b>${escapar(nombre)}</b>${sub ? `<span>${escapar(sub)}</span>` : ''}</div>`;
}

function via(clase, iconoNombre) {
  return `<div class="via ${clase}"><span class="via-ficha">${icono(iconoNombre)}</span></div>`;
}

function maquina(nombre, sub, enCurso) {
  return `<div class="fila-dibujo ${enCurso ? 'trabajando' : ''}" style="width:auto;gap:8px">
    <span class="flechita">${icono('i-flecha-der')}</span>
    <span class="maquina">${escapar(nombre)}${sub ? `<small>${escapar(sub)}</small>` : ''}</span>
    <span class="flechita">${icono('i-flecha-der')}</span></div>`;
}

function fichaDoc(nombre, sub, cifrada, chica, iconoDoc = 'i-archivo') {
  return `<div class="ficha-doc ${cifrada ? 'cifrada' : ''} ${chica ? 'chica' : ''}">
    <span class="zona-icono">${icono(cifrada ? 'i-archivo-candado' : iconoDoc)}</span><div><b>${escapar(nombre)}</b><small>${escapar(sub)}</small></div></div>`;
}

function barraProgreso() {
  return '<div class="barra-progreso" data-progreso><i></i><span>Calculando…</span></div>';
}

// Envoltura comun de una escena: dibujo a la izquierda, explicacion a la derecha
function envolverEscena({ mal, alarma, dibujo, etiquetaIcono, etiqueta, titulo, texto, estadoHtml = '', dato, extra = '' }) {
  return `
    <div class="escena ${mal ? 'mal' : ''}">
      <div class="escena-dibujo ${alarma ? 'alarma' : ''}">${dibujo}</div>
      <div class="escena-texto">
        <span class="escena-etiqueta">${icono(etiquetaIcono)}${escapar(etiqueta)}</span>
        <h2>${escapar(titulo)}</h2>
        <p>${texto}</p>
        ${estadoHtml}
        ${dato ? `<div class="escena-dato">${icono('i-registro')}<span>${escapar(dato)}</span></div>` : ''}
        ${extra}
      </div>
    </div>`;
}

function estadoDePaso(enCurso, mal) {
  if (enCurso) return '<div class="escena-estado"><span class="girando"></span>Trabajando…</div>';
  return mal ? `<div class="escena-estado">${icono('i-x')}Falló</div>` : `<div class="escena-estado">${icono('i-check')}Listo</div>`;
}

// ------------------------- ENVIAR: escenas -------------------------

function textoEscenaEnvio(escena, enCurso, rep) {
  const c = rep.contexto;
  const mal = escena.estado === 'error';
  const cosa = c.modo === 'archivo' ? 'el archivo' : 'el mensaje';
  const iconoDoc = c.modo === 'archivo' ? 'i-archivo' : 'i-mensaje';

  const textos = {
    1: {
      titulo: enCurso ? 'Pidiéndole su llave pública al receptor' : mal ? 'No se pudo obtener su llave' : 'Ya tienes la llave pública del receptor',
      texto: 'Antes de mandar nada, le pides al otro equipo su llave pública RSA-2048. Con ella vas a encerrar la llave del cifrado para que solo él la pueda abrir. Se pide otra vez en cada intento.',
      dibujo: `
        <div class="fila-dibujo">
          ${nodo('i-laptop', 'Tu equipo', '', 'verde')}
          ${via(enCurso ? 'vuelta' : mal ? 'roja' : 'hecha', mal ? 'i-x' : 'i-llave')}
          ${nodo('i-monitor', 'Receptor', c.ip, mal ? 'rojo' : '')}
        </div>
        ${!mal || escena.valor ? hashCaja(escena.texto.includes('PRIMERA') ? 'Huella de su llave · primera vez, compárala' : 'Huella de su llave', escena.valor, enCurso) : ''}`,
    },
    2: {
      titulo: 'Esto es lo que vas a mandar',
      texto: `Por ahora ${cosa} está tal cual, sin cifrar, y solo existe en tu equipo. Lo que viaje por la red ya no se va a poder leer.`,
      dibujo: `${fichaDoc(c.nombre, formatoBytes(c.bytes), false, false, iconoDoc)}
        ${c.vistaPrevia ? `<div class="burbuja-texto" style="max-width:340px">${escapar(c.vistaPrevia)}${c.vistaPrevia.length >= 140 ? '…' : ''}</div>` : ''}`,
    },
    3: {
      titulo: enCurso ? 'Sacando la huella del original…' : 'Huella del original lista',
      texto: 'SHA-384 lee todo el contenido, junto con el nombre y el tipo, y saca una huella de 96 caracteres. Si cambiara una sola letra, la huella sería completamente distinta. El receptor la recalcula al final para confirmar que llegó igual.',
      dibujo: `
        <div class="fila-dibujo">${fichaDoc(c.nombre, 'original', false, true, iconoDoc)}${maquina('SHA-384', '', enCurso)}${nodo('i-hash', '', '', enCurso ? '' : 'solido')}</div>
        ${hashCaja('SHA-384 del original', escena.valor, enCurso)}`,
    },
    4: {
      titulo: enCurso ? 'Cifrando…' : 'Ya va cifrado',
      texto: 'Tu contraseña pasa 200,000 veces por PBKDF2 y se vuelve una llave de 256 bits. Con ella, Camellia revuelve el contenido. Después esa llave se encierra con la llave pública del receptor (RSA): solo su llave privada la puede abrir.',
      dibujo: `
        <div class="dos-filas">
          <span class="etiqueta-fila">1. Tu contraseña se vuelve llave</span>
          <div class="fila-dibujo">${nodo('i-candado', '••••••••', '')}${maquina('PBKDF2', '200,000 vueltas', enCurso)}${nodo('i-llave', 'Llave', '256 bits', 'verde')}</div>
          <span class="etiqueta-fila">2. Se cifra el contenido y se encierra la llave</span>
          <div class="fila-dibujo">${fichaDoc(c.nombre, 'original', false, true, iconoDoc)}${maquina('Camellia-256', '', enCurso)}${fichaDoc('Cifrado', enCurso ? '…' : 'ilegible', !enCurso, true)}</div>
          <div class="fila-dibujo">${nodo('i-llave', 'Llave', '')}${maquina('RSA-2048', 'llave del receptor', enCurso)}${nodo('i-candado', 'Llave cifrada', '', enCurso ? '' : 'solido')}</div>
        </div>`,
    },
    5: {
      titulo: enCurso ? 'Sacando la huella del cifrado…' : 'Huella del cifrado lista',
      texto: 'Ahora la huella es del contenido YA cifrado. Si alguien en la red le cambia un solo bit, el receptor lo nota en su paso 11, antes de intentar abrirlo.',
      dibujo: `
        <div class="fila-dibujo">${fichaDoc('Cifrado', 'Camellia-256', true, true)}${maquina('SHA-512', '', enCurso)}${nodo('i-hash', '', '', enCurso ? '' : 'solido')}</div>
        ${hashCaja('SHA-512 del cifrado', escena.valor, enCurso)}`,
    },
    6: {
      titulo: enCurso ? 'Sacando la huella de la llave cifrada…' : 'Huella de la llave cifrada lista',
      texto: 'La llave cifrada con RSA también lleva su propia huella. Es lo primero que revisa el receptor (paso 9): si alguien la tocó, ni siquiera intenta abrirla.',
      dibujo: `
        <div class="fila-dibujo">${nodo('i-candado', 'Llave cifrada', 'RSA', 'verde')}${maquina('BLAKE2b', '', enCurso)}${nodo('i-hash', '', '', enCurso ? '' : 'solido')}</div>
        ${hashCaja('BLAKE2 de la llave cifrada', escena.valor, enCurso)}`,
    },
    firma: {
      titulo: enCurso ? 'Firmando el encabezado…' : 'Encabezado firmado con tu llave privada',
      texto: 'Todo se junta en un encabezado y se firma con la llave privada de tu equipo (RSA-PSS). Así el receptor sabe que lo mandaste tú, que nadie cambió nada y que no es un paquete viejo repetido.',
      dibujo: `
        <ul class="encabezado-lista">
          <small>Encabezado del paquete</small>
          <li><code>meta_cifrada</code><b>nombre y tipo, cifrados</b></li>
          <li><code>password_cifrado</code><b>llave cifrada con RSA</b></li>
          <li><code>hash_sha384 · sha512 · blake2</code><b>las 3 huellas</b></li>
          <li class="nueva"><code>llave_publica_emisor</code><b>tu llave pública</b></li>
          <li class="nueva"><code>fecha · id</code><b>para que no se repita</b></li>
          ${enCurso ? '' : `<span class="sello">${icono('i-sello')}</span>`}
        </ul>`,
    },
    7: {
      titulo: enCurso ? `Viajando hacia ${c.ip}…` : mal ? 'El receptor encontró algo raro' : 'El receptor lo revisó y lo aceptó',
      texto: 'Por la red solo viaja lo cifrado y el encabezado firmado. El receptor revisa en orden: BLAKE2 → SHA-512 → firma → abre la llave con RSA → descifra con Camellia → SHA-384. Si algo no cuadra, lo borra sin abrirlo y te pide repetir.',
      dibujo: `
        <div class="fila-dibujo">
          ${nodo('i-laptop', 'Tu equipo', '', 'verde')}
          ${via(enCurso ? 'ida' : mal ? 'roja' : 'hecha', mal ? 'i-alerta' : enCurso ? 'i-paquete' : 'i-check')}
          ${nodo('i-monitor', 'Receptor', c.ip, enCurso ? '' : mal ? 'rojo' : 'solido')}
        </div>
        ${barraProgreso()}`,
    },
  };
  return textos[escena.paso];
}

function htmlEscenaEnvio(escena, enCurso, rep) {
  if (escena.tipo === 'ataque') return htmlEscenaAtaque(escena);
  if (escena.tipo === 'reenvio') return htmlEscenaReenvio(escena);
  if (escena.tipo === 'fin') return htmlEscenaFinEnvio(escena, rep);

  const definicion = PASOS_ENVIO.find((p) => p.id === escena.paso);
  const t = textoEscenaEnvio(escena, enCurso, rep);
  const mal = escena.estado === 'error' && !enCurso;
  return envolverEscena({
    mal,
    alarma: mal,
    dibujo: t.dibujo,
    etiquetaIcono: definicion.icono,
    etiqueta: `Paso ${PASOS_ENVIO.indexOf(definicion) + 1} de ${PASOS_ENVIO.length} · ${definicion.corto}`,
    titulo: t.titulo,
    texto: escapar(t.texto),
    estadoHtml: estadoDePaso(enCurso, mal),
    dato: enCurso ? '' : escena.texto,
  });
}

function htmlEscenaAtaque(escena) {
  const explicacion = {
    1: ['Alguien cambió 1 bit de la llave cifrada', 'Simulamos a un atacante en la red que voltea un solo bit de la llave cifrada. BLAKE2 lo debería detectar en el paso 9 del receptor.'],
    2: ['Alguien cambió 1 bit del mensaje cifrado', 'Simulamos a un atacante que voltea un solo bit del contenido cifrado. SHA-512 lo debería detectar en el paso 11 del receptor.'],
    3: ['Alguien cambió el mensaje y rehízo el SHA-512', 'El atacante voltea un bit y recalcula el SHA-512 para disimular. Pero no tiene tu llave privada, así que no puede rehacer la firma: la firma lo delata.'],
  }[escena.ataque] || ['Ataque simulado', escena.texto];
  return envolverEscena({
    mal: true,
    alarma: true,
    dibujo: `
      <div class="fila-dibujo">
        ${nodo('i-laptop', 'Tu equipo', '', 'verde')}
        ${via('roja ida', 'i-rayo')}
        ${nodo('i-alerta', 'Atacante', 'en la red', 'rojo')}
      </div>
      <div class="bits"><span>0</span><span>1</span><span>1</span><span>0</span><span class="volteado">1</span><span>0</span><span>0</span><span>1</span></div>
      <span class="bits-nota">Un bit volteado</span>`,
    etiquetaIcono: 'i-alerta',
    etiqueta: 'Ataque simulado · solo en el intento 1',
    titulo: explicacion[0],
    texto: escapar(explicacion[1]),
    dato: escena.texto,
  });
}

function htmlEscenaReenvio(escena) {
  return envolverEscena({
    mal: true,
    alarma: true,
    dibujo: `<div class="grande-icono rojo">${icono('i-repetir')}</div>`,
    etiquetaIcono: 'i-escudo',
    etiqueta: 'El receptor se defendió',
    titulo: 'Lo detectó, lo borró y pidió repetir',
    texto: 'El receptor no abrió nada: borró lo que le llegó y te pidió mandarlo otra vez. Tu equipo empieza de nuevo desde el paso 1. Hay hasta 3 intentos.',
    dato: escena.texto,
  });
}

function htmlEscenaFinEnvio(escena, rep) {
  const c = rep.contexto;
  const valorDe = (paso) => rep.escenas.filter((e) => e.tipo === 'paso' && e.paso === paso && e.grupo === escena.grupo).pop()?.valor;
  const corto = (v) => (v ? `${v.slice(0, 10)}…${v.slice(-6)}` : '—');
  const filas = [
    ['Llave del receptor', valorDe(1)],
    ['SHA-384 del original', valorDe(3)],
    ['SHA-512 del cifrado', valorDe(5)],
    ['BLAKE2 de la llave cifrada', valorDe(6)],
    ['Firmado con tu llave', valorDe('firma')],
  ];
  const resumen = escena.ok
    ? `<ul class="resumen">${filas.map(([n, v]) => `<li>${icono('i-check')}<span>${n}</span><code>${escapar(corto(v))}</code></li>`).join('')}
        ${escena.alteraciones ? `<li class="mal">${icono('i-alerta')}<span>Se detectaron ${escena.alteraciones} alteración(es) y se recuperó en el intento ${escena.intentos}</span></li>` : ''}</ul>`
    : '';
  return envolverEscena({
    mal: !escena.ok,
    alarma: !escena.ok,
    dibujo: `<div class="grande-icono ${escena.ok ? '' : 'rojo'}">${icono(escena.ok ? 'i-check' : 'i-x')}</div>`,
    etiquetaIcono: escena.ok ? 'i-escudo-check' : 'i-alerta',
    etiqueta: escena.ok ? 'Terminado' : 'No se entregó',
    titulo: escena.ok ? 'Entregado íntegro' : 'No se pudo entregar',
    texto: escena.ok
      ? `El receptor comprobó las huellas y la firma, y ya tiene ${c.modo === 'archivo' ? `el archivo ${escapar(c.nombre)}` : 'tu mensaje'}.`
      : escapar(escena.texto),
    extra: `${resumen}
      <div class="escena-botones">
        <button class="boton boton-principal" data-accion="otro">${icono(escena.ok ? 'i-enviar' : 'i-editar')}${escena.ok ? 'Enviar otra cosa' : 'Volver al formulario'}</button>
        <button class="boton boton-fantasma" data-accion="reporte">${icono('i-registro')}Guardar reporte</button>
        <button class="boton boton-fantasma" data-accion="repetir">${icono('i-repetir')}Ver otra vez</button>
      </div>`,
  });
}

function cabezaEnvio(escena, rep) {
  const c = rep.contexto;
  if (!c) return;
  const terminado = escena.tipo === 'fin';
  rep.el('titulo').textContent = c.modo === 'archivo' ? c.nombre : 'Mensaje de texto';
  rep.el('icono').innerHTML = icono(c.modo === 'archivo' ? 'i-archivo' : 'i-mensaje');
  rep.el('sub').textContent = `Para ${c.ip} · ${formatoBytes(c.bytes)} · intento ${escena.grupo} de 3`;
  rep.raiz.querySelectorAll('[data-p="intentos"] i').forEach((punto, i) => {
    const n = i + 1;
    punto.className = n < escena.grupo ? 'fallido'
      : n === escena.grupo ? (terminado ? (escena.ok ? 'exito' : 'fallido') : 'actual') : '';
  });
}

const envio = new Reproductor($('#proceso-envio'), {
  pasos: PASOS_ENVIO,
  htmlEscena: htmlEscenaEnvio,
  cabeza: cabezaEnvio,
  sinTrabajo: [2],
});

function eventoEnvio(e) {
  if (!envio.contexto) return;
  const g = envio.intento;
  if (e.evento === 'intento') {
    envio.intento = e.intento;
  } else if (e.evento === 'paso') {
    envio.guardar({ clave: `${g}-${e.paso}`, tipo: 'paso', grupo: g, paso: e.paso, estado: e.estado, texto: e.texto, valor: e.valor });
  } else if (e.evento === 'progreso') {
    envio.completar(`${g}-7`, { bytes: e.bytes, total: e.total });
  } else if (e.evento === 'ataque') {
    envio.guardar({ clave: `${g}-ataque`, tipo: 'ataque', grupo: g, ataque: e.ataque, texto: e.texto });
  } else if (e.evento === 'reenvio') {
    envio.guardar({ clave: `${g}-reenvio`, tipo: 'reenvio', grupo: g, texto: e.texto });
  } else if (e.evento === 'fin') {
    ponerEnviando(false);
    envio.contexto.fin = new Date();
    envio.guardar({ clave: 'fin', tipo: 'fin', grupo: e.intentos || g, ok: e.ok, texto: e.texto, intentos: e.intentos, alteraciones: e.alteraciones });
    if (e.ok) {
      $('#campo-password').value = '';
      $('#campo-password2').value = '';
      medirPassword();
    }
    aviso(e.ok ? 'Entregado íntegro' : e.texto, e.ok ? 'ok' : 'error');
    recargarHistorial();
  }
}

// ------------------------- RECIBIR: escenas -------------------------

function htmlRecepcionVacia() {
  return `
    <div class="escena">
      <div class="escena-dibujo">
        <div class="radar ${estado.receptorActivo ? 'activo' : ''} radar-grande"><div class="radar-centro">${icono('i-wifi')}</div></div>
      </div>
      <div class="escena-texto">
        <span class="escena-etiqueta">${icono('i-escudo-check')}Proceso de verificación</span>
        <h2>${estado.receptorActivo ? 'Esperando a que te manden algo' : 'Inicia el receptor para recibir'}</h2>
        <p>Cuando llegue un paquete, aquí vas a ver cada revisión mientras pasa: primero las huellas (BLAKE2 y SHA-512),
        luego la firma del emisor, después se abre la llave con RSA, se descifra con Camellia y al final se compara el SHA-384.
        Si algo no cuadra, se detiene ahí y se borra sin abrirlo.</p>
      </div>
    </div>`;
}

function textoEscenaRecepcion(escena, enCurso, rep) {
  const info = rep.paquetes[escena.grupo] || {};
  const mal = escena.estado === 'error';
  const comparar = () => comparacion(escena.esperado, escena.calculado, enCurso);

  const textos = {
    llegada: {
      titulo: enCurso ? `Llegando de ${info.ip}…` : 'Llegó un paquete cifrado',
      texto: 'Su MAC está en tu lista, así que se aceptó la conexión. El paquete se guarda tal cual, todavía cifrado: nada se abre hasta pasar todas las revisiones.',
      dibujo: `
        <div class="fila-dibujo">
          ${nodo('i-monitor', 'Emisor', info.ip)}
          ${via(enCurso ? 'ida' : 'hecha', enCurso ? 'i-paquete' : 'i-check')}
          ${nodo('i-laptop', 'Tu equipo', '', 'verde')}
        </div>
        ${barraProgreso()}`,
    },
    9: {
      titulo: enCurso ? 'Comparando la huella de la llave cifrada…' : mal ? 'La llave cifrada fue alterada' : 'La llave cifrada llegó intacta',
      texto: 'El emisor mandó el BLAKE2 de la llave cifrada. Aquí se vuelve a calcular con lo que llegó: si alguien en la red cambió un solo bit, las dos huellas no coinciden y se detiene todo.',
      dibujo: comparar(),
    },
    11: {
      titulo: enCurso ? 'Comparando la huella del mensaje cifrado…' : mal ? 'El mensaje cifrado fue alterado' : 'El mensaje cifrado llegó intacto',
      texto: 'Se calcula el SHA-512 del archivo cifrado que llegó y se compara con el que venía en el paquete. Todavía no se descifra nada.',
      dibujo: comparar(),
    },
    firma: {
      titulo: enCurso ? 'Revisando quién lo mandó…' : mal ? 'No se pudo confirmar quién lo mandó' : 'Lo mandó quien dice ser',
      texto: 'Con la llave pública del emisor se comprueba la firma RSA-PSS del encabezado. Además se revisa que esa llave sea la que ya se conocía de su MAC, que el paquete sea reciente (10 minutos) y que no haya llegado antes.',
      dibujo: `
        <ul class="revisiones ${mal ? 'mal' : ''}">
          ${['Firma RSA-PSS del encabezado', 'Llave = la conocida de su MAC', 'Paquete reciente', 'No es un paquete repetido'].map((r) =>
            `<li>${enCurso ? '<span class="girando"></span>' : icono(mal ? 'i-alerta' : 'i-check')}${r}</li>`).join('')}
        </ul>
        ${mal ? '' : hashCaja('Huella de la llave del emisor', escena.valor, enCurso)}`,
    },
    12: {
      titulo: enCurso ? 'Abriendo la llave con tu llave privada…' : mal ? 'No se pudo abrir la llave' : 'Llave recuperada',
      texto: 'La llave de Camellia venía encerrada con RSA usando tu llave pública. Solo tu llave privada, que está guardada y protegida en este equipo, la puede abrir.',
      dibujo: `<div class="fila-dibujo">${nodo('i-candado', 'Llave cifrada', 'RSA', 'verde')}${maquina('RSA-2048', 'tu llave privada', enCurso)}${nodo('i-llave', 'Llave', '256 bits', enCurso ? '' : mal ? 'rojo' : 'solido')}</div>`,
    },
    10: {
      titulo: enCurso ? 'Descifrando el contenido…' : mal ? 'No se pudo descifrar' : 'Contenido descifrado',
      texto: 'Con esa llave, Camellia-256 regresa el contenido a como estaba. También se descifran el nombre y el tipo. El archivo cifrado se borra.',
      dibujo: `<div class="fila-dibujo">${fichaDoc('Cifrado', 'lo que llegó', true, true)}${maquina('Camellia-256', '', enCurso)}${fichaDoc('Contenido', enCurso ? '…' : mal ? 'error' : 'legible', false, true)}</div>`,
    },
    13: {
      titulo: enCurso ? 'Comprobando que es idéntico al original…' : mal ? 'No es igual al original' : 'Es idéntico al original',
      texto: 'Último paso: se saca el SHA-384 de lo descifrado (con nombre y tipo) y se compara con el que calculó el emisor antes de cifrar. Si coinciden, llegó exactamente lo que te mandaron.',
      dibujo: comparar(),
    },
  };
  return textos[escena.paso];
}

function htmlEscenaRecepcion(escena, enCurso, rep) {
  if (escena.tipo === 'fin') return htmlEscenaFinRecepcion(escena, rep);
  if (escena.tipo === 'rechazo') return htmlEscenaRechazo(escena);

  const definicion = PASOS_RECEPCION.find((p) => p.id === escena.paso);
  const t = textoEscenaRecepcion(escena, enCurso, rep);
  const mal = escena.estado === 'error' && !enCurso;
  const numero = typeof escena.paso === 'number' ? `Paso ${escena.paso} · ` : '';
  return envolverEscena({
    mal,
    alarma: mal,
    dibujo: t.dibujo,
    etiquetaIcono: definicion.icono,
    etiqueta: `${numero}${definicion.corto} · revisión ${PASOS_RECEPCION.indexOf(definicion) + 1} de ${PASOS_RECEPCION.length}`,
    titulo: t.titulo,
    texto: escapar(t.texto),
    estadoHtml: estadoDePaso(enCurso, mal),
    dato: enCurso ? '' : escena.texto,
  });
}

function htmlEscenaFinRecepcion(escena, rep) {
  const info = rep.paquetes[escena.grupo] || {};
  const paso = PASOS_RECEPCION.find((p) => p.id === escena.paso);
  let contenido = '';
  if (escena.ok && escena.mensaje !== undefined) {
    contenido = `<div class="burbuja-texto">${escapar(escena.mensaje)}</div>`;
  } else if (escena.ok) {
    contenido = fichaDoc(escena.archivo, `${formatoBytes(escena.bytes)} · en recibidos`, false, false);
  }
  const revisadas = ['BLAKE2 coincide', 'SHA-512 coincide', 'Firma válida', 'Llave abierta con RSA', 'Descifrado con Camellia', 'SHA-384 coincide'];
  return envolverEscena({
    mal: !escena.ok,
    alarma: !escena.ok,
    dibujo: `<div class="grande-icono ${escena.ok ? '' : 'rojo'}">${icono(escena.ok ? 'i-check' : 'i-x')}</div>${contenido}`,
    etiquetaIcono: escena.ok ? 'i-escudo-check' : 'i-alerta',
    etiqueta: escena.ok ? `Paquete de ${info.ip || 'otro equipo'}` : 'Paquete descartado',
    titulo: escena.ok ? 'Llegó íntegro' : paso ? `Se detuvo en ${paso.corto}` : 'Se descartó el paquete',
    texto: escena.ok
      ? (escena.mensaje !== undefined ? 'Pasó las 6 revisiones. El mensaje es exactamente el que te mandaron.' : `Pasó las 6 revisiones y se guardó como <b>${escapar(escena.archivo)}</b>.`)
      : `${escapar(escena.texto)} No se abrió ni se guardó nada.`,
    extra: `
      ${escena.ok ? `<ul class="resumen">${revisadas.map((r) => `<li>${icono('i-check')}<span>${r}</span></li>`).join('')}</ul>` : ''}
      <div class="escena-botones">
        ${escena.ok && escena.archivo ? `<button class="boton boton-principal" data-accion="carpeta">${icono('i-carpeta')}Abrir carpeta</button>` : ''}
        <button class="boton boton-fantasma" data-accion="reporte">${icono('i-registro')}Guardar reporte</button>
        <button class="boton boton-fantasma" data-accion="repetir">${icono('i-repetir')}Ver otra vez</button>
      </div>`,
  });
}

function htmlEscenaRechazo(escena) {
  return envolverEscena({
    mal: true,
    alarma: true,
    dibujo: `
      <div class="fila-dibujo">
        ${nodo('i-monitor', 'Desconocido', escena.ip, 'rojo')}
        ${via('roja', 'i-x')}
        ${nodo('i-escudo', 'Tu equipo', '', 'verde')}
      </div>`,
    etiquetaIcono: 'i-alerta',
    etiqueta: 'Equipo no autorizado',
    titulo: 'Se rechazó una conexión',
    texto: `${escapar(escena.ip)} (MAC ${escapar(escena.mac)}) no está en tu lista de equipos autorizados, así que no se le acepta nada. Si es alguien de confianza, agrégalo en Equipos.`,
    extra: `<div class="escena-botones"><button class="boton boton-fantasma" data-accion="equipos">${icono('i-equipos')}Ir a Equipos</button></div>`,
  });
}

function cabezaRecepcion(escena, rep) {
  const info = rep.paquetes[escena.grupo] || { ip: escena.ip, mac: escena.mac };
  rep.el('titulo').textContent = escena.tipo === 'rechazo' ? `Conexión de ${escena.ip}` : `Paquete de ${info.ip}`;
  rep.el('sub').textContent = `MAC ${info.mac || escena.mac} · paquete ${escena.grupo} de esta sesión`;
  rep.el('icono').innerHTML = icono(escena.tipo === 'rechazo' ? 'i-alerta' : 'i-paquete');
}

const recepcion = new Reproductor($('#proceso-recepcion'), {
  pasos: PASOS_RECEPCION,
  htmlEscena: htmlEscenaRecepcion,
  cabeza: cabezaRecepcion,
  vacio: htmlRecepcionVacia,
});
recepcion.paquetes = {};
recepcion.numero = 0;

// Un paquete nuevo: si se estaba revisando uno viejo, se salta a lo nuevo
function nuevoPaqueteEnVivo(indice) {
  if (!recepcion.enVivo || recepcion.actual === -1) {
    recepcion.enVivo = true;
    recepcion.mostrar(indice);
  }
}

// ------------------------- RECIBIR -------------------------

function ponerReceptor(activo) {
  estado.receptorActivo = activo;
  const puerto = estado.equipo?.puerto ?? 5050;
  $('#chip-receptor').classList.toggle('activo', activo);
  $('#chip-receptor-texto').textContent = activo ? `Receptor activo · ${puerto}` : 'Receptor detenido';
  $('#usuario-punto').classList.toggle('activo', activo);
  $('#usuario-punto').title = activo ? 'Receptor activo' : 'Receptor detenido';
  $('#radar').classList.toggle('activo', activo);
  $('#receptor-estado').textContent = activo ? 'Receptor activo' : 'Receptor detenido';
  $('#receptor-sub').textContent = activo
    ? `Escuchando en el puerto ${puerto} · solo acepta equipos de tu lista`
    : 'Inícialo para que otro equipo te pueda enviar';
  const boton = $('#boton-receptor');
  boton.className = `boton ${activo ? 'detener' : 'boton-principal'}`;
  boton.innerHTML = activo ? `${icono('i-stop')}<span>Detener</span>` : `${icono('i-play')}<span>Iniciar</span>`;
  if (recepcion.actual === -1) recepcion.el('escenario').innerHTML = htmlRecepcionVacia();

  // Tarjeta de estado de Inicio (el texto depende del rol elegido)
  const rol = document.body.dataset.rol;
  let titulo;
  let sub;
  let encendido = true;
  if (rol === 'emisor') {
    titulo = 'Listo para enviar';
    sub = 'Este equipo solo envía. Puedes cambiarlo en Configuración.';
  } else if (activo) {
    titulo = rol === 'receptor' ? 'Listo para recibir' : 'Listo para enviar y recibir';
    sub = `Receptor activo · Puerto ${puerto}`;
  } else {
    titulo = rol === 'receptor' ? 'El receptor está apagado' : 'Listo para enviar';
    sub = rol === 'receptor'
      ? 'Inícialo para que te puedan mandar mensajes y archivos.'
      : 'El receptor está apagado: nadie te puede mandar nada hasta que lo inicies.';
    encendido = rol !== 'receptor';
  }
  $('#hero-titulo').textContent = titulo;
  $('#hero-sub').textContent = sub;
  $('#hero-punto').classList.toggle('apagado', !encendido);
  $('#hero-punto').innerHTML = icono(encendido ? 'i-check' : 'i-wifi');
  $('#hero-receptor').innerHTML = activo ? `${icono('i-stop')}<span>Detener receptor</span>` : `${icono('i-play')}<span>Iniciar receptor</span>`;
}

async function alternarReceptor() {
  const botones = [$('#boton-receptor'), $('#hero-receptor')];
  botones.forEach((b) => { b.disabled = true; });
  try {
    const r = estado.receptorActivo ? await api().detener_receptor() : await api().iniciar_receptor();
    if (!r.ok) aviso(r.mensaje, 'error');
    else ponerReceptor(!estado.receptorActivo);
  } finally {
    botones.forEach((b) => { b.disabled = false; });
  }
}

function agregarABandeja(e, ip) {
  const item = document.createElement('div');
  item.className = 'burbuja';
  const esTexto = e.mensaje !== undefined;
  item.innerHTML = `
    <span class="burbuja-icono">${icono(esTexto ? 'i-mensaje' : 'i-archivo')}</span>
    <div class="burbuja-cuerpo">
      <b>${esTexto ? 'Mensaje' : escapar(e.archivo)}</b>
      <small>De ${escapar(ip || 'otro equipo')}${esTexto ? '' : ` · ${formatoBytes(e.bytes)} · guardado en recibidos`}</small>
      ${esTexto ? '<div class="burbuja-texto"></div>' : ''}
    </div>
    <span class="burbuja-hora">${escapar(e.hora)}</span>`;
  if (esTexto) item.querySelector('.burbuja-texto').textContent = e.mensaje;
  $('#bandeja').prepend(item);
  $('#bandeja-vacia').hidden = true;
}

function eventoRecepcion(e) {
  const g = recepcion.numero;
  if (e.evento === 'estado') {
    ponerReceptor(e.activo);
  } else if (e.evento === 'aviso') {
    aviso(e.texto, 'error');
  } else if (e.evento === 'paquete') {
    recepcion.numero += 1;
    const n = recepcion.numero;
    recepcion.paquetes[n] = { ip: e.ip, mac: e.mac, inicio: new Date() };
    recepcion.guardar({ clave: `${n}-llegada`, tipo: 'paso', grupo: n, paso: 'llegada', estado: 'activo', texto: e.texto });
    nuevoPaqueteEnVivo(recepcion.escenas.length - 1);
    marcarRecibir();
  } else if (e.evento === 'progreso') {
    recepcion.completar(`${g}-llegada`, { bytes: e.bytes });
  } else if (e.evento === 'guardado') {
    recepcion.completar(`${g}-llegada`, { estado: 'ok', texto: e.texto, bytes: e.bytes });
  } else if (e.evento === 'paso') {
    // Si el paquete llego roto antes de los pasos, el error viene sin numero de paso
    const paso = e.paso ?? 'llegada';
    // Si ya empezaron las revisiones, la llegada termino (aunque no se haya visto el aviso de guardado)
    const llegada = recepcion.escenas.find((x) => x.clave === `${g}-llegada`);
    if (paso !== 'llegada' && llegada?.estado === 'activo') llegada.estado = 'ok';
    recepcion.guardar({
      clave: `${g}-${paso}`, tipo: 'paso', grupo: g, paso, estado: e.estado, texto: e.texto,
      valor: e.valor, esperado: e.esperado, calculado: e.calculado,
    });
  } else if (e.evento === 'rechazo') {
    recepcion.numero += 1;
    const n = recepcion.numero;
    recepcion.paquetes[n] = { ip: e.ip, mac: e.mac, inicio: new Date() };
    recepcion.guardar({ clave: `${n}-rechazo`, tipo: 'rechazo', grupo: n, ip: e.ip, mac: e.mac, texto: e.texto });
    nuevoPaqueteEnVivo(recepcion.escenas.length - 1);
    aviso(e.texto, 'error');
    marcarRecibir();
    recargarHistorial();
  } else if (e.evento === 'fin') {
    if (recepcion.paquetes[g]) recepcion.paquetes[g].fin = new Date();
    recepcion.guardar({
      clave: `${g}-fin`, tipo: 'fin', grupo: g, ok: e.ok, texto: e.texto, paso: e.paso,
      mensaje: e.mensaje, archivo: e.archivo, bytes: e.bytes,
    });
    if (e.ok) {
      agregarABandeja(e, recepcion.paquetes[g]?.ip);
      aviso(e.mensaje !== undefined ? 'Llegó un mensaje nuevo' : `Llegó el archivo ${e.archivo}`, 'ok');
    } else {
      aviso(e.texto, 'error');
    }
    recargarHistorial();
  }
}

function marcarRecibir() {
  // Punto en el menu si llega algo mientras se ve otra pagina
  if (!$('#pagina-recibir').classList.contains('activa')) $('#insignia-recibir').hidden = false;
}

// ------------------------- REPORTE -------------------------
// Un archivo HTML con todos los pasos, hashes y el resultado; se abre en cualquier navegador
// (y desde ahi se puede imprimir como PDF para el reporte de la practica)

function filaReporte(e) {
  const nombres = {
    ataque: 'Ataque simulado', reenvio: 'El receptor pidió repetir', fin: 'Resultado', rechazo: 'Conexión rechazada',
  };
  const lista = e.paso === undefined ? null : [...PASOS_ENVIO, ...PASOS_RECEPCION].find((p) => p.id === e.paso);
  const titulo = e.tipo === 'paso' ? `${typeof e.paso === 'number' ? `Paso ${e.paso} · ` : ''}${lista ? lista.titulo : e.paso}` : nombres[e.tipo];
  const hashes = [
    e.valor && `<div><small>Valor</small><code>${escapar(e.valor)}</code></div>`,
    e.esperado && `<div><small>Venía en el paquete</small><code>${escapar(e.esperado)}</code></div>`,
    e.calculado && `<div><small>Calculado al recibir</small><code>${escapar(e.calculado)}</code></div>`,
  ].filter(Boolean).join('');
  const bien = e.tipo === 'paso' ? e.estado === 'ok' : e.tipo === 'fin' ? e.ok : false;
  return `<tr class="${bien ? 'ok' : 'mal'}"><td>${bien ? '✔' : '✘'}</td><td><b>${escapar(titulo)}</b><p>${escapar(e.texto)}</p>${hashes}</td></tr>`;
}

async function guardarReporte(rep, tipo, grupo) {
  const escenas = tipo === 'envio' ? rep.escenas : rep.escenas.filter((e) => e.grupo === grupo);
  const fin = escenas.find((e) => e.tipo === 'fin' || e.tipo === 'rechazo');
  const ahora = new Date();
  const fecha = ahora.toLocaleString('es-MX');
  let datos;
  if (tipo === 'envio') {
    const c = rep.contexto;
    datos = [
      ['Qué', c.modo === 'archivo' ? `Archivo ${c.nombre}` : 'Mensaje de texto'],
      ['Tamaño', formatoBytes(c.bytes)],
      ['Desde', estado.equipo?.equipo || ''],
      ['Hacia', c.ip],
      ['Ataque simulado', { 0: 'Ninguno', 1: 'Password cifrado', 2: 'Mensaje cifrado', 3: 'Mensaje + SHA-512' }[c.ataque] || 'Ninguno'],
      ['Intentos', fin?.intentos ?? '—'],
    ];
  } else {
    const info = rep.paquetes[grupo] || {};
    datos = [
      ['Qué', fin?.archivo ? `Archivo ${fin.archivo}` : fin?.mensaje !== undefined ? 'Mensaje de texto' : '—'],
      ['De', `${info.ip} (MAC ${info.mac})`],
      ['Para', estado.equipo?.equipo || ''],
    ];
  }
  const resultado = fin ? (fin.ok ? 'Íntegro' : 'Falló o fue alterado') : 'Sin terminar';
  const html = `<!doctype html><html lang="es"><head><meta charset="utf-8"><title>Reporte CryptoLink</title>
<style>
body{font-family:"Segoe UI",system-ui,sans-serif;color:#17211C;max-width:860px;margin:32px auto;padding:0 20px;font-size:14px}
h1{font-size:22px;margin:0 0 4px}h1+p{color:#66736B;margin:0 0 20px}
.datos{display:grid;grid-template-columns:160px 1fr;gap:4px 12px;margin-bottom:18px}.datos b{color:#66736B;font-weight:600}
.resultado{display:inline-block;padding:4px 12px;border-radius:99px;font-weight:700;margin-bottom:18px}
.resultado.ok{background:#E2F4E9;color:#0C6A3F}.resultado.mal{background:#FDECE8;color:#B23A26}
table{width:100%;border-collapse:collapse}td{border-top:1px solid #E3E8E0;padding:10px 8px;vertical-align:top}
td:first-child{width:24px;font-weight:700}tr.intento td{background:#F3F6F1;color:#66736B;font-weight:700;font-size:12px;text-transform:uppercase;letter-spacing:.5px;padding:6px 8px}tr.ok td:first-child{color:#12824E}tr.mal td:first-child{color:#D04A33}
td p{margin:2px 0 6px;color:#2E3B34}small{display:block;color:#66736B;font-size:11px;margin-top:4px}
code{font-family:Consolas,monospace;font-size:11px;word-break:break-all}
</style></head><body>
<h1>Reporte de ${tipo === 'envio' ? 'envío' : 'recepción'} · CryptoLink</h1><p>Generado el ${escapar(fecha)}</p>
<div class="resultado ${fin?.ok ? 'ok' : 'mal'}">${resultado}</div>
<div class="datos">${datos.map(([k, v]) => `<b>${escapar(k)}</b><span>${escapar(v)}</span>`).join('')}</div>
<table>${escenas.map((e, i) => {
  const otroIntento = tipo === 'envio' && e.tipo !== 'fin' && (i === 0 || escenas[i - 1].grupo !== e.grupo);
  return `${otroIntento ? `<tr class="intento"><td colspan="2">Intento ${e.grupo}</td></tr>` : ''}${filaReporte(e)}`;
}).join('')}</table>
<p style="color:#66736B;margin-top:24px">Algoritmos: Camellia-256-CBC, PBKDF2 (200,000 iteraciones), RSA-2048 OAEP, SHA-384, SHA-512, BLAKE2b y firma RSA-PSS.</p>
</body></html>`;
  const dos = (n) => String(n).padStart(2, '0');
  const sello = `${ahora.getFullYear()}${dos(ahora.getMonth() + 1)}${dos(ahora.getDate())}_${dos(ahora.getHours())}${dos(ahora.getMinutes())}`;
  const r = await api().guardar_reporte(`reporte_${tipo}_${sello}.html`, html);
  if (r.ok) aviso('Reporte guardado. Ábrelo en el navegador para imprimirlo como PDF', 'ok');
}

// ------------------------- ROL DE ESTE EQUIPO -------------------------

function mostrarSelectorRol() {
  const ultimo = leerPreferencia('cryptolink-rol');
  $$('.rol').forEach((b) => b.classList.toggle('ultimo', b.dataset.rol === ultimo));
  $('#selector-rol').hidden = false;
  $(`.rol[data-rol="${ultimo || 'ambos'}"]`)?.focus();
}

async function elegirRol(rol) {
  document.body.dataset.rol = rol;
  guardarPreferencia('cryptolink-rol', rol);
  $('#texto-rol').textContent = `Rol: ${ROLES[rol]}`;
  $('#selector-rol').hidden = true;

  // El receptor arranca solo; si el equipo solo envia, no se queda escuchando
  if ((rol === 'receptor' && !estado.receptorActivo) || (rol === 'emisor' && estado.receptorActivo)) {
    await alternarReceptor();
  }
  ponerReceptor(estado.receptorActivo);
  irA(rol === 'emisor' ? 'enviar' : rol === 'receptor' ? 'recibir' : 'panel');
}

// ------------------------- EQUIPOS AUTORIZADOS -------------------------

function dibujarMacs() {
  const lista = estado.macs;
  $('#macs-sub').textContent = `${lista.length} ${lista.length === 1 ? 'equipo autorizado' : 'equipos autorizados'} · solo ellos pueden hablar con este equipo`;
  $('#macs-vacia').hidden = lista.length > 0;
  $('#lista-macs').innerHTML = lista.map((m) => `
    <div class="mac-fila">
      <div class="mac-avatar">${icono(estado.macsPropias.has(m.mac) ? 'i-laptop' : 'i-monitor')}</div>
      <div class="mac-datos">
        <div class="mac-nombre">${escapar(m.nombre)}${estado.macsPropias.has(m.mac) ? '<span class="mac-propia">Esta PC</span>' : ''}</div>
        <div class="mac-direccion">${escapar(m.mac)}</div>
        <div class="mac-llave">${icono('i-llave')}${m.huella ? `Llave ${escapar(m.huella)}` : 'Llave aún no conocida (se guarda en el primer envío)'}</div>
      </div>
      <span class="estado ok">Autorizado</span>
      <button class="mac-menu-boton" data-menu-mac="${escapar(m.mac)}" title="Más opciones">${icono('i-puntos')}</button>
    </div>`).join('');
  dibujarInterfaces();
}

function abrirMenuMac(boton) {
  const fila = boton.closest('.mac-fila');
  const yaAbierto = fila.querySelector('.mac-menu');
  $$('.mac-menu').forEach((m) => m.remove());
  if (yaAbierto) return;
  const menu = document.createElement('div');
  menu.className = 'mac-menu';
  menu.innerHTML = `<button data-borrar-mac="${escapar(boton.dataset.menuMac)}">${icono('i-basura')}Quitar de la lista</button>`;
  fila.appendChild(menu);
}

function abrirAgregar(abrir) {
  $('#caja-agregar').hidden = !abrir;
  if (abrir) $('#campo-mac-nombre').focus();
}

async function cargarMacs(soloSiCambio = false) {
  const lista = await api().listar_macs();
  // Si no cambio nada no se redibuja (asi no se cierra un menu que este abierto)
  if (soloSiCambio && JSON.stringify(lista) === JSON.stringify(estado.macs)) return;
  estado.macs = lista;
  dibujarMacs();
}

// La llave de un equipo se guarda en disco en cuanto se conoce (al pedirla el emisor o al
// validar la firma el receptor). Estos eventos avisan que pudo haber una llave nueva en la lista.
function puedeHaberLlaveNueva(e) {
  if (e.evento === 'fin') return true;
  if (e.evento !== 'paso' || e.estado !== 'ok') return false;
  return (e.canal === 'envio' && e.paso === 1) || (e.canal === 'recepcion' && e.paso === 'firma');
}

async function registrarMac(nombre, mac) {
  const r = await api().registrar_mac(nombre, mac);
  if (!r.ok) {
    aviso(r.mensaje, 'error');
    return false;
  }
  estado.macs = r.macs;
  dibujarMacs();
  aviso('Equipo agregado', 'ok');
  return true;
}

function formatearMac(campo) {
  const limpio = campo.value.toUpperCase().replace(/[^0-9A-F]/g, '').slice(0, 12);
  campo.value = limpio.match(/.{1,2}/g)?.join('-') ?? '';
}

// ------------------------- REGISTRO -------------------------

function pasaFiltro(linea) {
  if (estado.filtro === 'todo') return true;
  if (estado.filtro === 'alertas') return linea.nivel === 'error' || linea.nivel === 'alerta';
  return linea.canal === estado.filtro;
}

function htmlLinea(l) {
  const canales = { envio: 'Envío', recepcion: 'Recepción', macs: 'Equipos' };
  const iconos = { envio: 'i-enviar', recepcion: 'i-recibir', macs: 'i-equipos' };
  const dibujo = l.nivel === 'error' || l.nivel === 'alerta' ? 'i-alerta' : l.evento === 'paso' ? 'i-check' : iconos[l.canal] || 'i-registro';
  const sub = `${canales[l.canal] || l.canal}${l.evento === 'paso' && l.paso !== null ? ` · paso ${l.paso}` : ''}`;
  return `<li class="linea-registro ${l.canal} ${l.nivel}">
    <span class="lr-icono">${icono(dibujo)}</span>
    <div class="lr-cuerpo">
      <b>${escapar(l.texto)}</b>
      <small>${escapar(sub)}${l.valor ? ` · <code>${escapar(l.valor)}</code>` : ''}</small>
    </div>
    <span class="lr-hora">${escapar(l.hora)}</span>
  </li>`;
}

function dibujarRegistro() {
  const visibles = estado.registro.filter(pasaFiltro);
  $('#consola').innerHTML = visibles.map(htmlLinea).join('');
  $('#consola-vacia').hidden = visibles.length > 0;
  $('#consola').scrollTop = $('#consola').scrollHeight;
}

function agregarAlRegistro(e) {
  // Los pasos "activo" (en curso) y el avance en bytes no se guardan: solo los resultados
  if ((e.evento === 'paso' && e.estado === 'activo') || e.evento === 'progreso') return;
  estado.registro.push(e);
  if (estado.registro.length > 800) estado.registro.shift();
  if (!pasaFiltro(e)) return;
  const consola = $('#consola');
  const pegadoAbajo = consola.scrollHeight - consola.scrollTop - consola.clientHeight < 40;
  consola.insertAdjacentHTML('beforeend', htmlLinea(e));
  $('#consola-vacia').hidden = true;
  if (pegadoAbajo) consola.scrollTop = consola.scrollHeight;
}

// ------------------------- eventos de Python -------------------------

let pidiendo = false;

async function revisarEventos() {
  if (pidiendo) return;
  pidiendo = true;
  try {
    const eventos = await api().eventos();
    for (const e of eventos) {
      agregarAlRegistro(e);
      if (e.canal === 'envio') eventoEnvio(e);
      else if (e.canal === 'recepcion') eventoRecepcion(e);
    }
    // Para que la pagina Equipos muestre la llave en cuanto se guarda, sin reiniciar el programa
    if (eventos.some(puedeHaberLlaveNueva)) cargarMacs(true);
  } catch (error) {
    console.error(error);
  } finally {
    pidiendo = false;
  }
}

// ------------------------- arranque -------------------------

// El reproductor que se esta viendo (para las flechas del teclado)
function reproductorVisible() {
  if ($('#pagina-enviar').classList.contains('activa') && $('#pagina-enviar').dataset.vista === 'proceso') return envio;
  if ($('#pagina-recibir').classList.contains('activa') && recepcion.actual >= 0) return recepcion;
  return null;
}

function conectarControles() {
  $$('.menu-item').forEach((b) => b.addEventListener('click', () => irA(b.dataset.pagina)));
  $('#chip-receptor').addEventListener('click', () => irA('recibir'));
  $('#boton-usuario').addEventListener('click', () => irA('config'));

  document.addEventListener('click', (ev) => {
    // Copiar IP, MAC o hashes con un clic (delegado, porque se dibujan despues)
    const copiable = ev.target.closest('[data-copiar]');
    if (copiable && copiable.dataset.copiar) copiar(copiable.dataset.copiar);

    const propia = ev.target.closest('[data-registrar-propia]');
    if (propia) registrarMac(`${estado.equipo.equipo} (esta PC)`, propia.dataset.registrarPropia);

    const menuMac = ev.target.closest('[data-menu-mac]');
    if (menuMac) abrirMenuMac(menuMac);
    else if (!ev.target.closest('.mac-menu')) $$('.mac-menu').forEach((m) => m.remove());

    const borrarMac = ev.target.closest('[data-borrar-mac]');
    if (borrarMac) {
      confirmarConSegundoClic(borrarMac, 'Clic otra vez para quitarlo', async () => {
        const r = await api().borrar_mac(borrarMac.dataset.borrarMac);
        estado.macs = r.macs;
        dibujarMacs();
        aviso('Equipo quitado de la lista', 'ok');
      });
    }

    // Botones dentro de las escenas
    const accion = ev.target.closest('[data-accion]');
    if (accion) {
      const rep = accion.closest('#proceso-envio') ? envio : recepcion;
      const escena = rep.escena;
      if (accion.dataset.accion === 'otro') volverAlFormulario(envio.escenas.at(-1)?.ok);
      if (accion.dataset.accion === 'repetir') rep.repetir(rep === envio ? 1 : escena.grupo);
      if (accion.dataset.accion === 'reporte') guardarReporte(rep, rep === envio ? 'envio' : 'recepcion', escena.grupo);
      if (accion.dataset.accion === 'carpeta') api().abrir_recibidos();
      if (accion.dataset.accion === 'equipos') irA('macs');
    }

    // Presentacion: velocidad y paso a paso
    const velocidad = ev.target.closest('[data-vel]');
    if (velocidad) {
      presentacion.velocidad = velocidad.dataset.vel;
      guardarPreferencia('cryptolink-velocidad', presentacion.velocidad);
      dibujarPresentacion();
    }
    if (ev.target.closest('[data-control="paso-a-paso"]')) {
      presentacion.pasoAPaso = !presentacion.pasoAPaso;
      guardarPreferencia('cryptolink-paso-a-paso', presentacion.pasoAPaso ? '1' : '0');
      dibujarPresentacion();
    }
  });

  // Flechas del teclado para presentar (sin estorbar cuando se escribe en un campo)
  document.addEventListener('keydown', (ev) => {
    if (ev.target instanceof Element && ev.target.closest('input, textarea')) return;
    const rep = reproductorVisible();
    if (!rep) return;
    if (ev.key === 'ArrowRight') { rep.ir(rep.actual + 1); ev.preventDefault(); }
    if (ev.key === 'ArrowLeft') { rep.ir(rep.actual - 1); ev.preventDefault(); }
  });

  // Quitar el borde rojo en cuanto el usuario corrige el campo
  $$('.entrada').forEach((campo) => campo.addEventListener('input', () => campo.classList.remove('invalida')));

  // Enviar
  $$('#selector-modo button').forEach((b) => b.addEventListener('click', () => cambiarModo(b.dataset.modo)));
  $$('#selector-ataque .ataque').forEach((b) => b.addEventListener('click', () => {
    estado.ataque = b.dataset.ataque;
    const elegido = $('#ataque-elegido');
    elegido.textContent = estado.ataque === '0' ? 'Sin ataque' : `Ataque: ${b.querySelector('strong').textContent}`;
    elegido.classList.toggle('peligro', estado.ataque !== '0');
    $$('#selector-ataque .ataque').forEach((x) => x.classList.toggle('activo', x === b));
  }));
  $('#campo-mensaje').addEventListener('input', contarBytes);
  $('#campo-password').addEventListener('input', medirPassword);
  $('#campo-ip').addEventListener('input', () => { $('#verificacion').hidden = true; $('#ip-ok').hidden = true; });
  $('#campo-ip').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') verificarIp(); });
  $('#boton-verificar').addEventListener('click', verificarIp);
  $('#boton-archivo').addEventListener('click', elegirArchivo);
  $('#boton-enviar').addEventListener('click', enviar);
  $$('.ver-password').forEach((b) => b.addEventListener('click', () => {
    const campo = document.getElementById(b.dataset.objetivo);
    const mostrar = campo.type === 'password';
    campo.type = mostrar ? 'text' : 'password';
    b.innerHTML = icono(mostrar ? 'i-ojo-no' : 'i-ojo');
  }));

  // Recibir
  $('#boton-receptor').addEventListener('click', alternarReceptor);
  $('#boton-carpeta').addEventListener('click', () => api().abrir_recibidos());

  // Equipos
  $('#boton-agregar').addEventListener('click', () => abrirAgregar($('#caja-agregar').hidden));
  $('#boton-cancelar-mac').addEventListener('click', () => abrirAgregar(false));
  $('#campo-mac').addEventListener('input', (ev) => formatearMac(ev.target));
  $('#boton-registrar-mac').addEventListener('click', async () => {
    const campoMac = $('#campo-mac');
    if (campoMac.value.length !== 17) {
      campoMac.classList.add('invalida');
      aviso('La MAC debe tener 12 dígitos hexadecimales', 'error');
      return;
    }
    if (await registrarMac($('#campo-mac-nombre').value, campoMac.value)) {
      campoMac.value = '';
      $('#campo-mac-nombre').value = '';
      abrirAgregar(false);
    }
  });

  // Registro
  $$('#filtros-registro [data-filtro]').forEach((b) => b.addEventListener('click', () => {
    estado.filtro = b.dataset.filtro;
    $$('#filtros-registro [data-filtro]').forEach((x) => x.classList.toggle('activo', x === b));
    dibujarRegistro();
  }));
  $('#boton-limpiar-registro').addEventListener('click', () => { estado.registro = []; dibujarRegistro(); });

  // Rol y configuracion
  $$('.rol').forEach((b) => b.addEventListener('click', () => elegirRol(b.dataset.rol)));
  $('#boton-rol').addEventListener('click', mostrarSelectorRol);
  $$('#selector-tema button').forEach((b) => b.addEventListener('click', () => ponerTema(b.dataset.tema)));
  $('#boton-borrar-historial').addEventListener('click', (ev) => {
    confirmarConSegundoClic(ev.currentTarget, 'Clic otra vez', async () => {
      await api().borrar_historial();
      await recargarHistorial();
      aviso('Historial borrado', 'ok');
    });
  });

  // Inicio
  $('#hero-enviar').addEventListener('click', () => irA('enviar'));
  $('#hero-receptor').addEventListener('click', alternarReceptor);
  $('#ver-todo').addEventListener('click', () => irA('registro'));
}

async function iniciar() {
  conectarControles();
  dibujarMiniPasos();
  dibujarPresentacion();
  $$('#selector-tema button').forEach((b) => b.classList.toggle('activo', b.dataset.tema === document.documentElement.dataset.theme));
  dibujarPanel();
  dibujarRegistro();
  await cargarEquipo();
  await cargarMacs();
  await recargarHistorial();
  setInterval(revisarEventos, 250);
  setInterval(() => { envio.avanzar(); recepcion.avanzar(); }, 200);
  // Mientras se ve una pagina con las direcciones de esta PC, se revisan cada 3 segundos
  setInterval(() => { if (PAGINAS_CON_DIRECCIONES.includes(paginaActual())) actualizarDirecciones(); }, 3000);
  mostrarSelectorRol();
}

// pywebview avisa cuando ya se puede usar window.pywebview.api
if (window.pywebview?.api) iniciar();
else window.addEventListener('pywebviewready', iniciar, { once: true });
