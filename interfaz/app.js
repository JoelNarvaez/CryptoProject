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
  panel: ['Panel', 'Resumen de la actividad de este equipo'],
  enviar: ['Enviar', 'Cifra un mensaje o archivo y mándalo a otro equipo'],
  recibir: ['Recibir', 'Valida, descifra y guarda lo que llega'],
  macs: ['Equipos autorizados', 'Solo las MAC de esta lista se pueden comunicar'],
  registro: ['Registro', 'Bitácora detallada de la sesión'],
};

const PASOS_ENVIO = [
  { id: 1, titulo: 'Llave pública del receptor', detalle: 'Se pide la llave RSA en cada intento' },
  { id: 2, titulo: 'Captura del contenido', detalle: 'Mensaje o archivo de hasta 1 GB' },
  { id: 3, titulo: 'SHA-384 del original', detalle: 'Para comprobar al final que llegó íntegro' },
  { id: 4, titulo: 'Cifrado Camellia + RSA', detalle: 'PBKDF2 → Camellia-256; la llave viaja con RSA' },
  { id: 5, titulo: 'SHA-512 del cifrado', detalle: 'Detecta cambios en el mensaje cifrado' },
  { id: 6, titulo: 'BLAKE2 del password cifrado', detalle: 'Detecta cambios en la llave cifrada' },
  { id: 7, titulo: 'Envío al receptor', detalle: 'TCP puerto 5050', icono: 'i-enviar' },
];

const PASOS_RECEPCION = [
  { id: 9, titulo: 'BLAKE2 del password cifrado', detalle: 'Primero se revisa la llave cifrada' },
  { id: 11, titulo: 'SHA-512 del mensaje cifrado', detalle: 'Luego el mensaje cifrado' },
  { id: 12, titulo: 'Descifrar password con RSA', detalle: 'Con la llave privada de este equipo' },
  { id: 10, titulo: 'Descifrar mensaje con Camellia', detalle: 'Y se borra el archivo cifrado' },
  { id: 13, titulo: 'SHA-384 del original', detalle: 'Confirma que el mensaje no cambió' },
];

const DETECCIONES = [
  { paso: 9, nombre: 'BLAKE2', sub: 'Paso 9' },
  { paso: 11, nombre: 'SHA-512', sub: 'Paso 11' },
  { paso: 12, nombre: 'RSA', sub: 'Paso 12' },
  { paso: 10, nombre: 'Camellia', sub: 'Paso 10' },
  { paso: 13, nombre: 'SHA-384', sub: 'Paso 13' },
  { paso: 'mac', nombre: 'MAC', sub: 'Lista blanca', rosa: true },
];

const DIAS = ['Dom', 'Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb'];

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

function formatoFecha(iso) {
  const fecha = new Date(iso);
  const hoy = new Date();
  const hora = fecha.toLocaleTimeString('es-MX', { hour: '2-digit', minute: '2-digit' });
  if (fecha.toDateString() === hoy.toDateString()) return hora;
  return `${fecha.toLocaleDateString('es-MX', { day: 'numeric', month: 'short' })} ${hora}`;
}

function guardarPreferencia(clave, valor) {
  try { localStorage.setItem(clave, valor); } catch (e) { /* sin almacenamiento: no pasa nada */ }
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
}

function cambiarTema() {
  const raiz = document.documentElement;
  raiz.dataset.theme = raiz.dataset.theme === 'dark' ? 'light' : 'dark';
  guardarPreferencia('cryptolink-modo', raiz.dataset.theme);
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
  $('#barra-equipo').textContent = estado.equipo.equipo;
  $('#huella-llave').textContent = estado.equipo.huella;
  $('#equipo-puerto').textContent = `Puerto ${estado.equipo.puerto}`;
  ponerReceptor(estado.equipo.receptor_activo);
  dibujarInterfaces();
}

// ------------------------- PANEL -------------------------

function dibujarPanel() {
  const h = estado.historial;
  const enviados = h.filter((r) => r.rol === 'enviado');
  const recibidos = h.filter((r) => r.rol === 'recibido');
  const integros = recibidos.filter((r) => r.resultado === 'ok').length;
  const alterados = recibidos.filter((r) => r.resultado === 'alterado').length;
  const rechazados = recibidos.filter((r) => r.resultado === 'rechazado').length;

  $('#stat-enviados').textContent = enviados.filter((r) => r.resultado === 'ok').length;
  $('#stat-recibidos').textContent = integros;
  $('#stat-alertas').textContent = alterados + rechazados;
  $('#stat-alertas').parentElement.classList.toggle('hay', alterados + rechazados > 0);

  dibujarDona(integros, alterados + rechazados);
  dibujarDetecciones(recibidos);
  dibujarSemana(enviados, recibidos);
  dibujarActividad(h);
}

// Cuantas transferencias hubo en cada uno de los ultimos 7 dias (el ultimo es hoy)
function contarPorDia(registros) {
  const conteo = Array(7).fill(0);
  const hoy = new Date();
  hoy.setHours(0, 0, 0, 0);
  registros.forEach((r) => {
    const fecha = new Date(r.fecha);
    fecha.setHours(0, 0, 0, 0);
    const dias = Math.round((hoy - fecha) / 86400000);
    if (dias >= 0 && dias < 7) conteo[6 - dias]++;
  });
  return conteo;
}

function dibujarSemana(enviados, recibidos) {
  const series = [
    { clase: 'acento', datos: contarPorDia(enviados) },
    { clase: 'rosa', datos: contarPorDia(recibidos) },
  ];
  // Se dibuja al ancho real de la tarjeta para que el texto no se deforme
  const ancho = Math.max($('#grafica-semana').clientWidth, 320);
  const alto = Math.max($('#grafica-semana').clientHeight, 180);
  const izquierda = 28;
  const abajo = alto - 26;
  const arriba = 10;
  const maximo = Math.max(4, ...series[0].datos, ...series[1].datos);
  const tope = Math.ceil(maximo / 4) * 4;
  const x = (i) => izquierda + i * ((ancho - izquierda - 10) / 6);
  const y = (v) => abajo - (v / tope) * (abajo - arriba);

  let svg = `<svg viewBox="0 0 ${ancho} ${alto}">`;

  // Rejilla horizontal con 4 divisiones
  for (let i = 0; i <= 4; i++) {
    const valor = (tope / 4) * i;
    svg += `<line class="g-rejilla" x1="${izquierda}" x2="${ancho - 10}" y1="${y(valor)}" y2="${y(valor)}"/>`;
    svg += `<text class="g-eje" x="${izquierda - 10}" y="${y(valor) + 4}" text-anchor="end">${valor}</text>`;
  }

  // Nombre de cada dia abajo
  const hoy = new Date();
  for (let i = 0; i < 7; i++) {
    const dia = new Date(hoy);
    dia.setDate(hoy.getDate() - (6 - i));
    svg += `<text class="g-eje ${i === 6 ? 'hoy' : ''}" x="${x(i)}" y="${alto - 4}" text-anchor="middle">${i === 6 ? 'Hoy' : DIAS[dia.getDay()]}</text>`;
  }

  series.forEach(({ clase, datos }) => {
    const puntos = datos.map((v, i) => [x(i), y(v)]);
    // Lineas rectas: son conteos por dia, no hay valores entre un dia y otro
    const linea = `M${puntos.map(([px, py]) => `${px},${py}`).join(' L')}`;
    svg += `<path class="g-trazo ${clase}" d="${linea}"/>`;
    puntos.forEach(([px, py], i) => {
      if (datos[i]) svg += `<circle class="g-punto ${clase}" cx="${px}" cy="${py}" r="4.5"><title>${datos[i]} ${clase === 'acento' ? 'enviado(s)' : 'recibido(s)'}</title></circle>`;
    });
  });

  $('#grafica-semana').innerHTML = `${svg}</svg>`;
}

function dibujarDona(integros, alterados) {
  const total = integros + alterados;
  const radio = 64;
  const circunferencia = 2 * Math.PI * radio;
  const porcentaje = total ? Math.round((integros / total) * 100) : 0;
  // Pequeño hueco entre los dos arcos solo cuando hay de los dos colores
  const separacion = integros && alterados ? 4 : 0;
  const largoLila = total ? (integros / total) * circunferencia - separacion : 0;
  const largoRosa = total ? (alterados / total) * circunferencia - separacion : 0;
  const arco = (clase, largo, giro) => (largo > 0
    ? `<circle class="${clase}" cx="84" cy="84" r="${radio}" stroke-width="16"
        stroke-dasharray="${largo} ${circunferencia}" transform="rotate(${giro} 84 84)"/>`
    : '');

  $('#dona-integridad').innerHTML = `
    <svg viewBox="0 0 168 168">
      <circle class="g-pista" cx="84" cy="84" r="${radio}" stroke-width="16"/>
      ${arco('g-arco-acento', largoLila, -90)}
      ${arco('g-arco-rosa', largoRosa, -90 + (integros / (total || 1)) * 360)}
      <text class="g-porcentaje" x="84" y="86" text-anchor="middle" font-size="30">${total ? porcentaje : '—'}<tspan font-size="16">${total ? '%' : ''}</tspan></text>
      <text class="g-porcentaje-sub" x="84" y="106" text-anchor="middle">${total ? `${integros} de ${total} paquetes` : 'sin paquetes'}</text>
    </svg>`;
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
  const filas = historial.slice(-8).reverse();
  $('#actividad-vacia').hidden = filas.length > 0;
  const nombres = { ok: 'Íntegro', alterado: 'Alterado', rechazado: 'Rechazado', fallo: 'Fallido' };
  const iconos = { ok: 'i-check', alterado: 'i-alerta', rechazado: 'i-x', fallo: 'i-x' };
  $('#tabla-actividad').innerHTML = filas.map((r) => {
    const contenido = r.tipo === 'archivo' ? r.nombre : r.tipo === 'texto' ? 'Mensaje de texto' : '—';
    const resultado = r.resultado === 'ok' && r.alteraciones ? `Íntegro tras ${r.intentos} intentos` : nombres[r.resultado];
    return `
      <tr>
        <td>${formatoFecha(r.fecha)}</td>
        <td><span class="direccion ${r.rol}">${icono(r.rol === 'enviado' ? 'i-flecha-arriba' : 'i-flecha-abajo')}${r.rol === 'enviado' ? 'Enviado' : 'Recibido'}</span></td>
        <td class="nombre" title="${escapar(contenido)}">${escapar(contenido)}</td>
        <td>${r.bytes ? formatoBytes(r.bytes) : '—'}</td>
        <td class="mono">${escapar(r.ip)}</td>
        <td><span class="estado ${r.resultado}" title="${escapar(r.detalle)}">${icono(iconos[r.resultado] || 'i-x')}${escapar(resultado)}</span></td>
      </tr>`;
  }).join('');
}

async function recargarHistorial() {
  estado.historial = await api().historial();
  dibujarPanel();
}

// ------------------------- lineas de tiempo -------------------------

function reiniciarLinea(selector, pasos) {
  $(selector).innerHTML = pasos.map((p) => `
    <li class="paso pendiente" data-paso="${p.id}">
      <div class="paso-icono">${p.icono ? icono(p.icono) : p.id}</div>
      <div class="paso-cuerpo">
        <div class="paso-titulo">${escapar(p.titulo)}<span class="paso-numero">${p.icono ? '' : `Paso ${p.id}`}</span></div>
        <div class="paso-detalle">${escapar(p.detalle)}</div>
      </div>
    </li>`).join('');
}

function actualizarPaso(selector, evento, pasos) {
  const li = $(`${selector} [data-paso="${evento.paso}"]`);
  if (!li) return;
  const definicion = pasos.find((p) => p.id === evento.paso);
  li.className = `paso ${evento.estado}`;
  const iconoPaso = li.querySelector('.paso-icono');
  if (evento.estado === 'ok') iconoPaso.innerHTML = icono('i-check');
  else if (evento.estado === 'error') iconoPaso.innerHTML = icono('i-x');
  else iconoPaso.innerHTML = definicion.icono ? icono(definicion.icono) : definicion.id;
  li.querySelector('.paso-detalle').textContent = evento.texto;

  li.querySelector('.paso-hash')?.remove();
  if (evento.valor) {
    const hash = document.createElement('button');
    hash.className = 'paso-hash';
    hash.title = 'Clic para copiar';
    hash.dataset.copiar = evento.valor;
    hash.textContent = evento.valor;
    li.querySelector('.paso-cuerpo').appendChild(hash);
  }
}

function mostrarResultado(selector, ok, titulo, texto) {
  const caja = $(selector);
  caja.className = `resultado ${ok ? 'ok' : 'error'}`;
  caja.innerHTML = `
    <div class="resultado-icono">${icono(ok ? 'i-check' : 'i-alerta')}</div>
    <div><strong>${escapar(titulo)}</strong><span>${escapar(texto)}</span></div>`;
  caja.hidden = false;
}

// ------------------------- ENVIAR -------------------------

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
  $('#archivo-detalle').textContent = `${formatoBytes(archivo.tamano)} de 1 GB permitido · clic para cambiarlo`;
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
    'El password se transforma con PBKDF2 (200,000 vueltas); nunca viaja tal cual',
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
  boton.innerHTML = `<span class="girando" style="border-color:var(--acento-suave);border-top-color:var(--acento)"></span>Buscando…`;
  try {
    const r = await api().verificar_ip(ip);
    caja.hidden = false;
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

  ponerEnviando(true);
  const r = await api().enviar({
    ip,
    modo: estado.modo,
    mensaje: $('#campo-mensaje').value,
    ruta: estado.archivo?.ruta,
    password,
    ataque: estado.ataque,
  });
  if (!r.ok) {
    ponerEnviando(false);
    aviso(r.mensaje, 'error');
  }
  // Si salio bien, la linea de tiempo se reinicia con el evento "intento" que manda Python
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

function eventoEnvio(e) {
  if (e.evento === 'intento') {
    if (e.intento === 1) {
      $('#resultado-envio').hidden = true;
      $('#banda-ataque').hidden = true;
      $$('#intentos i').forEach((punto) => { punto.className = ''; });
    }
    reiniciarLinea('#linea-envio', PASOS_ENVIO);
    $$('#intentos i').forEach((punto, i) => {
      if (i + 1 < e.intento) punto.className = 'fallido';
      else if (i + 1 === e.intento) punto.className = 'actual';
    });
    $('#envio-sub').textContent = e.texto;
  } else if (e.evento === 'paso') {
    actualizarPaso('#linea-envio', e, PASOS_ENVIO);
  } else if (e.evento === 'ataque') {
    const banda = $('#banda-ataque');
    banda.querySelector('span').textContent = e.texto;
    banda.hidden = false;
  } else if (e.evento === 'reenvio') {
    aviso('El receptor detectó una alteración. Reintentando…', 'error');
  } else if (e.evento === 'fin') {
    ponerEnviando(false);
    const puntos = $$('#intentos i');
    if (puntos[e.intentos - 1]) puntos[e.intentos - 1].className = e.ok ? 'exito' : 'fallido';
    const detalle = e.ok && e.alteraciones
      ? `Se detectó ${e.alteraciones} alteración(es) y se recuperó en el intento ${e.intentos}.`
      : e.texto;
    mostrarResultado('#resultado-envio', e.ok, e.ok ? 'Mensaje entregado íntegro' : 'No se pudo entregar', detalle);
    aviso(e.ok ? 'Mensaje entregado íntegro' : e.texto, e.ok ? 'ok' : 'error');
    if (e.ok) {
      $('#campo-password').value = '';
      $('#campo-password2').value = '';
      medirPassword();
    }
    recargarHistorial();
  }
}

// ------------------------- RECIBIR -------------------------

function ponerReceptor(activo) {
  estado.receptorActivo = activo;
  $('#chip-receptor').classList.toggle('activo', activo);
  $('#chip-receptor-texto').textContent = activo ? `Receptor activo · ${estado.equipo?.puerto ?? 5050}` : 'Receptor detenido';
  $('#radar').classList.toggle('activo', activo);
  $('#receptor-estado').textContent = activo ? 'Escuchando conexiones' : 'Receptor detenido';
  $('#receptor-sub').textContent = activo
    ? `Puerto ${estado.equipo?.puerto ?? 5050} · solo acepta MAC registradas`
    : 'Inícialo para que otro equipo te pueda enviar mensajes';
  const boton = $('#boton-receptor');
  boton.classList.toggle('detener', activo);
  boton.innerHTML = activo ? `${icono('i-stop')}<span>Detener receptor</span>` : `${icono('i-play')}<span>Iniciar receptor</span>`;

  // Tarjeta de estado del panel
  $('#hero-punto').classList.toggle('activo', activo);
  $('#hero-titulo').textContent = activo ? `Receptor activo en el puerto ${estado.equipo?.puerto ?? 5050}` : 'Receptor detenido';
  $('#hero-sub').textContent = activo
    ? 'Los equipos de la lista blanca ya te pueden mandar mensajes y archivos.'
    : 'Puedes enviar, pero nadie te puede mandar nada hasta que lo inicies.';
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

function agregarABandeja(e) {
  const burbuja = document.createElement('div');
  burbuja.className = 'burbuja';
  const cabeza = `<div class="burbuja-cabeza"><b>${escapar(estado.ultimoEmisor || 'Emisor')}</b><span>${escapar(e.hora)}</span></div>`;
  if (e.mensaje !== undefined) {
    burbuja.innerHTML = `${cabeza}<div class="burbuja-texto"></div>`;
    burbuja.querySelector('.burbuja-texto').textContent = e.mensaje;
  } else {
    burbuja.innerHTML = `${cabeza}
      <div class="burbuja-archivo">
        <div class="zona-icono">${icono('i-archivo')}</div>
        <div><strong>${escapar(e.archivo)}</strong><span>${formatoBytes(e.bytes)} · guardado en recibidos</span></div>
      </div>`;
  }
  $('#bandeja').prepend(burbuja);
  $('#bandeja-vacia').hidden = true;
}

function eventoRecepcion(e) {
  if (e.evento === 'estado') {
    ponerReceptor(e.activo);
  } else if (e.evento === 'aviso') {
    aviso(e.texto, 'error');
  } else if (e.evento === 'paquete') {
    estado.ultimoEmisor = `${e.ip} · ${e.mac}`;
    reiniciarLinea('#linea-recepcion', PASOS_RECEPCION);
    $('#resultado-recepcion').hidden = true;
    $('#recepcion-sub').textContent = `Paquete de ${e.ip} (${e.mac})`;
    marcarRecibir();
  } else if (e.evento === 'paso') {
    actualizarPaso('#linea-recepcion', e, PASOS_RECEPCION);
  } else if (e.evento === 'rechazo') {
    aviso(e.texto, 'error');
    marcarRecibir();
    recargarHistorial();
  } else if (e.evento === 'fin') {
    if (e.ok) {
      mostrarResultado('#resultado-recepcion', true, 'Sistema listo', e.texto);
      agregarABandeja(e);
      aviso(e.mensaje !== undefined ? 'Llegó un mensaje nuevo' : `Llegó el archivo ${e.archivo}`, 'ok');
    } else {
      mostrarResultado('#resultado-recepcion', false, 'Comunicación alterada', e.texto);
      aviso(e.texto, 'error');
    }
    recargarHistorial();
  }
}

function marcarRecibir() {
  // Punto en el menu si llega algo mientras se ve otra pagina
  if (!$('#pagina-recibir').classList.contains('activa')) $('#insignia-recibir').hidden = false;
}

// ------------------------- MAC AUTORIZADAS -------------------------

function dibujarMacs() {
  const lista = estado.macs;
  $('#macs-sub').textContent = `${lista.length} ${lista.length === 1 ? 'equipo autorizado' : 'equipos autorizados'}`;
  $('#macs-vacia').hidden = lista.length > 0;
  $('#lista-macs').innerHTML = lista.map((m) => `
    <div class="mac-fila">
      <div class="mac-avatar">${escapar((m.nombre || '?').trim().charAt(0).toUpperCase())}</div>
      <div class="mac-datos">
        <div class="mac-nombre">${escapar(m.nombre)}${estado.macsPropias.has(m.mac) ? '<span class="mac-propia">Esta PC</span>' : ''}</div>
        <div class="mac-direccion">${escapar(m.mac)}</div>
      </div>
      <button class="boton boton-peligro boton-chico" data-borrar-mac="${escapar(m.mac)}">${icono('i-basura')}Quitar</button>
    </div>`).join('');
  dibujarInterfaces();
}

async function cargarMacs() {
  estado.macs = await api().listar_macs();
  dibujarMacs();
}

async function registrarMac(nombre, mac) {
  const r = await api().registrar_mac(nombre, mac);
  if (!r.ok) {
    aviso(r.mensaje, 'error');
    return false;
  }
  estado.macs = r.macs;
  dibujarMacs();
  aviso('MAC registrada', 'ok');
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
  const canales = { envio: 'Envío', recepcion: 'Recepción', macs: 'MAC' };
  return `<div class="linea-registro ${l.canal} ${l.nivel}">
    <span class="linea-hora">${escapar(l.hora)}</span>
    <span class="linea-canal">${canales[l.canal] || l.canal}</span>
    <span class="linea-texto">${escapar(l.texto)}${l.valor ? ` <span class="linea-hora">${escapar(l.valor)}</span>` : ''}</span>
  </div>`;
}

function dibujarRegistro() {
  const visibles = estado.registro.filter(pasaFiltro);
  $('#consola').innerHTML = visibles.map(htmlLinea).join('');
  $('#consola-vacia').hidden = visibles.length > 0;
  $('#consola').scrollTop = $('#consola').scrollHeight;
}

function agregarAlRegistro(e) {
  // Los pasos "activo" (en curso) no se guardan: solo su resultado final
  if (e.evento === 'paso' && e.estado === 'activo') return;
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
  } catch (error) {
    console.error(error);
  } finally {
    pidiendo = false;
  }
}

// ------------------------- arranque -------------------------

function conectarControles() {
  $$('.menu-item').forEach((b) => b.addEventListener('click', () => {
    irA(b.dataset.pagina);
    if (b.dataset.pagina === 'recibir') $('#insignia-recibir').hidden = true;
  }));
  $('#chip-receptor').addEventListener('click', () => { irA('recibir'); $('#insignia-recibir').hidden = true; });
  $('#boton-tema').addEventListener('click', cambiarTema);

  // Copiar IP, MAC o hashes con un clic (delegado, porque se dibujan despues)
  document.addEventListener('click', (ev) => {
    const copiable = ev.target.closest('[data-copiar]');
    if (copiable) copiar(copiable.dataset.copiar);

    const propia = ev.target.closest('[data-registrar-propia]');
    if (propia) registrarMac(`${estado.equipo.equipo} (esta PC)`, propia.dataset.registrarPropia);

    const borrarMac = ev.target.closest('[data-borrar-mac]');
    if (borrarMac) {
      confirmarConSegundoClic(borrarMac, '¿Seguro?', async () => {
        const r = await api().borrar_mac(borrarMac.dataset.borrarMac);
        estado.macs = r.macs;
        dibujarMacs();
        aviso('MAC eliminada', 'ok');
      });
    }
  });

  // Quitar el borde rojo en cuanto el usuario corrige el campo
  $$('.entrada').forEach((campo) => campo.addEventListener('input', () => campo.classList.remove('invalida')));

  // Enviar
  $$('#selector-modo button').forEach((b) => b.addEventListener('click', () => cambiarModo(b.dataset.modo)));
  $$('#selector-ataque .ataque').forEach((b) => b.addEventListener('click', () => {
    estado.ataque = b.dataset.ataque;
    const elegido = $('#ataque-elegido');
    elegido.textContent = b.querySelector('strong').textContent;
    elegido.classList.toggle('peligro', estado.ataque !== '0');
    $$('#selector-ataque .ataque').forEach((x) => x.classList.toggle('activo', x === b));
  }));
  $('#campo-mensaje').addEventListener('input', contarBytes);
  $('#campo-password').addEventListener('input', medirPassword);
  $('#campo-ip').addEventListener('input', () => { $('#verificacion').hidden = true; });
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

  // MAC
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
    }
  });

  // Registro
  $$('#filtros-registro [data-filtro]').forEach((b) => b.addEventListener('click', () => {
    estado.filtro = b.dataset.filtro;
    $$('#filtros-registro [data-filtro]').forEach((x) => x.classList.toggle('activo', x === b));
    dibujarRegistro();
  }));
  $('#boton-limpiar-registro').addEventListener('click', () => { estado.registro = []; dibujarRegistro(); });

  // Panel
  $('#hero-enviar').addEventListener('click', () => irA('enviar'));
  $('#hero-receptor').addEventListener('click', alternarReceptor);
  window.addEventListener('resize', () => {
    if ($('#pagina-panel').classList.contains('activa')) dibujarPanel();
  });
  $('#boton-borrar-historial').addEventListener('click', (ev) => {
    confirmarConSegundoClic(ev.currentTarget, 'Clic otra vez para borrar', async () => {
      await api().borrar_historial();
      await recargarHistorial();
      aviso('Historial borrado', 'ok');
    });
  });
}

async function iniciar() {
  conectarControles();
  reiniciarLinea('#linea-envio', PASOS_ENVIO);
  reiniciarLinea('#linea-recepcion', PASOS_RECEPCION);
  dibujarPanel();
  dibujarRegistro();
  await cargarEquipo();
  await cargarMacs();
  await recargarHistorial();
  setInterval(revisarEventos, 250);
}

// pywebview avisa cuando ya se puede usar window.pywebview.api
if (window.pywebview?.api) iniciar();
else window.addEventListener('pywebviewready', iniciar, { once: true });
