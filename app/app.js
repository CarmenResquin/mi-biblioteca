/* =========================================================
   Mi Biblioteca — diario de libros, series, películas y más
   Todo se guarda localmente en el teléfono (IndexedDB).
   ========================================================= */
'use strict';

/* ---------------- Utilidades ---------------- */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
const clone = (o) => JSON.parse(JSON.stringify(o));
const now = () => Date.now();
function todayStr() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
function fmtDate(s) {
  if (!s) return '';
  const [y, m, d] = String(s).split('-');
  return d ? `${d}/${m}/${y}` : s;
}
function fmtDur(sec) {
  sec = Math.round(sec || 0);
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
  const out = [];
  if (h) out.push(h + ' h');
  if (m || (!h && !s)) out.push(m + ' min');
  if (s) out.push(s + ' s');
  return out.join(' ');
}
function splitDur(sec) {
  sec = Math.round(sec || 0);
  return { h: Math.floor(sec / 3600), m: Math.floor((sec % 3600) / 60), s: sec % 60 };
}
// ¿Se está ejecutando dentro de la APK (Capacitor)?
const NATIVE = !!(window.Capacitor && window.Capacitor.isNativePlatform && window.Capacitor.isNativePlatform());
const plugin = (name) => window.Capacitor?.Plugins?.[name] || (window.Capacitor?.registerPlugin ? window.Capacitor.registerPlugin(name) : null);
const num = (v) => { const n = parseFloat(v); return isFinite(n) ? n : 0; };
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

function toast(msg, ms = 2200) {
  const t = $('#toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.remove('show'), ms);
}

/* ---------------- SHA-256 de respaldo (si no hay crypto.subtle) ---------------- */
const sha256 = (() => {
  const K = [], H = [];
  let n = 2, c = 0;
  const isPrime = (x) => { for (let i = 2; i * i <= x; i++) if (x % i === 0) return false; return true; };
  while (c < 64) {
    if (isPrime(n)) {
      if (c < 8) H[c] = (Math.pow(n, 1 / 2) * 4294967296) | 0;
      K[c] = (Math.pow(n, 1 / 3) * 4294967296) | 0;
      c++;
    }
    n++;
  }
  const r = (x, k) => (x >>> k) | (x << (32 - k));
  return function (bytes) {
    const l = bytes.length;
    const bl = ((l + 9 + 63) >> 6) << 6;
    const m = new Uint8Array(bl);
    m.set(bytes); m[l] = 0x80;
    const dv = new DataView(m.buffer);
    dv.setUint32(bl - 4, l * 8);
    const h = H.slice(), w = new Array(64);
    for (let o = 0; o < bl; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        w[i] = (w[i - 16] + (r(a, 7) ^ r(a, 18) ^ (a >>> 3)) + w[i - 7] + (r(b, 17) ^ r(b, 19) ^ (b >>> 10))) | 0;
      }
      let [A, B, C, D, E, F, G, X] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (X + (r(E, 6) ^ r(E, 11) ^ r(E, 25)) + ((E & F) ^ (~E & G)) + K[i] + w[i]) | 0;
        const t2 = ((r(A, 2) ^ r(A, 13) ^ r(A, 22)) + ((A & B) ^ (A & C) ^ (B & C))) | 0;
        X = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
      }
      h[0] = (h[0] + A) | 0; h[1] = (h[1] + B) | 0; h[2] = (h[2] + C) | 0; h[3] = (h[3] + D) | 0;
      h[4] = (h[4] + E) | 0; h[5] = (h[5] + F) | 0; h[6] = (h[6] + G) | 0; h[7] = (h[7] + X) | 0;
    }
    const out = new Uint8Array(32), od = new DataView(out.buffer);
    h.forEach((v, i) => od.setUint32(i * 4, v >>> 0));
    return out;
  };
})();

async function hashPassword(pass, saltHex, method) {
  const enc = new TextEncoder();
  if (method === 'pbkdf2') {
    const key = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(saltHex), iterations: 150000 }, key, 256);
    return hex(bits);
  }
  let h = sha256(enc.encode(saltHex + ':' + pass));
  for (let i = 0; i < 4000; i++) {
    const m = new Uint8Array(h.length + saltHex.length);
    m.set(h); m.set(enc.encode(saltHex), h.length);
    h = sha256(m);
  }
  return hex(h);
}
async function makeAuth(pass) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
  const method = (window.crypto && crypto.subtle) ? 'pbkdf2' : 'sha-iter';
  return { method, salt, hash: await hashPassword(pass, salt, method) };
}
async function checkAuth(pass, auth) {
  if (auth.method === 'pbkdf2' && !(window.crypto && crypto.subtle)) {
    throw new Error('Abre la app desde https para iniciar sesión.');
  }
  return (await hashPassword(pass, auth.salt, auth.method)) === auth.hash;
}

/* ---------------- Base de datos local (IndexedDB) ---------------- */
const DB = {
  db: null,
  open() {
    return new Promise((res, rej) => {
      const r = indexedDB.open('mi-biblioteca', 1);
      r.onupgradeneeded = () => {
        const d = r.result;
        d.createObjectStore('kv');
        d.createObjectStore('items', { keyPath: 'id' });
      };
      r.onsuccess = () => { this.db = r.result; res(); };
      r.onerror = () => rej(r.error);
    });
  },
  tx(store, mode, fn) {
    return new Promise((res, rej) => {
      const t = this.db.transaction(store, mode);
      const req = fn(t.objectStore(store));
      t.oncomplete = () => res(req ? req.result : undefined);
      t.onerror = () => rej(t.error);
      t.onabort = () => rej(t.error);
    });
  },
  get: (k) => DB.tx('kv', 'readonly', (s) => s.get(k)),
  set: (k, v) => DB.tx('kv', 'readwrite', (s) => s.put(v, k)),
  allItems: () => DB.tx('items', 'readonly', (s) => s.getAll()),
  putItem: (it) => DB.tx('items', 'readwrite', (s) => s.put(it)),
  delItem: (id) => DB.tx('items', 'readwrite', (s) => s.delete(id)),
  clearItems: () => DB.tx('items', 'readwrite', (s) => s.clear()),
  clearAll() {
    return Promise.all([DB.tx('items', 'readwrite', (s) => s.clear()), DB.tx('kv', 'readwrite', (s) => s.clear())]);
  },
};

/* ---------------- Configuración por defecto ---------------- */
const THEMES = [
  { id: 'rosa', name: 'Rosa', sw: ['#fdf2f4', '#d9849b', '#4a3b3f'] },
  { id: 'cafe', name: 'Café y flores', sw: ['#f7ebdd', '#c0706a', '#6b8a5f'] },
  { id: 'clasico', name: 'Clásico', sw: ['#f4f3ef', '#ffffff', '#222222'] },
  { id: 'noche', name: 'Noche', sw: ['#15141b', '#211f2a', '#c3a0ff'] },
  { id: 'bosque', name: 'Bosque', sw: ['#edf1e8', '#5d7f57', '#2f3a2c'] },
  { id: 'lavanda', name: 'Lavanda', sw: ['#f4f1fb', '#8b7bc7', '#3d3552'] },
  { id: 'oceano', name: 'Océano', sw: ['#eef5f8', '#3f8aa6', '#24414d'] },
  { id: 'cereza', name: 'Cereza', sw: ['#fff4f4', '#c8374d', '#4a2026'] },
  { id: 'durazno', name: 'Durazno', sw: ['#fff4ec', '#f08a5d', '#5a3a2b'] },
  { id: 'girasol', name: 'Girasol', sw: ['#fffaea', '#e0a100', '#4a3d16'] },
  { id: 'menta', name: 'Menta', sw: ['#effaf6', '#3fae8c', '#1f4a3e'] },
  { id: 'arena', name: 'Arena', sw: ['#f5f0e8', '#a68a64', '#3d342a'] },
  { id: 'algodon', name: 'Algodón de azúcar', sw: ['#fdf5fb', '#b58bd9', '#f29cc0'] },
  { id: 'retro', name: 'Retro', sw: ['#f6efe0', '#2a7f7a', '#d9822b'] },
  { id: 'medianoche', name: 'Medianoche', sw: ['#0f1626', '#1b2540', '#7fb2ff'] },
  { id: 'vino', name: 'Vino', sw: ['#1d1013', '#2c181d', '#e0788f'] },
  { id: 'chocolate', name: 'Chocolate', sw: ['#1c1512', '#2a201b', '#d9a066'] },
  { id: 'bosque-noche', name: 'Bosque de noche', sw: ['#121a14', '#1c2820', '#8fcf8a'] },
  { id: 'grafito', name: 'Grafito', sw: ['#161616', '#232323', '#e8e8e8'] },
];

const KINDS = {
  text: 'Texto corto',
  textarea: 'Texto largo',
  number: 'Número',
  date: 'Fecha',
  select: 'Opciones',
  yesno: 'Sí / No',
  datelist: 'Lista de fechas',
  duration: 'Duración + dónde me quedé',
  pages: 'Páginas + dónde voy',
  genres: 'Géneros (etiquetas)',
  cast: 'Reparto / personajes',
  chapters: 'Capítulos / episodios',
  scales: 'Temas (escalas con íconos)',
};
const UNIQUE_KINDS = ['genres', 'scales'];

const VERBS = {
  leer: { doing: 'Leyendo', pending: 'Por leer' },
  ver: { doing: 'Viendo', pending: 'Por ver' },
  escuchar: { doing: 'Escuchando', pending: 'Por escuchar' },
  jugar: { doing: 'Jugando', pending: 'Por jugar' },
};
const STATUS_ORDER = { progress: 0, pending: 1, done: 2, dropped: 3 };
function statusLabel(st, type) {
  const v = VERBS[type?.verb] || VERBS.ver;
  return { pending: v.pending, progress: v.doing, done: 'Terminado', dropped: 'Abandonado' }[st] || '';
}

const F = (id, label, kind, extra = {}) => ({ id, label, kind, on: true, ...extra });
const PLATFORMS = ['Cine', 'Netflix', 'Prime Video', 'Disney+', 'Max', 'Apple TV+', 'YouTube', 'TV', 'Otra'];
const defaultView = (sort = 'updated', dir = 'desc') => ({ sort, dir, group: 'none', status: 'all', fav: false });

function defaultTypes() {
  const t = now();
  return [
    {
      id: 'libro', name: 'Libro', icon: '📚', verb: 'leer', updatedAt: t,
      genres: ['Romance', 'Fantasía', 'Thriller', 'Misterio', 'Ciencia ficción', 'Drama', 'Juvenil', 'Clásico', 'Terror', 'Histórica', 'No ficción', 'Autoayuda', 'Poesía'],
      scales: [{ name: 'Romántico', icon: '❤️' }, { name: 'Alegre', icon: '😊' }, { name: 'Triste', icon: '💧' }, { name: 'Spicy', icon: '🌶️' }, { name: 'Trama', icon: '⭐' }],
      fields: [
        F('creator', 'Autor', 'text'),
        F('genres', 'Género literario', 'genres'),
        F('pages', 'Páginas', 'pages'),
        F('format', 'Formato', 'select', { options: ['Físico', 'Digital', 'Audiolibro'] }),
        F('startDate', 'Fecha de inicio', 'date'),
        F('endDate', 'Fecha terminado', 'date'),
        F('plot', 'Sinopsis / trama', 'textarea', { on: false }),
        F('scales', 'Temas', 'scales'),
        F('cast', 'Personajes favoritos', 'cast'),
        F('chapters', 'Capítulos', 'chapters', { on: false }),
        F('quote', 'Frase favorita', 'textarea'),
        F('cried', '¿Lloré?', 'yesno'),
        F('opinion', 'Mi opinión', 'textarea'),
        F('notes', 'Observaciones', 'textarea'),
        F('recommend', '¿Lo recomiendo?', 'select', { options: ['Sí', 'Tal vez', 'No'] }),
      ],
      view: defaultView('endDate', 'desc'),
    },
    {
      id: 'pelicula', name: 'Película', icon: '🎬', verb: 'ver', updatedAt: t,
      genres: ['Acción', 'Comedia', 'Drama', 'Romance', 'Terror', 'Suspenso', 'Ciencia ficción', 'Animación', 'Fantasía', 'Musical', 'Crimen', 'Aventura'],
      scales: [{ name: 'Romance', icon: '❤️' }, { name: 'Humor', icon: '😂' }, { name: 'Tristeza', icon: '💧' }, { name: 'Tensión', icon: '😱' }, { name: 'Acción', icon: '💥' }],
      fields: [
        F('creator', 'Director', 'text'),
        F('year', 'Año', 'number'),
        F('genres', 'Géneros', 'genres'),
        F('platform', 'Dónde la vi', 'select', { options: PLATFORMS }),
        F('duration', 'Duración', 'duration'),
        F('views', 'Fechas de visualización', 'datelist'),
        F('plot', 'Trama', 'textarea'),
        F('cast', 'Reparto', 'cast'),
        F('scales', 'Temas', 'scales'),
        F('quote', 'Frase / escena favorita', 'textarea'),
        F('opinion', 'Mi opinión', 'textarea'),
        F('notes', 'Observaciones', 'textarea'),
        F('recommend', '¿La recomiendo?', 'select', { options: ['Sí', 'Tal vez', 'No'] }),
      ],
      view: defaultView('finished', 'desc'),
    },
    {
      id: 'serie', name: 'Serie', icon: '📺', verb: 'ver', updatedAt: t,
      genres: ['Drama', 'Comedia', 'Romance', 'Thriller', 'Crimen', 'Fantasía', 'Ciencia ficción', 'Terror', 'Anime', 'K-drama', 'Misterio', 'Sitcom'],
      scales: [{ name: 'Romance', icon: '❤️' }, { name: 'Humor', icon: '😂' }, { name: 'Tristeza', icon: '💧' }, { name: 'Tensión', icon: '😱' }, { name: 'Adicción', icon: '🔥' }],
      fields: [
        F('creator', 'Creador', 'text'),
        F('year', 'Año', 'number'),
        F('genres', 'Géneros', 'genres'),
        F('platform', 'Plataforma', 'select', { options: PLATFORMS }),
        F('chapters', 'Episodios', 'chapters'),
        F('startDate', 'Empecé a verla', 'date'),
        F('endDate', 'La terminé', 'date'),
        F('plot', 'Trama', 'textarea'),
        F('cast', 'Reparto', 'cast'),
        F('scales', 'Temas', 'scales'),
        F('opinion', 'Mi opinión', 'textarea'),
        F('notes', 'Observaciones', 'textarea'),
        F('recommend', '¿La recomiendo?', 'select', { options: ['Sí', 'Tal vez', 'No'] }),
      ],
      view: defaultView('updated', 'desc'),
    },
    {
      id: 'documental', name: 'Documental', icon: '🎥', verb: 'ver', updatedAt: t,
      genres: ['Naturaleza', 'Historia', 'Ciencia', 'Crimen real', 'Música', 'Deportes', 'Sociedad', 'Biografía', 'Viajes', 'Arte', 'Tecnología'],
      scales: [{ name: 'Interesante', icon: '🧠' }, { name: 'Emotivo', icon: '💧' }, { name: 'Impactante', icon: '😮' }],
      fields: [
        F('creator', 'Director', 'text'),
        F('year', 'Año', 'number'),
        F('genres', 'Temática', 'genres'),
        F('platform', 'Dónde lo vi', 'select', { options: PLATFORMS }),
        F('duration', 'Duración', 'duration'),
        F('chapters', 'Episodios (si es docuserie)', 'chapters'),
        F('views', 'Fechas de visualización', 'datelist'),
        F('plot', 'De qué trata', 'textarea'),
        F('cast', 'Participantes', 'cast', { on: false }),
        F('scales', 'Temas', 'scales'),
        F('opinion', 'Lo que aprendí / opinión', 'textarea'),
        F('notes', 'Observaciones', 'textarea'),
      ],
      view: defaultView('finished', 'desc'),
    },
  ];
}

function defaultSettings() {
  return {
    theme: 'rosa',
    userName: '',
    auth: null,
    lockIdleSec: 300,  // bloqueo por inactividad
    lockAwaySec: 30,   // bloqueo al salir de la app
    backupEmail: '',
    lastBackup: 0,
    allView: defaultView('updated', 'desc'),
    deleted: {},       // ids borrados (para sincronizar borrados entre teléfonos)
    bio: null,         // desbloqueo con huella / bloqueo del teléfono
    backup: null,      // copia de seguridad programada
  };
}

/* ---------------- Estado ---------------- */
const S = {
  settings: null,
  types: [],
  items: [],
  tab: 'all',
  q: '',
  draft: null,      // ítem en edición
  draftType: null,  // tipo en edición
  dirty: false,
  locked: true,
  installEvt: null,
};
const typeById = (id) => S.types.find((t) => t.id === id);
const fieldOf = (type, kind) => type?.fields.find((f) => f.kind === kind && f.on);
const saveSettings = () => DB.set('settings', S.settings);
const saveTypes = () => DB.set('types', S.types);

/* ---------------- Cálculos sobre ítems ---------------- */
function creatorOf(it) { return it.values?.creator || ''; }
function chaptersOf(it, type = typeById(it.typeId)) {
  const out = [];
  type?.fields.forEach((f) => { if (f.kind === 'chapters' && f.on && Array.isArray(it.values[f.id])) out.push(...it.values[f.id]); });
  return out;
}
function progressOf(it) {
  const type = typeById(it.typeId);
  if (!type) return null;
  const chs = chaptersOf(it, type);
  if (chs.length) {
    const tot = chs.reduce((a, c) => a + (c.dur || 0), 0);
    if (tot > 0) return Math.min(1, chs.reduce((a, c) => a + (c.done ? (c.dur || 0) : Math.min(c.pos || 0, c.dur || 0)), 0) / tot);
    return chs.filter((c) => c.done).length / chs.length;
  }
  for (const f of type.fields) {
    if (!f.on) continue;
    const v = it.values[f.id];
    if (f.kind === 'duration' && v?.total) return Math.min(1, (v.pos || 0) / v.total);
    if (f.kind === 'pages' && v?.total) return Math.min(1, (v.at || 0) / v.total);
  }
  return null;
}
function totalDurationOf(it) {
  const type = typeById(it.typeId);
  let tot = 0;
  type?.fields.forEach((f) => {
    if (!f.on) return;
    const v = it.values[f.id];
    if (f.kind === 'duration' && v?.total) tot += v.total;
    if (f.kind === 'chapters' && Array.isArray(v)) tot += v.reduce((a, c) => a + (c.dur || 0), 0);
  });
  return tot;
}
// Fecha en que se terminó / vio por última vez
function finishedOf(it) {
  const type = typeById(it.typeId);
  let best = it.values?.endDate || '';
  type?.fields.forEach((f) => {
    const v = it.values[f.id];
    if (f.kind === 'datelist' && Array.isArray(v)) v.forEach((d) => { if (d && d > best) best = d; });
    if (f.kind === 'chapters' && Array.isArray(v)) v.forEach((c) => { if (c.date && c.date > best) best = c.date; });
  });
  return best;
}
function yearOf(it) {
  const f = finishedOf(it) || it.values?.startDate;
  return f ? f.slice(0, 4) : new Date(it.createdAt).getFullYear().toString();
}

function sortOptions(type) {
  const base = [
    ['updated', 'Última modificación'],
    ['created', 'Fecha en que lo agregué'],
    ['finished', 'Fecha en que lo terminé / vi'],
    ['title', 'Título (A-Z)'],
    ['rating', 'Calificación'],
    ['status', 'Estado'],
    ['progress', 'Progreso'],
  ];
  if (type) {
    type.fields.forEach((f) => {
      if (!f.on) return;
      if (['text', 'number', 'date', 'select', 'duration', 'pages'].includes(f.kind)) base.push(['f:' + f.id, f.label]);
    });
  }
  return base;
}
function groupOptions(type) {
  const o = [['none', 'Sin agrupar'], ['status', 'Estado'], ['year', 'Año'], ['rating', 'Calificación']];
  if (!type) o.push(['type', 'Tipo']);
  if (!type || fieldOf(type, 'genres')) o.push(['genre', 'Género']);
  if (type) type.fields.forEach((f) => { if (f.on && (f.kind === 'select' || f.kind === 'yesno')) o.push(['f:' + f.id, f.label]); });
  return o;
}
function sortValue(it, by) {
  switch (by) {
    case 'updated': return it.updatedAt;
    case 'created': return it.createdAt;
    case 'finished': return finishedOf(it) || null;
    case 'title': return (it.title || '').toLowerCase();
    case 'rating': return it.rating || null;
    case 'status': return STATUS_ORDER[it.status] ?? 9;
    case 'progress': { const p = progressOf(it); return it.status === 'done' ? 1 : p; }
  }
  if (by.startsWith('f:')) {
    const v = it.values[by.slice(2)];
    if (v == null || v === '') return null;
    if (typeof v === 'object') return v.total ?? null;
    if (typeof v === 'number') return v;
    const n = Number(v);
    return isFinite(n) && String(v).trim() !== '' && !/^\d{4}-/.test(v) ? n : String(v).toLowerCase();
  }
  return null;
}
function sortItems(list, by, dir) {
  const m = dir === 'asc' ? 1 : -1;
  return list.slice().sort((a, b) => {
    const va = sortValue(a, by), vb = sortValue(b, by);
    if (va == null && vb == null) return b.updatedAt - a.updatedAt;
    if (va == null) return 1;
    if (vb == null) return -1;
    if (va < vb) return -1 * m;
    if (va > vb) return 1 * m;
    return (a.title || '').localeCompare(b.title || '');
  });
}
function groupKey(it, g) {
  const type = typeById(it.typeId);
  switch (g) {
    case 'status': return statusLabel(it.status, type);
    case 'year': return yearOf(it);
    case 'rating': return it.rating ? '★'.repeat(it.rating) : 'Sin calificar';
    case 'type': return type ? type.icon + ' ' + type.name : 'Otro';
    case 'genre': { const gf = type && fieldOf(type, 'genres'); const v = gf && it.values[gf.id]; return v && v.length ? v[0] : 'Sin género'; }
  }
  if (g.startsWith('f:')) return it.values[g.slice(2)] || 'Sin dato';
  return '';
}

/* ---------------- Navegación ---------------- */
const nav = { stack: [], replacing: false };
function go(h) { location.hash = h; }
function replaceRoute(h) { nav.replacing = true; location.replace(h); }
function back(fallback = '#/') {
  if (nav.stack.length > 1) history.back();
  else replaceRoute(fallback);
}
window.addEventListener('hashchange', () => {
  const h = location.hash || '#/';
  if (nav.replacing) { nav.stack[nav.stack.length - 1] = h; nav.replacing = false; }
  else if (nav.stack.length > 1 && nav.stack[nav.stack.length - 2] === h) nav.stack.pop();
  else nav.stack.push(h);
  closeSheet();
  render();
});

/* ---------------- Hojas modales ---------------- */
function openSheet(html, onMount) {
  closeSheet();
  const root = $('#sheet-root');
  root.innerHTML = `<div class="sheet-backdrop"><div class="sheet" role="dialog" aria-modal="true"><div class="grab"></div>${html}</div></div>`;
  const bd = root.firstElementChild;
  bd.addEventListener('click', (e) => { if (e.target === bd) closeSheet(); });
  onMount && onMount(bd.firstElementChild);
  return bd.firstElementChild;
}
function closeSheet() { $('#sheet-root').innerHTML = ''; }

/* ---------------- Tema ---------------- */
function applyTheme() {
  document.documentElement.dataset.theme = S.settings.theme;
  const bg = getComputedStyle(document.documentElement).getPropertyValue('--bg').trim();
  $('#metaTheme').setAttribute('content', bg || '#fdf2f4');
}

/* =========================================================
   Desbloqueo con huella / bloqueo del teléfono
   - En la APK: complemento NativeBiometric (huella, rostro, PIN, patrón o contraseña del teléfono)
   - En la web: llave de acceso (WebAuthn) del teléfono, que también pide huella o bloqueo de pantalla
   ========================================================= */
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
function derToRaw(der) {
  // Firma ECDSA en formato DER -> r||s (64 bytes) que espera WebCrypto
  let i = 2;
  if (der[1] & 0x80) i += der[1] & 0x7f;
  const read = () => { i++; const len = der[i++]; let v = der.slice(i, i + len); i += len; while (v.length > 32 && v[0] === 0) v = v.slice(1); const o = new Uint8Array(32); o.set(v, 32 - v.length); return o; };
  const r = read(), s = read();
  const out = new Uint8Array(64); out.set(r); out.set(s, 32);
  return out;
}
const Bio = {
  label: 'huella o bloqueo del teléfono',
  async available() {
    if (NATIVE) {
      const p = plugin('NativeBiometric');
      if (!p) return false;
      try { const r = await p.isAvailable({ useFallback: true }); return !!(r.isAvailable || r.deviceIsSecure); } catch { return false; }
    }
    try {
      return !!(window.PublicKeyCredential && window.isSecureContext && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
    } catch { return false; }
  },
  async nativeVerify() {
    const p = plugin('NativeBiometric');
    lockState.external = true;
    try {
      await p.verifyIdentity({ title: 'Mi Biblioteca', subtitle: 'Desbloquear', description: 'Usa tu huella o el bloqueo de tu teléfono', useFallback: true, maxAttempts: 5 });
      return true;
    } catch { return false; }
  },
  async enroll() {
    if (NATIVE) return (await Bio.nativeVerify()) ? { type: 'native' } : null;
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: 'Mi Biblioteca', id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'mi-biblioteca', displayName: S.settings.userName || 'Mi Biblioteca' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        timeout: 60000,
        attestation: 'none',
      },
    });
    if (!cred) return null;
    const pub = cred.response.getPublicKey ? cred.response.getPublicKey() : null;
    const alg = cred.response.getPublicKeyAlgorithm ? cred.response.getPublicKeyAlgorithm() : -7;
    return { type: 'webauthn', id: b64u(cred.rawId), pub: pub ? b64u(pub) : '', alg };
  },
  async verify() {
    const cfg = S.settings.bio;
    if (!cfg) return false;
    if (cfg.type === 'native') return NATIVE ? Bio.nativeVerify() : false;
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const a = await navigator.credentials.get({
      publicKey: { challenge, allowCredentials: [{ type: 'public-key', id: fromB64u(cfg.id) }], userVerification: 'required', timeout: 60000, rpId: location.hostname },
    });
    if (!a) return false;
    const authData = new Uint8Array(a.response.authenticatorData);
    if (!(authData[32] & 0x04)) return false; // el teléfono no verificó a la persona
    const cdjBytes = new Uint8Array(a.response.clientDataJSON);
    const cd = JSON.parse(new TextDecoder().decode(cdjBytes));
    if (cd.type !== 'webauthn.get' || cd.challenge !== b64u(challenge) || cd.origin !== location.origin) return false;
    if (!cfg.pub) return true;
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', cdjBytes));
    const signed = new Uint8Array(authData.length + hash.length);
    signed.set(authData); signed.set(hash, authData.length);
    const sig = new Uint8Array(a.response.signature);
    if (cfg.alg === -257) {
      const key = await crypto.subtle.importKey('spki', fromB64u(cfg.pub), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sig, signed);
    }
    const key = await crypto.subtle.importKey('spki', fromB64u(cfg.pub), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(sig), signed);
  },
};

async function tryBioUnlock(auto) {
  if (!S.locked || !S.settings.bio || lockState.bioBusy) return;
  if (auto && (document.hidden || now() - (lockState.lastBioAuto || 0) < 1500)) return;
  lockState.bioBusy = true;
  lockState.lastBioAuto = now();
  const err = $('#lk-err');
  try {
    const ok = await Bio.verify();
    if (ok) { lockState.fails = 0; unlock(); return; }
    if (err && !auto) err.textContent = 'No se pudo verificar. Usa tu contraseña.';
  } catch (e) {
    if (err && e?.name !== 'NotAllowedError') err.textContent = 'No se pudo usar la huella. Usa tu contraseña.';
  } finally {
    lockState.bioBusy = false;
  }
}

async function offerBioSetup() {
  if (S.settings.bio || !(await Bio.available())) return;
  openSheet(`
    <h2>¿Desbloquear con huella?</h2>
    <p>Puedes entrar con tu <b>huella, rostro, PIN, patrón o contraseña del teléfono</b>, como en las apps del banco. Tu contraseña de la app seguirá funcionando.</p>
    <div class="btn-row" style="margin-top:14px">
      <button class="btn" id="bs-no">Ahora no</button>
      <button class="btn primary" id="bs-yes">Activar</button>
    </div>`, (sh) => {
    $('#bs-no', sh).onclick = closeSheet;
    $('#bs-yes', sh).onclick = async () => { closeSheet(); await enableBio(); };
  });
}
async function enableBio() {
  try {
    const cfg = await Bio.enroll();
    if (!cfg) return toast('No se activó');
    S.settings.bio = cfg;
    await saveSettings();
    toast('Desbloqueo con huella activado 🔓');
  } catch (e) {
    toast(e?.name === 'NotAllowedError' ? 'Cancelado' : 'Este teléfono no permite usar la huella aquí');
  }
  render();
}

/* =========================================================
   Inicio de sesión y bloqueo
   ========================================================= */
const lockState = { lastActivity: now(), hiddenAt: 0, fails: 0, waitUntil: 0, external: false, bioBusy: false, lastBioAuto: 0 };

function showLock() {
  S.locked = true;
  closeSheet();
  const el = $('#lock');
  el.hidden = false;
  document.body.style.overflow = 'hidden';
  const st = S.settings;
  if (!st.auth) {
    el.innerHTML = `
      <form class="lock-box" id="setupForm" autocomplete="off">
        <div class="logo">📚🎬</div>
        <h1>Mi Biblioteca</h1>
        <p>Crea tu acceso. Se guarda solo en este teléfono.</p>
        <input class="input" id="su-name" placeholder="Tu nombre" maxlength="40" autocomplete="nickname">
        <input class="input" id="su-pass" type="password" placeholder="Contraseña o PIN (mín. 4)" autocomplete="new-password">
        <input class="input" id="su-pass2" type="password" placeholder="Repite la contraseña" autocomplete="new-password">
        <div class="err" id="su-err"></div>
        <button class="btn primary block" type="submit">Crear y entrar</button>
        <button class="link-btn" type="button" data-act="restore-first">¿Tienes un respaldo? Restáuralo</button>
      </form>`;
    $('#setupForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = $('#su-name').value.trim(), p1 = $('#su-pass').value, p2 = $('#su-pass2').value;
      const err = $('#su-err');
      if (p1.length < 4) return (err.textContent = 'La contraseña debe tener al menos 4 caracteres.');
      if (p1 !== p2) return (err.textContent = 'Las contraseñas no coinciden.');
      st.userName = name;
      st.auth = await makeAuth(p1);
      await saveSettings();
      unlock();
      toast('¡Bienvenida' + (name ? ', ' + name : '') + '! ✨');
      setTimeout(offerBioSetup, 800);
    });
    setTimeout(() => $('#su-name')?.focus(), 50);
    return;
  }
  el.innerHTML = `
    <form class="lock-box" id="lockForm" autocomplete="off">
      <div class="logo">🔒</div>
      <h1>${st.userName ? 'Hola, ' + esc(st.userName) : 'Mi Biblioteca'}</h1>
      ${st.bio ? `<button class="btn primary block bio-btn" type="button" data-act="bio-unlock">👆 Usar huella o bloqueo del teléfono</button>
        <p style="margin:14px 0 10px">o ingresa tu contraseña</p>` : '<p>Ingresa tu contraseña para continuar</p>'}
      <input class="input" id="lk-pass" type="password" placeholder="Contraseña" autocomplete="current-password">
      <div class="err" id="lk-err"></div>
      <button class="btn ${st.bio ? '' : 'primary'} block" type="submit">Entrar</button>
      <button class="link-btn" type="button" data-act="forgot">¿Olvidaste tu contraseña?</button>
    </form>`;
  $('#lockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('#lk-err');
    if (now() < lockState.waitUntil) {
      err.textContent = `Demasiados intentos. Espera ${Math.ceil((lockState.waitUntil - now()) / 1000)} s.`;
      return;
    }
    try {
      const ok = await checkAuth($('#lk-pass').value, st.auth);
      if (ok) { lockState.fails = 0; unlock(); return; }
    } catch (ex) { err.textContent = ex.message; return; }
    lockState.fails++;
    $('#lk-pass').value = '';
    if (lockState.fails >= 5) { lockState.waitUntil = now() + 30000; lockState.fails = 0; err.textContent = 'Demasiados intentos. Espera 30 s.'; }
    else err.textContent = 'Contraseña incorrecta.';
  });
  if (st.bio) setTimeout(() => tryBioUnlock(true), 350);
  else setTimeout(() => $('#lk-pass')?.focus(), 50);
}
function unlock() {
  S.locked = false;
  lockState.lastActivity = now();
  const el = $('#lock');
  el.hidden = true;
  el.innerHTML = '';
  document.body.style.overflow = '';
  render();
  setTimeout(() => checkScheduledBackups(), 600);
}
function lockNow() { if (S.settings.auth) showLock(); }

['pointerdown', 'keydown', 'touchstart', 'wheel', 'scroll'].forEach((ev) =>
  window.addEventListener(ev, () => { lockState.lastActivity = now(); }, { passive: true, capture: true }));
setInterval(() => {
  if (S.locked || !S.settings?.auth) return;
  const idle = S.settings.lockIdleSec;
  if (idle > 0 && now() - lockState.lastActivity >= idle * 1000) lockNow();
}, 5000);
// Al abrir el selector de fotos, el menú de compartir o la huella, la app pasa a segundo plano:
// eso no debe contar como "salir de la app".
function expectExternal() { lockState.external = true; }
function onAppHidden() {
  if (!S.settings?.auth || lockState.hiddenAt) return;
  lockState.hiddenAt = now();
  if (S.settings.lockAwaySec === 0 && !lockState.external) lockNow();
}
function onAppShown() {
  if (!S.settings?.auth) return;
  const hiddenAt = lockState.hiddenAt;
  lockState.hiddenAt = 0;
  lockState.lastActivity = now();
  if (!hiddenAt) return;
  const away = now() - hiddenAt;
  if (lockState.external) {
    lockState.external = false;
    if (away < 10 * 60 * 1000) return;
  }
  if (!S.locked) {
    const limit = S.settings.lockAwaySec;
    if (limit >= 0 && away >= limit * 1000) lockNow();
  } else if (S.settings.bio) {
    setTimeout(() => tryBioUnlock(true), 300);
  }
  if (!S.locked) { S.cloudPromptShown = false; checkScheduledBackups(); }
}
document.addEventListener('visibilitychange', () => (document.hidden ? onAppHidden() : onAppShown()));
// Eventos de la APK al pasar a segundo plano / volver
document.addEventListener('pause', onAppHidden);
document.addEventListener('resume', onAppShown);

/* =========================================================
   Render principal
   ========================================================= */
function render() {
  if (S.locked) return;
  const h = (location.hash || '#/').slice(1);
  const parts = h.split('/').filter(Boolean);
  const app = $('#app');
  window.scrollTo(0, 0);
  if (parts[0] === 'item' && parts[1]) return renderDetail(app, decodeURIComponent(parts[1]));
  if (parts[0] === 'edit' && parts[1]) return renderForm(app, decodeURIComponent(parts[1]), null);
  if (parts[0] === 'new' && parts[1]) return renderForm(app, null, decodeURIComponent(parts[1]));
  if (parts[0] === 'settings') return renderSettings(app);
  if (parts[0] === 'type' && parts[1]) return renderTypeEditor(app, decodeURIComponent(parts[1]));
  return renderHome(app);
}

const starsHTML = (n, max = 5) => `<span class="stars" aria-label="${n || 0} de ${max} estrellas">${Array.from({ length: max }, (_, i) => `<span class="${i < (n || 0) ? '' : 'off'}">★</span>`).join('')}</span>`;

function coverHTML(it, type, big = false) {
  const p = progressOf(it);
  const showP = p != null && it.status !== 'done' && p > 0;
  const badge = it.status !== 'done' ? `<span class="badge">${esc(statusLabel(it.status, type))}</span>` : '';
  return `<div class="cover">${it.cover
    ? `<img src="${esc(it.cover)}" alt="Portada de ${esc(it.title)}" loading="lazy">`
    : `<span class="ph">${esc(type?.icon || '📖')}</span>`}
    ${it.fav ? '<span class="fav">💖</span>' : ''}${big ? '' : badge}
    ${showP ? `<div class="progress"><i style="width:${(p * 100).toFixed(1)}%"></i></div>` : ''}</div>`;
}

/* ---------------- Inicio (galería) ---------------- */
function renderHome(app) {
  const st = S.settings;
  const type = S.tab === 'all' ? null : typeById(S.tab);
  if (S.tab !== 'all' && !type) S.tab = 'all';
  const view = type ? type.view : st.allView;

  const inTab = S.items.filter((it) => (type ? it.typeId === type.id : true));
  const counts = { all: inTab.length, progress: 0, pending: 0, done: 0, dropped: 0 };
  inTab.forEach((it) => counts[it.status]++);
  const year = String(new Date().getFullYear());
  const doneYear = inTab.filter((it) => it.status === 'done' && yearOf(it) === year).length;

  const q = S.q.trim().toLowerCase();
  let list = inTab.filter((it) => {
    if (view.status !== 'all' && it.status !== view.status) return false;
    if (view.fav && !it.fav) return false;
    if (!q) return true;
    const t = typeById(it.typeId);
    const hay = [it.title, creatorOf(it)];
    t?.fields.forEach((f) => {
      const v = it.values[f.id];
      if (f.kind === 'genres' && Array.isArray(v)) hay.push(...v);
      if (f.kind === 'cast' && Array.isArray(v)) v.forEach((c) => hay.push(c.name, c.role));
      if (['text', 'select'].includes(f.kind) && v) hay.push(v);
    });
    return hay.join(' ').toLowerCase().includes(q);
  });
  list = sortItems(list, view.sort, view.dir);

  let gridHTML = '';
  if (view.group !== 'none' && list.length) {
    const groups = new Map();
    list.forEach((it) => { const k = groupKey(it, view.group); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(it); });
    let keys = [...groups.keys()];
    if (view.group === 'year' || view.group === 'rating') keys.sort((a, b) => (a < b ? 1 : -1));
    if (view.group === 'status') keys.sort((a, b) => STATUS_ORDER[groups.get(a)[0].status] - STATUS_ORDER[groups.get(b)[0].status]);
    keys.forEach((k) => { gridHTML += `<div class="group-title">${esc(k)} <small style="font-size:14px;opacity:.6">(${groups.get(k).length})</small></div>` + groups.get(k).map(cardHTML).join(''); });
  } else gridHTML = list.map(cardHTML).join('');

  const backupDays = st.lastBackup ? Math.floor((now() - st.lastBackup) / 86400000) : null;
  const needBackup = S.items.length >= 3 && (backupDays == null || backupDays >= 14);
  const statBtn = (key, n, label) => `<button class="stat ${view.status === key ? 'on' : ''}" data-act="filter-status" data-status="${key}"><b>${n}</b><span>${label}</span></button>`;
  const verb = type ? VERBS[type.verb] || VERBS.ver : { doing: 'En curso', pending: 'Pendientes' };

  app.innerHTML = `
    <header class="topbar">
      <h1>Mi Biblioteca<small>${st.userName ? esc(st.userName) + ' · ' : ''}lo que leo y lo que veo</small></h1>
      <button class="icon-btn" data-act="lock" aria-label="Bloquear">🔒</button>
      <button class="icon-btn" data-act="go" data-to="#/settings" aria-label="Ajustes">⚙️</button>
    </header>
    <div class="divider">❀ ─── ♡ ─── ❀</div>
    <nav class="chips" aria-label="Tipos">
      <button class="chip ${S.tab === 'all' ? 'active' : ''}" data-act="tab" data-tab="all">✨ Todo <span class="count">${S.items.length}</span></button>
      ${S.types.map((t) => `<button class="chip ${S.tab === t.id ? 'active' : ''}" data-act="tab" data-tab="${esc(t.id)}">${esc(t.icon)} ${esc(t.name)} <span class="count">${S.items.filter((i) => i.typeId === t.id).length}</span></button>`).join('')}
      <button class="chip" data-act="go" data-to="#/type/new" aria-label="Nuevo tipo">＋</button>
    </nav>
    ${needBackup ? `<div class="panel" style="margin:0 0 12px;display:flex;gap:10px;align-items:center"><span style="font-size:24px">💾</span><div style="flex:1;font-size:14px">${backupDays == null ? 'Aún no has hecho un respaldo.' : `Tu último respaldo fue hace ${backupDays} días.`}</div><button class="btn small primary" data-act="backup-email">Respaldar</button></div>` : ''}
    <div class="stats">
      ${statBtn('all', counts.all, 'Total')}
      ${statBtn('progress', counts.progress, verb.doing)}
      ${statBtn('pending', counts.pending, verb.pending)}
      ${statBtn('done', counts.done, 'Terminados')}
      ${counts.dropped ? statBtn('dropped', counts.dropped, 'Abandonados') : ''}
      <div class="stat"><b>${doneYear}</b><span>Terminados ${year}</span></div>
    </div>
    <div class="toolbar">
      <label class="search"><span>🔍</span><input id="q" type="search" placeholder="Buscar título, autor, género, actor…" value="${esc(S.q)}"></label>
      <button class="icon-btn" data-act="view-opts" aria-label="Ordenar y filtrar">⇅</button>
    </div>
    ${list.length ? `<div class="grid">${gridHTML}</div>` : `
      <div class="empty">
        <div class="big">${type ? esc(type.icon) : '📚🎬📺'}</div>
        <h3>${S.items.length ? 'Nada por aquí' : 'Tu biblioteca está vacía'}</h3>
        <p>${S.items.length ? 'Prueba con otra búsqueda o filtro.' : 'Toca el botón ＋ para agregar lo que leíste o viste.'}</p>
      </div>`}
    <button class="fab" data-act="add" aria-label="Agregar">＋</button>`;

  const qi = $('#q');
  qi.addEventListener('input', () => {
    S.q = qi.value;
    clearTimeout(renderHome._t);
    renderHome._t = setTimeout(() => { const pos = qi.selectionStart; renderHome(app); const n = $('#q'); n.focus(); n.setSelectionRange(pos, pos); }, 200);
  });
}

function cardHTML(it) {
  const type = typeById(it.typeId);
  const sub = creatorOf(it) || (it.values?.year ? String(it.values.year) : '');
  return `<button class="card" data-act="open" data-id="${esc(it.id)}">
    <span class="card-label">${esc(type?.name || 'Otro')}</span>
    ${coverHTML(it, type)}
    <div class="card-title">${esc(it.title)}</div>
    <div class="card-sub">${esc(sub) || '&nbsp;'}</div>
    <div class="card-foot">${starsHTML(it.rating)}<span class="check-box ${it.status === 'done' ? 'on' : ''}">${it.status === 'done' ? '✓' : ''}</span></div>
  </button>`;
}

function openViewOptions() {
  const type = S.tab === 'all' ? null : typeById(S.tab);
  const view = type ? type.view : S.settings.allView;
  const opt = (arr, cur) => arr.map(([v, l]) => `<option value="${esc(v)}" ${v === cur ? 'selected' : ''}>${esc(l)}</option>`).join('');
  openSheet(`
    <h2>Ordenar y agrupar</h2>
    <p class="hint" style="margin-top:-6px">${type ? `Se guarda para <b>${esc(type.name)}</b>.` : 'Se guarda para la vista <b>Todo</b>.'}</p>
    <div class="field"><label>Ordenar por</label><select class="input" id="vo-sort">${opt(sortOptions(type), view.sort)}</select></div>
    <div class="field"><label>Dirección</label>
      <div class="seg" id="vo-dir"><button data-d="desc" class="${view.dir === 'desc' ? 'on' : ''}">Mayor → menor / Z→A / reciente</button><button data-d="asc" class="${view.dir === 'asc' ? 'on' : ''}">Menor → mayor / A→Z / antiguo</button></div></div>
    <div class="field"><label>Agrupar por</label><select class="input" id="vo-group">${opt(groupOptions(type), view.group)}</select></div>
    <div class="field"><label>Mostrar</label>
      <div class="seg" id="vo-status">${[['all', 'Todos'], ['progress', statusLabel('progress', type)], ['pending', statusLabel('pending', type)], ['done', 'Terminados'], ['dropped', 'Abandonados']]
        .map(([v, l]) => `<button data-s="${v}" class="${view.status === v ? 'on' : ''}">${esc(l)}</button>`).join('')}</div></div>
    <div class="field" style="flex-direction:row;align-items:center;justify-content:space-between"><label>Solo favoritos 💖</label>
      <label class="switch"><input type="checkbox" id="vo-fav" ${view.fav ? 'checked' : ''}><span></span></label></div>
    <button class="btn primary block" id="vo-ok">Aplicar</button>`, (sh) => {
    $$('#vo-dir button', sh).forEach((b) => b.onclick = () => { $$('#vo-dir button', sh).forEach((x) => x.classList.toggle('on', x === b)); });
    $$('#vo-status button', sh).forEach((b) => b.onclick = () => { $$('#vo-status button', sh).forEach((x) => x.classList.toggle('on', x === b)); });
    $('#vo-ok', sh).onclick = async () => {
      view.sort = $('#vo-sort', sh).value;
      view.dir = $('#vo-dir .on', sh)?.dataset.d || 'desc';
      view.group = $('#vo-group', sh).value;
      view.status = $('#vo-status .on', sh)?.dataset.s || 'all';
      view.fav = $('#vo-fav', sh).checked;
      if (type) { type.updatedAt = now(); await saveTypes(); } else await saveSettings();
      closeSheet();
      render();
    };
  });
}

/* ---------------- Detalle (ficha) ---------------- */
function renderDetail(app, id) {
  const it = S.items.find((x) => x.id === id);
  if (!it) { app.innerHTML = `<div class="empty"><h3>No encontrado</h3><button class="btn" data-act="home">Volver</button></div>`; return; }
  const type = typeById(it.typeId) || { name: 'Otro', icon: '📖', fields: [], verb: 'ver', genres: [], scales: [] };
  const p = progressOf(it);
  const totalDur = totalDurationOf(it);

  const kv = [];
  const panels = [];
  type.fields.forEach((f) => {
    if (!f.on) return;
    const v = it.values[f.id];
    const empty = v == null || v === '' || (Array.isArray(v) && !v.length) || (f.kind === 'scales' && !Object.values(v || {}).some(Boolean));
    switch (f.kind) {
      case 'text': case 'number': case 'select': case 'yesno':
        if (!empty && f.id !== 'creator') kv.push([f.label, esc(v)]); break;
      case 'date':
        if (!empty) kv.push([f.label, fmtDate(v)]); break;
      case 'pages':
        if (v?.total || v?.at) kv.push([f.label, `${v.at && v.at < (v.total || Infinity) ? `Voy en ${v.at} de ` : ''}${v.total || '?'} págs. <button class="btn small" data-act="d-pages" data-f="${f.id}">Actualizar</button>`]);
        break;
      case 'duration':
        if (v?.total) kv.push([f.label, `${fmtDur(v.total)}${v.pos && v.pos < v.total ? `<br><span class="hint">Me quedé en ${fmtDur(v.pos)}</span>` : ''} <button class="btn small" data-act="d-dur" data-f="${f.id}">${it.status === 'done' ? 'Editar' : 'Me quedé en…'}</button>`]);
        break;
      case 'datelist':
        if (!empty) kv.push([f.label, v.filter(Boolean).map(fmtDate).join('<br>')]);
        break;
      case 'genres':
        if (!empty) panels.push(`<div class="panel"><h3>${esc(f.label)}</h3><div class="tags">${v.map((g) => `<span class="tag">${esc(g)}</span>`).join('')}</div></div>`);
        break;
      case 'textarea':
        if (!empty) panels.push(`<div class="panel"><h3>${esc(f.label)}</h3><p class="${f.id === 'quote' ? 'quote' : ''}">${esc(v)}</p></div>`);
        break;
      case 'cast':
        if (!empty) panels.push(`<div class="panel"><h3>${esc(f.label)}</h3><div class="cast-list">${v.map((c) => `<div class="cast-item"><b>${esc(c.name)}</b>${c.role ? `<span>${esc(c.role)}</span>` : ''}</div>`).join('')}</div></div>`);
        break;
      case 'scales':
        if (!empty) panels.push(`<div class="panel scale-view"><h3>${esc(f.label)}</h3>${type.scales.map((s) => `<div class="scale-row"><span class="name">${esc(s.name)}</span><span class="icons">${[1, 2, 3, 4, 5].map((n) => `<span class="${n <= (v[s.name] || 0) ? 'on' : ''}">${esc(s.icon)}</span>`).join('')}</span></div>`).join('')}</div>`);
        break;
      case 'chapters':
        panels.push(chaptersPanelHTML(it, f, true));
        break;
    }
  });

  app.innerHTML = `
    <header class="topbar">
      <button class="icon-btn back-btn" data-act="back" aria-label="Volver">←</button>
      <div style="flex:1"></div>
      <button class="icon-btn" data-act="d-fav" aria-label="Favorito">${it.fav ? '💖' : '🤍'}</button>
      <button class="icon-btn" data-act="go" data-to="#/edit/${esc(it.id)}" aria-label="Editar">✏️</button>
    </header>
    <section class="detail-hero">
      <div>${coverHTML(it, type, true)}</div>
      <div>
        <span class="status-pill">${esc(type.icon)} ${esc(type.name)}</span>
        <h2 class="detail-title">${esc(it.title)}</h2>
        ${creatorOf(it) ? `<div style="font-weight:700;color:var(--muted)">${esc(creatorOf(it))}</div>` : ''}
        <div class="star-input" style="font-size:28px;margin-top:6px">${[1, 2, 3, 4, 5].map((n) => `<button data-act="d-rate" data-n="${n}" class="${n <= (it.rating || 0) ? 'on' : ''}" aria-label="${n} estrellas">★</button>`).join('')}</div>
        ${p != null ? `<div class="pbar" style="margin-top:10px"><i style="width:${(it.status === 'done' ? 100 : p * 100).toFixed(1)}%"></i></div><div class="hint" style="margin-top:4px">${it.status === 'done' ? 100 : Math.round(p * 100)}% completado</div>` : ''}
        ${totalDur ? `<div class="hint" style="margin-top:4px">⏱ Duración total: ${fmtDur(totalDur)}</div>` : ''}
      </div>
    </section>
    <div class="panel">
      <h3>Estado</h3>
      <div class="seg">${['pending', 'progress', 'done', 'dropped'].map((s) => `<button data-act="d-status" data-s="${s}" class="${it.status === s ? 'on' : ''}">${esc(statusLabel(s, type))}</button>`).join('')}</div>
      ${kv.length ? `<dl class="kv" style="margin-top:14px">${kv.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>` : ''}
    </div>
    ${panels.join('')}
    <p class="hint" style="text-align:center;margin-top:18px">Agregado el ${new Date(it.createdAt).toLocaleDateString('es')} · modificado ${new Date(it.updatedAt).toLocaleDateString('es')}</p>
    <div class="btn-row" style="margin-top:10px">
      <button class="btn" data-act="go" data-to="#/edit/${esc(it.id)}">✏️ Editar</button>
      <button class="btn danger" data-act="d-delete">🗑 Eliminar</button>
    </div>`;
}

function chaptersPanelHTML(it, f, detail) {
  const chs = (detail ? it.values[f.id] : S.draft.values[f.id]) || [];
  const seasons = new Map();
  chs.forEach((c, i) => { const k = c.season || 0; if (!seasons.has(k)) seasons.set(k, []); seasons.get(k).push([c, i]); });
  const done = chs.filter((c) => c.done).length;
  const totalDur = chs.reduce((a, c) => a + (c.dur || 0), 0);
  const seen = chs.reduce((a, c) => a + (c.done ? c.dur || 0 : Math.min(c.pos || 0, c.dur || 0)), 0);
  const act = detail ? 'd-ch' : 'ch-edit';
  const body = [...seasons.keys()].sort((a, b) => a - b).map((s) => `
    ${s ? `<div class="season-title">Temporada ${s}</div>` : ''}
    ${seasons.get(s).map(([c, i]) => {
      const pp = c.done ? 1 : c.dur ? Math.min(1, (c.pos || 0) / c.dur) : 0;
      return `<button class="chapter" style="text-align:left;width:100%" data-act="${act}" data-f="${f.id}" data-i="${i}">
        <div class="chapter-head"><span class="num">${c.season ? `T${c.season}·` : ''}E${c.num ?? i + 1}</span><span class="ttl">${esc(c.title || 'Capítulo ' + (c.num ?? i + 1))}</span><span>${c.done ? '✅' : pp > 0 ? '⏸️' : '⬜'}</span></div>
        <div class="pbar"><i style="width:${(pp * 100).toFixed(1)}%"></i></div>
        <div class="chapter-meta"><span>${c.dur ? (c.done ? fmtDur(c.dur) : `${fmtDur(Math.min(c.pos || 0, c.dur))} de ${fmtDur(c.dur)}`) : c.pos ? 'Me quedé en ' + fmtDur(c.pos) : 'Sin duración'}</span><span>${c.date ? '📅 ' + fmtDate(c.date) : ''}</span></div>
      </button>`;
    }).join('')}`).join('');
  return `<div class="panel" id="fx-${f.id}">
    <h3><span>${esc(f.label)} (${done}/${chs.length})</span>${totalDur ? `<span style="text-transform:none;letter-spacing:0">${fmtDur(seen)} / ${fmtDur(totalDur)}</span>` : ''}</h3>
    <div class="chapters">${body || '<p class="hint">Aún no hay capítulos.</p>'}</div>
    <div class="btn-row" style="margin-top:10px">
      <button class="btn small" data-act="ch-add" data-f="${f.id}" data-detail="${detail ? 1 : ''}">＋ Capítulo</button>
      <button class="btn small" data-act="ch-bulk" data-f="${f.id}" data-detail="${detail ? 1 : ''}">＋ Varios / temporada</button>
    </div>
  </div>`;
}

/* --- Edición de capítulos (sirve en la ficha y en el formulario) --- */
const durInputHTML = (id, sec) => {
  const d = splitDur(sec);
  return `<div class="dur" id="${id}">
    <input class="input" type="number" inputmode="numeric" min="0" data-u="h" value="${d.h || ''}" placeholder="0"><span>h</span>
    <input class="input" type="number" inputmode="numeric" min="0" max="59" data-u="m" value="${d.m || ''}" placeholder="0"><span>min</span>
    <input class="input" type="number" inputmode="numeric" min="0" max="59" data-u="s" value="${d.s || ''}" placeholder="0"><span>s</span>
  </div>`;
};
const readDur = (el) => num($('[data-u=h]', el).value) * 3600 + num($('[data-u=m]', el).value) * 60 + num($('[data-u=s]', el).value);

function chapterArray(fid, detail) {
  if (detail) {
    const it = currentItem();
    if (!Array.isArray(it.values[fid])) it.values[fid] = [];
    return it.values[fid];
  }
  if (!Array.isArray(S.draft.values[fid])) S.draft.values[fid] = [];
  return S.draft.values[fid];
}
function currentItem() {
  const m = location.hash.match(/#\/item\/(.+)$/);
  return m ? S.items.find((x) => x.id === decodeURIComponent(m[1])) : null;
}
async function afterChapterChange(fid, detail) {
  if (detail) {
    const it = currentItem();
    autoStatusFromChapters(it);
    it.updatedAt = now();
    await DB.putItem(it);
    render();
  } else {
    S.dirty = true;
    autoStatusFromChapters(S.draft);
    const el = $('#fx-' + fid);
    if (el) el.outerHTML = chaptersPanelHTML(null, { id: fid, label: typeById(S.draft.typeId).fields.find((x) => x.id === fid).label }, false);
    const stEl = $('#status-seg');
    if (stEl) $$('button', stEl).forEach((b) => b.classList.toggle('on', b.dataset.val === S.draft.status));
  }
}
function autoStatusFromChapters(it) {
  const type = typeById(it.typeId);
  const chs = chaptersOf(it, type);
  if (!chs.length) return;
  const has = (id) => type.fields.some((f) => f.id === id && f.on);
  const dates = chs.map((c) => c.date).filter(Boolean).sort();
  const all = chs.every((c) => c.done);
  const any = chs.some((c) => c.done || c.pos > 0);
  if (all) {
    it.status = 'done';
    if (has('endDate') && !it.values.endDate && dates.length) it.values.endDate = dates[dates.length - 1];
  } else if (any) {
    if (it.status === 'pending' || it.status === 'done') it.status = 'progress';
  } else if (it.status === 'done') it.status = 'pending';
  if (has('startDate') && !it.values.startDate && dates.length) it.values.startDate = dates[0];
}

function openChapterSheet(fid, idx, detail) {
  const arr = chapterArray(fid, detail);
  const isNew = idx == null;
  const last = arr[arr.length - 1];
  const c = isNew ? { id: uid(), season: last?.season || '', num: (last?.num || arr.length) + 1, title: '', dur: last?.dur || 0, pos: 0, done: false, date: '' } : clone(arr[idx]);
  openSheet(`
    <h2>${isNew ? 'Nuevo capítulo' : 'Capítulo'}</h2>
    <div class="row">
      <div class="field"><label>Temporada</label><input class="input" type="number" inputmode="numeric" min="0" id="c-season" value="${esc(c.season || '')}" placeholder="—"></div>
      <div class="field"><label>Nº capítulo</label><input class="input" type="number" inputmode="numeric" min="0" id="c-num" value="${esc(c.num ?? '')}"></div>
    </div>
    <div class="field"><label>Título (opcional)</label><input class="input" id="c-title" value="${esc(c.title || '')}"></div>
    <div class="field"><label>¿Cuánto dura?</label>${durInputHTML('c-dur', c.dur)}</div>
    <div class="field"><label>¿En qué tiempo me quedé?</label>${durInputHTML('c-pos', c.pos)}</div>
    <div class="field" style="flex-direction:row;align-items:center;justify-content:space-between"><label>✅ Lo vi / leí completo</label>
      <label class="switch"><input type="checkbox" id="c-done" ${c.done ? 'checked' : ''}><span></span></label></div>
    <div class="field"><label>Fecha de visualización</label><input class="input" type="date" id="c-date" value="${esc(c.date || '')}"></div>
    <div class="btn-row">
      ${isNew ? '' : '<button class="btn danger" id="c-del">Eliminar</button>'}
      <button class="btn primary" id="c-ok">Guardar</button>
    </div>`, (sh) => {
    $('#c-done', sh).onchange = (e) => { if (e.target.checked && !$('#c-date', sh).value) $('#c-date', sh).value = todayStr(); };
    $('#c-pos', sh).addEventListener('input', () => { if (!$('#c-date', sh).value) $('#c-date', sh).value = todayStr(); });
    $('#c-ok', sh).onclick = async () => {
      c.season = $('#c-season', sh).value ? parseInt($('#c-season', sh).value, 10) : '';
      c.num = $('#c-num', sh).value ? parseInt($('#c-num', sh).value, 10) : null;
      c.title = $('#c-title', sh).value.trim();
      c.dur = readDur($('#c-dur', sh));
      c.pos = readDur($('#c-pos', sh));
      c.done = $('#c-done', sh).checked;
      if (c.done && c.dur) c.pos = c.dur;
      if (!c.done && c.dur && c.pos >= c.dur) c.done = true;
      c.date = $('#c-date', sh).value;
      if (isNew) arr.push(c); else arr[idx] = c;
      closeSheet();
      await afterChapterChange(fid, detail);
    };
    if (!isNew) $('#c-del', sh).onclick = async () => {
      if (!confirm('¿Eliminar este capítulo?')) return;
      arr.splice(idx, 1);
      closeSheet();
      await afterChapterChange(fid, detail);
    };
  });
}
function openBulkChapters(fid, detail) {
  const arr = chapterArray(fid, detail);
  const lastSeason = Math.max(0, ...arr.map((c) => parseInt(c.season, 10) || 0));
  openSheet(`
    <h2>Agregar varios</h2>
    <div class="row">
      <div class="field"><label>Temporada</label><input class="input" type="number" inputmode="numeric" min="0" id="b-season" value="${lastSeason + 1}"></div>
      <div class="field"><label>¿Cuántos capítulos?</label><input class="input" type="number" inputmode="numeric" min="1" max="500" id="b-count" value="10"></div>
    </div>
    <div class="field"><label>Empezar desde el nº</label><input class="input" type="number" inputmode="numeric" min="0" id="b-start" value="1"></div>
    <div class="field"><label>Duración de cada uno (aprox.)</label>${durInputHTML('b-dur', 0)}</div>
    <p class="hint">Deja la temporada vacía si no aplica (por ejemplo, capítulos de un libro). Luego puedes ajustar cada capítulo.</p>
    <button class="btn primary block" id="b-ok">Agregar</button>`, (sh) => {
    $('#b-ok', sh).onclick = async () => {
      const season = $('#b-season', sh).value ? parseInt($('#b-season', sh).value, 10) : '';
      const count = Math.min(500, Math.max(1, parseInt($('#b-count', sh).value, 10) || 1));
      const start = parseInt($('#b-start', sh).value, 10) || 1;
      const dur = readDur($('#b-dur', sh));
      for (let i = 0; i < count; i++) arr.push({ id: uid(), season, num: start + i, title: '', dur, pos: 0, done: false, date: '' });
      closeSheet();
      await afterChapterChange(fid, detail);
    };
  });
}

function openProgressSheet(it, f) {
  const v = it.values[f.id] || {};
  const isPages = f.kind === 'pages';
  openSheet(`
    <h2>${isPages ? '¿En qué página voy?' : '¿En qué tiempo me quedé?'}</h2>
    ${isPages
      ? `<div class="row"><div class="field"><label>Voy en la página</label><input class="input" type="number" inputmode="numeric" id="p-at" value="${v.at || ''}"></div>
         <div class="field"><label>Total de páginas</label><input class="input" type="number" inputmode="numeric" id="p-total" value="${v.total || ''}"></div></div>`
      : `<div class="field"><label>Me quedé en</label>${durInputHTML('p-pos', v.pos)}</div>
         <div class="field"><label>Duración total</label>${durInputHTML('p-total', v.total)}</div>`}
    <button class="btn primary block" id="p-ok">Guardar</button>`, (sh) => {
    $('#p-ok', sh).onclick = async () => {
      if (isPages) it.values[f.id] = { total: num($('#p-total', sh).value), at: num($('#p-at', sh).value) };
      else it.values[f.id] = { total: readDur($('#p-total', sh)), pos: readDur($('#p-pos', sh)) };
      const nv = it.values[f.id];
      const cur = isPages ? nv.at : nv.pos;
      if (cur > 0 && it.status === 'pending') it.status = 'progress';
      if (nv.total && cur >= nv.total && it.status !== 'done') {
        if (confirm('¿Marcar como terminado?')) await markDone(it, false);
      }
      it.updatedAt = now();
      await DB.putItem(it);
      closeSheet();
      render();
    };
  });
}

async function markDone(it, save = true) {
  const type = typeById(it.typeId);
  it.status = 'done';
  const has = (id) => type.fields.some((f) => f.id === id && f.on);
  if (has('endDate') && !it.values.endDate) it.values.endDate = todayStr();
  const dl = fieldOf(type, 'datelist');
  if (dl && !has('endDate')) {
    const arr = Array.isArray(it.values[dl.id]) ? it.values[dl.id] : [];
    if (!arr.includes(todayStr())) arr.push(todayStr());
    it.values[dl.id] = arr;
  }
  type.fields.forEach((f) => {
    const v = it.values[f.id];
    if (!f.on || !v) return;
    if (f.kind === 'duration' && v.total) v.pos = v.total;
    if (f.kind === 'pages' && v.total) v.at = v.total;
  });
  if (save) { it.updatedAt = now(); await DB.putItem(it); }
}

/* ---------------- Formulario agregar / editar ---------------- */
function newItem(typeId) {
  const it = { id: uid(), typeId, title: '', cover: '', rating: 0, status: 'done', fav: false, values: {}, createdAt: now(), updatedAt: now() };
  const type = typeById(typeId);
  if (type) {
    const has = (id) => type.fields.some((f) => f.id === id && f.on);
    const dl = fieldOf(type, 'datelist');
    if (has('endDate')) it.values.endDate = todayStr();
    else if (dl) it.values[dl.id] = [todayStr()];
    it._prefill = true;
  }
  return it;
}
function openAddChooser() {
  if (S.tab !== 'all' && typeById(S.tab)) return go('#/new/' + S.tab);
  openSheet(`
    <h2>¿Qué quieres agregar?</h2>
    <div class="theme-grid">
      ${S.types.map((t) => `<button class="theme-opt" data-act="go" data-to="#/new/${esc(t.id)}"><span style="font-size:34px">${esc(t.icon)}</span>${esc(t.name)}</button>`).join('')}
      <button class="theme-opt" data-act="go" data-to="#/type/new"><span style="font-size:34px">＋</span>Nuevo tipo</button>
    </div>`);
}

function renderForm(app, id, typeId) {
  const existing = id ? S.items.find((x) => x.id === id) : null;
  if (id && !existing) return replaceRoute('#/');
  // Conserva el borrador si se re-renderiza la misma ruta
  const key = id ? 'e:' + id : 'n:' + typeId;
  if (!S.draft || S.draft._key !== key) {
    S.draft = existing ? clone(existing) : newItem(typeId);
    S.draft._key = key;
    S.dirty = false;
  }
  const D = S.draft;
  const type = typeById(D.typeId);
  if (!type) return replaceRoute('#/');

  const fieldsHTML = type.fields.filter((f) => f.on).map((f) => fieldFormHTML(f, D, type)).join('');
  app.innerHTML = `
    <header class="topbar">
      <button class="icon-btn back-btn" data-act="form-cancel" aria-label="Cancelar">✕</button>
      <h1 style="font-size:30px">${existing ? 'Editar' : 'Agregar'} ${esc(type.name.toLowerCase())}</h1>
      <button class="btn primary" data-act="form-save">Guardar</button>
    </header>
    <form id="itemForm" class="form-grid" autocomplete="off" onsubmit="return false">
      <div class="full cover-pick">
        <div class="cover" id="coverBox">${D.cover ? `<img src="${esc(D.cover)}" alt="">` : `<span class="ph">${esc(type.icon)}</span>`}</div>
        <div class="btns">
          <button class="btn" type="button" data-act="cover-pick">📷 Elegir imagen</button>
          <button class="btn small" type="button" data-act="cover-url">🔗 Usar enlace</button>
          ${D.cover ? '<button class="btn small danger" type="button" data-act="cover-del">Quitar imagen</button>' : ''}
          <input type="file" accept="image/*" id="coverFile" hidden>
        </div>
      </div>
      <div class="field full"><label>Título *</label><input class="input" data-path="title" value="${esc(D.title)}" placeholder="Título" required></div>
      <div class="field full"><label>Calificación</label>
        <div class="star-input" id="rate-input">${[1, 2, 3, 4, 5].map((n) => `<button type="button" data-act="rate" data-n="${n}" class="${n <= D.rating ? 'on' : ''}">★</button>`).join('')}</div></div>
      <div class="field full"><label>Estado</label>
        <div class="seg" id="status-seg">${['pending', 'progress', 'done', 'dropped'].map((s) => `<button type="button" data-act="seg" data-path="status" data-val="${s}" data-req="1" class="${D.status === s ? 'on' : ''}">${esc(statusLabel(s, type))}</button>`).join('')}</div></div>
      <div class="field full" style="flex-direction:row;align-items:center;justify-content:space-between"><label>Favorito 💖</label>
        <label class="switch"><input type="checkbox" data-path="fav" data-type="bool" ${D.fav ? 'checked' : ''}><span></span></label></div>
      ${fieldsHTML}
      <div class="full small-note">¿Quieres otros campos? Configúralos en <a href="#/type/${esc(type.id)}" data-act="form-cfg">Ajustes → ${esc(type.name)}</a>.</div>
    </form>
    <div style="height:20px"></div>
    <button class="btn primary block" data-act="form-save">Guardar</button>
    <datalist id="dl-creator">${[...new Set(S.items.filter((i) => i.typeId === type.id).map(creatorOf).filter(Boolean))].map((c) => `<option value="${esc(c)}">`).join('')}</datalist>`;

  const form = $('#itemForm');
  form.addEventListener('input', onFormInput);
  form.addEventListener('change', onFormInput);
  $('#coverFile').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      D.cover = await compressImage(file);
      S.dirty = true;
      renderForm(app, id, typeId);
    } catch { toast('No se pudo leer la imagen'); }
  });
}

function fieldFormHTML(f, D, type) {
  const v = D.values[f.id];
  const lab = `<label>${esc(f.label)}</label>`;
  const p = `values.${f.id}`;
  switch (f.kind) {
    case 'text':
      return `<div class="field">${lab}<input class="input" data-path="${p}" value="${esc(v || '')}" ${f.id === 'creator' ? 'list="dl-creator"' : ''}></div>`;
    case 'number':
      return `<div class="field">${lab}<input class="input" type="number" inputmode="decimal" data-path="${p}" data-type="num" value="${esc(v ?? '')}"></div>`;
    case 'date':
      return `<div class="field">${lab}<div style="display:flex;gap:6px"><input class="input" type="date" data-path="${p}" value="${esc(v || '')}"><button type="button" class="btn small" data-act="set-today" data-path="${p}">Hoy</button></div></div>`;
    case 'textarea':
      return `<div class="field full">${lab}<textarea class="input" data-path="${p}">${esc(v || '')}</textarea></div>`;
    case 'select': case 'yesno': {
      const opts = f.kind === 'yesno' ? ['Sí', 'No'] : f.options || [];
      return `<div class="field full">${lab}<div class="seg">${opts.map((o) => `<button type="button" data-act="seg" data-path="${p}" data-val="${esc(o)}" class="${v === o ? 'on' : ''}">${esc(o)}</button>`).join('')}</div></div>`;
    }
    case 'pages':
      return `<div class="field">${lab}<div class="row"><input class="input" type="number" inputmode="numeric" data-path="${p}.total" data-type="num" value="${esc(v?.total || '')}" placeholder="Total"><input class="input" type="number" inputmode="numeric" data-path="${p}.at" data-type="num" value="${esc(v?.at || '')}" placeholder="Voy en…"></div></div>`;
    case 'duration':
      return `<div class="field full">${lab}<div class="hint">Duración total</div>${durInputHTML('', v?.total).replace('class="dur"', `class="dur" data-dur="${p}.total"`)}
        <div class="hint" style="margin-top:6px">¿En qué tiempo me quedé? (si no terminé)</div>${durInputHTML('', v?.pos).replace('class="dur"', `class="dur" data-dur="${p}.pos"`)}</div>`;
    case 'datelist':
      return `<div class="field full" id="fx-${f.id}">${lab}${datelistHTML(f.id, v)}</div>`;
    case 'genres':
      return `<div class="field full" id="fx-${f.id}">${lab}${genresHTML(f.id, v, type)}</div>`;
    case 'cast':
      return `<div class="field full" id="fx-${f.id}">${lab}${castHTML(f.id, v)}</div>`;
    case 'scales':
      return `<div class="field full" id="fx-${f.id}">${lab}${scalesHTML(f.id, v, type)}</div>`;
    case 'chapters':
      return `<div class="full">${chaptersPanelHTML(null, f, false)}</div>`;
  }
  return '';
}
function datelistHTML(fid, v) {
  const arr = Array.isArray(v) ? v : [];
  return `<div class="list-edit">${arr.map((d, i) => `<div class="li"><input class="input" type="date" data-dl="${fid}" data-i="${i}" value="${esc(d)}"><button type="button" class="x-btn" data-act="dl-del" data-f="${fid}" data-i="${i}">✕</button></div>`).join('')}
    <button type="button" class="btn small" data-act="dl-add" data-f="${fid}">＋ Agregar fecha</button></div>`;
}
function genresHTML(fid, v, type) {
  const sel = Array.isArray(v) ? v : [];
  const all = [...new Set([...(type.genres || []), ...sel])];
  return `<div class="tags">${all.map((g) => `<button type="button" class="tag ${sel.includes(g) ? 'on' : ''}" data-act="genre" data-f="${fid}" data-g="${esc(g)}">${esc(g)}</button>`).join('')}</div>
    <div style="display:flex;gap:6px;margin-top:8px"><input class="input" id="gn-${fid}" placeholder="Otro género / trama…"><button type="button" class="btn small" data-act="genre-add" data-f="${fid}">Agregar</button></div>`;
}
function castHTML(fid, v) {
  const arr = Array.isArray(v) ? v : [];
  return `<div class="list-edit">${arr.map((c, i) => `<div class="li"><input class="input" placeholder="Nombre" data-cast="${fid}" data-i="${i}" data-k="name" value="${esc(c.name)}"><input class="input" placeholder="Personaje / rol" data-cast="${fid}" data-i="${i}" data-k="role" value="${esc(c.role || '')}"><button type="button" class="x-btn" data-act="cast-del" data-f="${fid}" data-i="${i}">✕</button></div>`).join('')}
    <button type="button" class="btn small" data-act="cast-add" data-f="${fid}">＋ Agregar persona</button></div>`;
}
function scalesHTML(fid, v, type) {
  const val = v || {};
  if (!type.scales?.length) return '<p class="hint">No hay temas configurados para este tipo.</p>';
  return type.scales.map((s) => `<div class="scale-row"><span class="name">${esc(s.name)}</span><span class="icons">${[1, 2, 3, 4, 5].map((n) => `<button type="button" data-act="scale" data-f="${fid}" data-name="${esc(s.name)}" data-n="${n}" class="${n <= (val[s.name] || 0) ? 'on' : ''}">${esc(s.icon)}</button>`).join('')}</span></div>`).join('');
}
function rerenderFx(fid) {
  const type = typeById(S.draft.typeId);
  const f = type.fields.find((x) => x.id === fid);
  const el = $('#fx-' + fid);
  if (!el || !f) return;
  const lab = `<label>${esc(f.label)}</label>`;
  const v = S.draft.values[fid];
  const inner = { datelist: datelistHTML, genres: genresHTML, cast: castHTML, scales: scalesHTML }[f.kind];
  if (inner) el.innerHTML = lab + inner(fid, v, type);
}

function setPath(obj, path, val) {
  const ks = path.split('.');
  let o = obj;
  for (let i = 0; i < ks.length - 1; i++) { if (o[ks[i]] == null || typeof o[ks[i]] !== 'object') o[ks[i]] = {}; o = o[ks[i]]; }
  o[ks[ks.length - 1]] = val;
}
function getPath(obj, path) { return path.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj); }

function onFormInput(e) {
  const t = e.target;
  const D = S.draft;
  if (!D) return;
  S.dirty = true;
  if (t.dataset.path) {
    let val = t.value;
    if (t.dataset.type === 'num') val = t.value === '' ? '' : num(t.value);
    if (t.dataset.type === 'bool') val = t.checked;
    setPath(D, t.dataset.path, val);
    return;
  }
  const dur = t.closest('[data-dur]');
  if (dur) { setPath(D, dur.dataset.dur, readDur(dur)); return; }
  if (t.dataset.dl) { D.values[t.dataset.dl][+t.dataset.i] = t.value; return; }
  if (t.dataset.cast) { D.values[t.dataset.cast][+t.dataset.i][t.dataset.k] = t.value; }
}

async function saveDraft() {
  const D = S.draft;
  const type = typeById(D.typeId);
  D.title = (D.title || '').trim();
  if (!D.title) { toast('Escribe un título'); $('[data-path=title]')?.focus(); return; }
  // limpiar listas
  type.fields.forEach((f) => {
    const v = D.values[f.id];
    if (f.kind === 'cast' && Array.isArray(v)) D.values[f.id] = v.filter((c) => (c.name || '').trim() || (c.role || '').trim());
    if (f.kind === 'datelist' && Array.isArray(v)) D.values[f.id] = v.filter(Boolean).sort();
    if (f.kind === 'genres' && Array.isArray(v)) {
      let changed = false;
      v.forEach((g) => { if (!type.genres.includes(g)) { type.genres.push(g); changed = true; } });
      if (changed) { type.updatedAt = now(); saveTypes(); }
    }
  });
  // Si no está terminado, quitar la fecha de hoy que se puso por defecto
  if (D._prefill && D.status !== 'done') {
    if (D.values.endDate === todayStr()) D.values.endDate = '';
    const dl = fieldOf(type, 'datelist');
    if (dl && Array.isArray(D.values[dl.id]) && D.values[dl.id].length === 1 && D.values[dl.id][0] === todayStr()) D.values[dl.id] = [];
  }
  delete D._key; delete D._prefill;
  D.updatedAt = now();
  const item = clone(D);
  await DB.putItem(item);
  const idx = S.items.findIndex((x) => x.id === item.id);
  if (idx >= 0) S.items[idx] = item; else S.items.push(item);
  S.draft = null;
  S.dirty = false;
  toast('Guardado ✨');
  const wasNew = location.hash.startsWith('#/new/');
  if (wasNew) replaceRoute('#/item/' + item.id);
  else back('#/item/' + item.id);
}

/* --- Imagen: se reduce para no llenar la memoria del teléfono --- */
function compressImage(file, maxW = 600, maxH = 900, q = 0.82) {
  return new Promise((res, rej) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      let { width: w, height: h } = img;
      const r = Math.min(1, maxW / w, maxH / h);
      w = Math.round(w * r); h = Math.round(h * r);
      const c = document.createElement('canvas');
      c.width = w; c.height = h;
      c.getContext('2d').drawImage(img, 0, 0, w, h);
      URL.revokeObjectURL(url);
      res(c.toDataURL('image/jpeg', q));
    };
    img.onerror = (e) => { URL.revokeObjectURL(url); rej(e); };
    img.src = url;
  });
}

/* =========================================================
   Ajustes
   ========================================================= */
const IDLE_OPTS = [[60, '1 minuto'], [120, '2 minutos'], [300, '5 minutos'], [600, '10 minutos'], [900, '15 minutos'], [1800, '30 minutos'], [3600, '1 hora'], [0, 'Nunca']];
const AWAY_OPTS = [[0, 'Inmediatamente'], [15, '15 segundos'], [30, '30 segundos'], [60, '1 minuto'], [300, '5 minutos'], [900, '15 minutos'], [-1, 'Solo al cerrar la app']];
const optLabel = (arr, v) => (arr.find((x) => x[0] === v) || [, '—'])[1];

function renderSettings(app) {
  const st = S.settings;
  app.innerHTML = `
    <header class="topbar">
      <button class="icon-btn back-btn" data-act="back" aria-label="Volver">←</button>
      <h1 style="font-size:34px">Ajustes</h1>
    </header>

    <div class="panel"><h3>🎨 Tema</h3>
      <div class="theme-grid">${THEMES.map((t) => `<button class="theme-opt ${st.theme === t.id ? 'on' : ''}" data-act="theme" data-t="${t.id}"><span class="sw">${t.sw.map((c) => `<i style="background:${c}"></i>`).join('')}</span>${esc(t.name)}</button>`).join('')}</div>
    </div>

    <div class="panel"><h3>🔐 Seguridad</h3>
      <div class="set-list">
        <button class="set-item" data-act="set-idle"><span class="ico">⏳</span><span class="txt"><b>Bloquear por inactividad</b><span>Si no la uso durante: ${optLabel(IDLE_OPTS, st.lockIdleSec)}</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="set-away"><span class="ico">🚪</span><span class="txt"><b>Bloquear al salir de la app</b><span>${optLabel(AWAY_OPTS, st.lockAwaySec)} después de salir</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="set-bio"><span class="ico">👆</span><span class="txt"><b>Desbloquear con huella o bloqueo del teléfono</b><span>${st.bio ? 'Activado · huella, rostro, PIN, patrón o contraseña del teléfono' : 'Desactivado'}</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="set-pass"><span class="ico">🔑</span><span class="txt"><b>Cambiar contraseña</b><span>Contraseña o PIN de acceso</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="set-name"><span class="ico">🙋</span><span class="txt"><b>Nombre</b><span>${esc(st.userName || 'Sin nombre')}</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="lock"><span class="ico">🔒</span><span class="txt"><b>Bloquear ahora</b></span></button>
      </div>
    </div>

    <div class="panel"><h3>🗂 Tipos de contenido y campos</h3>
      <p class="hint" style="margin:-4px 0 6px">Define qué datos pides para cada tipo: géneros, reparto, duración, capítulos, fechas, observaciones…</p>
      <div class="set-list">
        ${S.types.map((t) => `<button class="set-item" data-act="go" data-to="#/type/${esc(t.id)}"><span class="ico">${esc(t.icon)}</span><span class="txt"><b>${esc(t.name)}</b><span>${t.fields.filter((f) => f.on).length} campos activos · ${S.items.filter((i) => i.typeId === t.id).length} ítems</span></span><span class="chev">›</span></button>`).join('')}
        <button class="set-item" data-act="go" data-to="#/type/new"><span class="ico">＋</span><span class="txt"><b>Nuevo tipo</b><span>Anime, manga, podcast, obra de teatro…</span></span><span class="chev">›</span></button>
      </div>
    </div>

    <div class="panel"><h3>🔄 Sincronizar y respaldar</h3>
      <p class="hint" style="margin:-4px 0 8px">Tus datos viven en este teléfono. Para no perderlos o pasarlos a otro dispositivo, envía un respaldo a tu correo y luego impórtalo donde quieras: se combinan sin duplicar.</p>
      <div class="set-list">
        <button class="set-item" data-act="set-schedule"><span class="ico">⏰</span><span class="txt"><b>Copia de seguridad programada</b><span>${esc(scheduleSummary(st.backup))}</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="snapshots"><span class="ico">🗂</span><span class="txt"><b>Copias guardadas en la app</b><span>Ver o restaurar copias automáticas</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="backup-email"><span class="ico">📧</span><span class="txt"><b>Enviar respaldo por correo</b><span>${st.lastBackup ? 'Último: ' + new Date(st.lastBackup).toLocaleString('es') : 'Nunca'}</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="backup-download"><span class="ico">💾</span><span class="txt"><b>${NATIVE ? 'Guardar respaldo en Drive / Archivos' : 'Descargar respaldo'}</b><span>Archivo .json con todo (incluye imágenes)</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="import"><span class="ico">📥</span><span class="txt"><b>Importar / sincronizar</b><span>Abre un respaldo (por ejemplo, el adjunto del correo)</span></span><span class="chev">›</span></button>
        <button class="set-item" data-act="set-email"><span class="ico">✉️</span><span class="txt"><b>Correo para respaldos</b><span>${esc(st.backupEmail || 'Sin configurar')}</span></span><span class="chev">›</span></button>
      </div>
      <input type="file" id="importFile" accept="${NATIVE ? '' : 'application/json,.json'}" hidden>
    </div>

    <div class="panel"><h3>📱 App</h3>
      <div class="set-list">
        ${S.installEvt ? '<button class="set-item" data-act="install"><span class="ico">⬇️</span><span class="txt"><b>Instalar en el teléfono</b><span>Agregar a la pantalla de inicio</span></span><span class="chev">›</span></button>' : ''}
        ${NATIVE ? '' : `<button class="set-item" data-act="install-help"><span class="ico">ℹ️</span><span class="txt"><b>Cómo instalarla</b><span>Android y iPhone</span></span><span class="chev">›</span></button>`}
        <div class="set-item"><span class="ico">📦</span><span class="txt"><b>Almacenamiento</b><span id="storageInfo">Calculando…</span></span></div>
        <button class="set-item" data-act="wipe" style="color:var(--danger)"><span class="ico">⚠️</span><span class="txt"><b>Borrar todo</b><span>Elimina datos y acceso de este teléfono</span></span></button>
      </div>
    </div>
    <p class="hint" style="text-align:center;margin-top:16px">Mi Biblioteca · v1.0</p>`;

  $('#importFile').addEventListener('change', onImportFile);
  if (navigator.storage?.estimate) {
    navigator.storage.estimate().then(({ usage, quota }) => {
      const mb = (b) => (b / 1048576).toFixed(1) + ' MB';
      const el = $('#storageInfo');
      if (el) el.textContent = `${S.items.length} ítems · ${mb(usage || 0)} usados de ${mb(quota || 0)}`;
    });
  } else $('#storageInfo').textContent = `${S.items.length} ítems`;
}

function pickOption(title, arr, cur, onPick) {
  openSheet(`<h2>${esc(title)}</h2><div class="set-list">${arr.map(([v, l]) => `<button class="set-item" data-v="${v}"><span class="txt"><b>${esc(l)}</b></span>${v === cur ? '<span>✔️</span>' : ''}</button>`).join('')}</div>`, (sh) => {
    $$('[data-v]', sh).forEach((b) => b.onclick = async () => { await onPick(Number(b.dataset.v)); closeSheet(); render(); });
  });
}

function openPasswordSheet() {
  openSheet(`
    <h2>Cambiar contraseña</h2>
    <div class="field"><label>Contraseña actual</label><input class="input" type="password" id="pw-old" autocomplete="current-password"></div>
    <div class="field"><label>Nueva contraseña o PIN</label><input class="input" type="password" id="pw-new" autocomplete="new-password"></div>
    <div class="field"><label>Repite la nueva</label><input class="input" type="password" id="pw-new2" autocomplete="new-password"></div>
    <div class="err" id="pw-err" style="color:var(--danger);min-height:20px"></div>
    <button class="btn primary block" id="pw-ok">Guardar</button>`, (sh) => {
    $('#pw-ok', sh).onclick = async () => {
      const err = $('#pw-err', sh);
      try {
        if (!(await checkAuth($('#pw-old', sh).value, S.settings.auth))) return (err.textContent = 'La contraseña actual no es correcta.');
      } catch (ex) { return (err.textContent = ex.message); }
      const n1 = $('#pw-new', sh).value, n2 = $('#pw-new2', sh).value;
      if (n1.length < 4) return (err.textContent = 'Mínimo 4 caracteres.');
      if (n1 !== n2) return (err.textContent = 'No coinciden.');
      S.settings.auth = await makeAuth(n1);
      await saveSettings();
      closeSheet();
      toast('Contraseña actualizada 🔑');
    };
  });
}
function openTextSetting(title, value, placeholder, type, onSave) {
  openSheet(`<h2>${esc(title)}</h2><div class="field"><input class="input" id="ts-v" type="${type}" value="${esc(value || '')}" placeholder="${esc(placeholder)}"></div><button class="btn primary block" id="ts-ok">Guardar</button>`, (sh) => {
    $('#ts-v', sh).focus();
    $('#ts-ok', sh).onclick = async () => { await onSave($('#ts-v', sh).value.trim()); closeSheet(); render(); };
  });
}

/* ---------------- Respaldo / sincronización ---------------- */
function buildBackup() {
  return {
    app: 'mi-biblioteca',
    version: 1,
    exportedAt: new Date().toISOString(),
    settings: { theme: S.settings.theme, allView: S.settings.allView, deleted: S.settings.deleted || {} },
    types: S.types,
    items: S.items,
  };
}
function backupFile() {
  const json = JSON.stringify(buildBackup());
  const name = `mi-biblioteca-respaldo-${todayStr()}.json`;
  return new File([json], name, { type: 'application/json' });
}
function downloadFile(file) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(file);
  a.download = file.name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}
// En la APK: guarda el archivo y abre el menú de compartir de Android (Gmail, Drive, Archivos…)
async function nativeShareFile(file, title, text) {
  const fs = plugin('Filesystem'), share = plugin('Share');
  if (!fs || !share) throw new Error('Complementos no disponibles');
  expectExternal();
  const { uri } = await fs.writeFile({ path: file.name, data: await file.text(), directory: 'CACHE', encoding: 'utf8' });
  await share.share({ title, text, files: [uri], dialogTitle: title });
}
/* ---------------- Respaldo programado ---------------- */
const DAY_SHORT = ['D', 'L', 'M', 'X', 'J', 'V', 'S'];
const DAY_NAMES = ['domingo', 'lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado'];
const defaultBackupCfg = () => ({ enabled: false, days: [0], time: '21:00', local: true, cloud: true, notify: true, keep: 5, lastLocal: 0, lastCloud: 0 });
function slotAt(day, b) { const [hh, mm] = (b.time || '21:00').split(':').map(Number); day.setHours(hh || 0, mm || 0, 0, 0); return day; }
// Último horario programado que ya pasó
function lastSlot(b, t = now()) {
  if (!b?.enabled || !b.days?.length) return 0;
  for (let i = 0; i < 8; i++) {
    const d = new Date(t); d.setDate(d.getDate() - i); slotAt(d, b);
    if (b.days.includes(d.getDay()) && d.getTime() <= t) return d.getTime();
  }
  return 0;
}
function nextSlot(b, t = now()) {
  if (!b?.enabled || !b.days?.length) return 0;
  for (let i = 0; i < 8; i++) {
    const d = new Date(t); d.setDate(d.getDate() + i); slotAt(d, b);
    if (b.days.includes(d.getDay()) && d.getTime() > t) return d.getTime();
  }
  return 0;
}
function scheduleSummary(b) {
  if (!b.enabled || !b.days.length) return 'Desactivado';
  const days = b.days.length === 7 ? 'Todos los días' : [...b.days].sort((x, y) => ((x + 6) % 7) - ((y + 6) % 7)).map((d) => DAY_NAMES[d]).join(', ');
  const where = [b.local && 'en el teléfono', b.cloud && 'Drive/correo'].filter(Boolean).join(' + ');
  return `${days} a las ${b.time} · ${where || 'sin destino'}`;
}
const backupStamp = () => { const d = new Date(); return `${todayStr()}_${String(d.getHours()).padStart(2, '0')}${String(d.getMinutes()).padStart(2, '0')}`; };

// Copia local: se guarda dentro de la app (siempre) y, en la APK, también como archivo en Documentos/MiBiblioteca
async function localAutoBackup() {
  const b = S.settings.backup;
  const json = JSON.stringify(buildBackup());
  let snaps = (await DB.get('snapshots')) || [];
  snaps.unshift({ at: now(), items: S.items.length, json });
  snaps = snaps.slice(0, Math.max(1, b.keep || 5));
  await DB.set('snapshots', snaps);
  let fileSaved = false;
  if (NATIVE) {
    const fs = plugin('Filesystem');
    try {
      await fs.writeFile({ path: 'respaldo-automatico.json', data: json, directory: 'DATA', encoding: 'utf8' });
      await fs.writeFile({ path: `MiBiblioteca/respaldo-${backupStamp()}.json`, data: json, directory: 'DOCUMENTS', encoding: 'utf8', recursive: true });
      fileSaved = true;
      const { files } = await fs.readdir({ path: 'MiBiblioteca', directory: 'DOCUMENTS' });
      const names = files.map((f) => (typeof f === 'string' ? f : f.name)).filter((n) => /^respaldo-.*\.json$/.test(n)).sort().reverse();
      for (const n of names.slice(Math.max(1, b.keep || 5))) await fs.deleteFile({ path: `MiBiblioteca/${n}`, directory: 'DOCUMENTS' }).catch(() => {});
    } catch (e) { console.warn('No se pudo guardar el archivo de respaldo', e); }
  }
  b.lastLocal = now();
  await saveSettings();
  return fileSaved;
}

async function checkScheduledBackups() {
  const b = S.settings?.backup;
  if (!b?.enabled || S.locked) return;
  const slot = lastSlot(b);
  if (!slot) return;
  if (b.local && slot > (b.lastLocal || 0)) {
    const file = await localAutoBackup();
    toast(file ? 'Copia automática guardada en Documentos/MiBiblioteca 💾' : 'Copia automática guardada en la app 💾', 3000);
  }
  if (b.cloud && slot > (b.lastCloud || 0) && !S.cloudPromptShown && !$('.sheet')) {
    S.cloudPromptShown = true;
    openSheet(`
      <h2>Hora de tu respaldo ☁️</h2>
      <p>Toca <b>Enviar ahora</b> y elige <b>Drive</b> o tu <b>correo</b> en el menú que aparece.</p>
      <div class="btn-row" style="margin-top:14px">
        <button class="btn" id="cp-later">Más tarde</button>
        <button class="btn primary" id="cp-now">Enviar ahora</button>
      </div>`, (sh) => {
      $('#cp-later', sh).onclick = closeSheet;
      $('#cp-now', sh).onclick = async () => { closeSheet(); await backupByEmail(); };
    });
  }
}
setInterval(() => { if (!document.hidden) checkScheduledBackups(); }, 60000);

// Recordatorios del sistema (solo en la APK): aparecen aunque la app esté cerrada
async function scheduleBackupNotifications() {
  if (!NATIVE) return;
  const ln = plugin('LocalNotifications');
  if (!ln) return;
  try {
    await ln.cancel({ notifications: [0, 1, 2, 3, 4, 5, 6].map((d) => ({ id: 7000 + d })) });
    const b = S.settings.backup;
    if (!b.enabled || !b.notify || !b.days.length) return;
    let perm = await ln.checkPermissions();
    if (perm.display !== 'granted') perm = await ln.requestPermissions();
    if (perm.display !== 'granted') { toast('Activa las notificaciones para recibir el recordatorio', 3500); return; }
    const [hour, minute] = b.time.split(':').map(Number);
    await ln.schedule({
      notifications: b.days.map((d) => ({
        id: 7000 + d,
        title: 'Mi Biblioteca 💾',
        body: b.cloud ? 'Es hora de tu copia de seguridad. Toca para enviarla a Drive o a tu correo.' : 'Es hora de tu copia de seguridad. Toca para guardarla.',
        schedule: { on: { weekday: d + 1, hour, minute }, allowWhileIdle: true },
        extra: { type: 'backup' },
      })),
    });
  } catch (e) { console.warn('Notificaciones', e); }
}

function openBackupSchedule() {
  const b = clone(S.settings.backup);
  const render = (sh) => {
    $('#bk-days', sh).innerHTML = [1, 2, 3, 4, 5, 6, 0].map((d) => `<button type="button" data-d="${d}" class="${b.days.includes(d) ? 'on' : ''}" aria-label="${DAY_NAMES[d]}">${DAY_SHORT[d]}</button>`).join('');
    $$('#bk-days button', sh).forEach((btn) => btn.onclick = () => {
      const d = +btn.dataset.d;
      b.days = b.days.includes(d) ? b.days.filter((x) => x !== d) : [...b.days, d];
      render(sh);
    });
  };
  openSheet(`
    <h2>Copia de seguridad programada</h2>
    <div class="field" style="flex-direction:row;align-items:center;justify-content:space-between"><label>Activar</label>
      <label class="switch"><input type="checkbox" id="bk-on" ${b.enabled ? 'checked' : ''}><span></span></label></div>
    <div class="field"><label>Días</label><div class="seg days-seg" id="bk-days"></div>
      <div class="btn-row" style="margin-top:6px"><button type="button" class="btn small" id="bk-all">Todos</button><button type="button" class="btn small" id="bk-week">Lun a vie</button><button type="button" class="btn small" id="bk-sun">Solo domingo</button></div></div>
    <div class="field"><label>Hora</label><input class="input" type="time" id="bk-time" value="${esc(b.time)}"></div>
    <div class="field" style="flex-direction:row;align-items:center;justify-content:space-between;gap:10px">
      <div><label>💾 Copia local automática</label><div class="hint">${NATIVE ? 'Se guarda sola en el teléfono (Documentos/MiBiblioteca) y dentro de la app.' : 'Se guarda sola dentro de la app (puedes restaurarla desde Ajustes).'}</div></div>
      <label class="switch"><input type="checkbox" id="bk-local" ${b.local ? 'checked' : ''}><span></span></label></div>
    <div class="field" style="flex-direction:row;align-items:center;justify-content:space-between;gap:10px">
      <div><label>☁️ Enviar a Drive / correo</label><div class="hint">A la hora indicada te aparece el aviso y con un toque eliges Drive o tu correo.</div></div>
      <label class="switch"><input type="checkbox" id="bk-cloud" ${b.cloud ? 'checked' : ''}><span></span></label></div>
    ${NATIVE ? `<div class="field" style="flex-direction:row;align-items:center;justify-content:space-between;gap:10px">
      <div><label>🔔 Notificación</label><div class="hint">Te avisa aunque la app esté cerrada.</div></div>
      <label class="switch"><input type="checkbox" id="bk-notify" ${b.notify ? 'checked' : ''}><span></span></label></div>` : ''}
    <div class="field"><label>Copias locales a conservar</label><select class="input" id="bk-keep">${[3, 5, 7, 10, 15].map((n) => `<option ${b.keep === n ? 'selected' : ''}>${n}</option>`).join('')}</select></div>
    <p class="small-note">${NATIVE ? 'Android no permite que una app se ejecute sola estando cerrada sin tu permiso: si a la hora programada la app está cerrada, la copia local se hace en cuanto la abras (o al tocar la notificación).' : 'En la versión web el respaldo se hace al abrir la app después de la hora programada. Para avisos con la app cerrada, usa la APK.'}</p>
    <button class="btn primary block" id="bk-ok" style="margin-top:8px">Guardar</button>`, (sh) => {
    render(sh);
    $('#bk-all', sh).onclick = () => { b.days = [0, 1, 2, 3, 4, 5, 6]; render(sh); };
    $('#bk-week', sh).onclick = () => { b.days = [1, 2, 3, 4, 5]; render(sh); };
    $('#bk-sun', sh).onclick = () => { b.days = [0]; render(sh); };
    $('#bk-ok', sh).onclick = async () => {
      b.enabled = $('#bk-on', sh).checked;
      b.time = $('#bk-time', sh).value || '21:00';
      b.local = $('#bk-local', sh).checked;
      b.cloud = $('#bk-cloud', sh).checked;
      if ($('#bk-notify', sh)) b.notify = $('#bk-notify', sh).checked;
      b.keep = +$('#bk-keep', sh).value;
      if (b.enabled && !b.days.length) return toast('Elige al menos un día');
      // Lo programado empieza a contar desde ahora
      b.lastLocal = Math.max(b.lastLocal || 0, now());
      b.lastCloud = Math.max(b.lastCloud || 0, now());
      S.settings.backup = b;
      await saveSettings();
      await scheduleBackupNotifications();
      closeSheet();
      const nx = nextSlot(b);
      toast(b.enabled && nx ? `Próxima copia: ${DAY_NAMES[new Date(nx).getDay()]} ${b.time}` : 'Copia programada desactivada', 3000);
      renderSettings($('#app'));
    };
  });
}

async function openSnapshots() {
  const snaps = (await DB.get('snapshots')) || [];
  openSheet(`
    <h2>Copias guardadas en la app</h2>
    ${snaps.length ? `<div class="set-list">${snaps.map((s, i) => `<button class="set-item" data-i="${i}"><span class="ico">🗂</span><span class="txt"><b>${new Date(s.at).toLocaleString('es')}</b><span>${s.items} ítems · ${(s.json.length / 1048576).toFixed(1)} MB</span></span><span class="chev">›</span></button>`).join('')}</div>`
      : '<p class="hint">Aún no hay copias automáticas.</p>'}
    <button class="btn block" id="sn-now" style="margin-top:12px">💾 Hacer una copia ahora</button>`, (sh) => {
    $$('[data-i]', sh).forEach((b) => b.onclick = async () => {
      const s = snaps[+b.dataset.i];
      if (!confirm(`¿Restaurar la copia del ${new Date(s.at).toLocaleString('es')}? Se reemplazará lo que tienes ahora.`)) return;
      await importData(JSON.parse(s.json), true);
    });
    $('#sn-now', sh).onclick = async () => {
      const file = await localAutoBackup();
      toast(file ? 'Copia guardada en Documentos/MiBiblioteca 💾' : 'Copia guardada en la app 💾');
      openSnapshots();
    };
  });
}

async function markBackedUp() { S.settings.lastBackup = now(); if (S.settings.backup) S.settings.backup.lastCloud = now(); await saveSettings(); }
async function backupByEmail() {
  const file = backupFile();
  const subject = `Respaldo Mi Biblioteca ${fmtDate(todayStr())}`;
  const text = `Respaldo de Mi Biblioteca (${S.items.length} ítems). Para restaurarlo: abre la app → Ajustes → Importar / sincronizar y elige este archivo.`;
  if (NATIVE) {
    try {
      await nativeShareFile(file, subject, text);
      await markBackedUp();
      toast('Respaldo listo ✔️');
      render();
    } catch (e) {
      if (!/cancel/i.test(e?.message || '')) toast('No se pudo compartir el respaldo');
    }
    return;
  }
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    try {
      expectExternal();
      await navigator.share({ files: [file], title: subject, text });
      await markBackedUp();
      toast('Respaldo compartido ✔️');
      render();
      return;
    } catch (e) { if (e.name === 'AbortError') return; }
  }
  // Alternativa: descargar el archivo y abrir el correo para adjuntarlo
  downloadFile(file);
  await markBackedUp();
  const to = encodeURIComponent(S.settings.backupEmail || '');
  setTimeout(() => {
    location.href = `mailto:${to}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(text + '\n\nAdjunta el archivo descargado: ' + file.name)}`;
  }, 400);
  toast('Se descargó el respaldo. Adjúntalo al correo 📎', 4000);
}
async function onImportFile(e) {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  let data;
  try { data = JSON.parse(await file.text()); } catch { return toast('El archivo no es un respaldo válido'); }
  if (data.app !== 'mi-biblioteca' || !Array.isArray(data.items)) return toast('El archivo no es un respaldo de Mi Biblioteca');
  openSheet(`
    <h2>Importar respaldo</h2>
    <p>El respaldo tiene <b>${data.items.length}</b> ítems y <b>${(data.types || []).length}</b> tipos (del ${new Date(data.exportedAt).toLocaleString('es')}).</p>
    <div class="set-list">
      <button class="set-item" id="im-merge"><span class="ico">🔄</span><span class="txt"><b>Sincronizar (recomendado)</b><span>Combina: conserva la versión más reciente de cada ítem</span></span></button>
      <button class="set-item" id="im-replace"><span class="ico">♻️</span><span class="txt"><b>Reemplazar todo</b><span>Borra lo de este teléfono y deja solo el respaldo</span></span></button>
    </div>`, (sh) => {
    $('#im-merge', sh).onclick = async () => { await importData(data, false); };
    $('#im-replace', sh).onclick = async () => { if (confirm('Se borrará todo lo que hay en este teléfono y se reemplazará por el respaldo. ¿Continuar?')) await importData(data, true); };
  });
}
async function importData(data, replace) {
  const deleted = { ...(replace ? {} : S.settings.deleted || {}), ...(data.settings?.deleted || {}) };
  let types, items;
  if (replace) {
    types = data.types?.length ? data.types : defaultTypes();
    items = data.items;
    if (data.settings?.theme) S.settings.theme = data.settings.theme;
    if (data.settings?.allView) S.settings.allView = data.settings.allView;
  } else {
    const tmap = new Map(S.types.map((t) => [t.id, t]));
    (data.types || []).forEach((t) => { const cur = tmap.get(t.id); if (!cur || (t.updatedAt || 0) > (cur.updatedAt || 0)) tmap.set(t.id, t); });
    types = [...tmap.values()];
    const imap = new Map(S.items.map((i) => [i.id, i]));
    data.items.forEach((i) => { const cur = imap.get(i.id); if (!cur || (i.updatedAt || 0) > (cur.updatedAt || 0)) imap.set(i.id, i); });
    items = [...imap.values()];
  }
  items = items.filter((i) => !(deleted[i.id] && deleted[i.id] >= (i.updatedAt || 0)));
  // asegurar que cada ítem tenga un tipo
  items.forEach((i) => { if (!types.find((t) => t.id === i.typeId)) { const t = defaultTypes()[0]; t.id = i.typeId; t.name = 'Importado'; types.push(t); } });
  await DB.clearItems();
  for (const it of items) await DB.putItem(it);
  S.items = items;
  S.types = types;
  S.settings.deleted = deleted;
  await saveTypes();
  await saveSettings();
  applyTheme();
  closeSheet();
  toast(`Listo: ${items.length} ítems en tu biblioteca ✔️`);
  render();
}

/* =========================================================
   Editor de tipos (campos, géneros, temas, orden)
   ========================================================= */
function renderTypeEditor(app, id) {
  const isNew = id === 'new';
  const key = 't:' + id;
  if (!S.draftType || S.draftType._key !== key) {
    if (isNew) {
      const base = clone(defaultTypes()[1]);
      S.draftType = { ...base, id: 'tipo-' + uid(), name: '', icon: '✨', verb: 'ver', genres: [], updatedAt: now(), view: defaultView() };
      S.draftType._isNew = true;
    } else {
      const t = typeById(id);
      if (!t) return replaceRoute('#/settings');
      S.draftType = clone(t);
    }
    S.draftType._key = key;
  }
  const T = S.draftType;
  const ICONS = ['📚', '🎬', '📺', '🎥', '🎌', '📖', '🎧', '🎙️', '🎮', '🎭', '🎵', '📰', '✨', '💫', '🌸', '🍿'];
  app.innerHTML = `
    <header class="topbar">
      <button class="icon-btn back-btn" data-act="type-cancel" aria-label="Volver">←</button>
      <h1 style="font-size:30px">${isNew ? 'Nuevo tipo' : esc(T.icon + ' ' + T.name)}</h1>
      <button class="btn primary" data-act="type-save">Guardar</button>
    </header>

    <div class="panel"><h3>Datos del tipo</h3>
      <div class="field"><label>Nombre</label><input class="input" id="t-name" value="${esc(T.name)}" placeholder="Ej. Anime, Manga, Podcast…"></div>
      <div class="field"><label>Ícono</label>
        <div style="display:flex;gap:8px;align-items:center"><input class="input" id="t-icon" value="${esc(T.icon)}" style="width:70px;text-align:center;font-size:22px" maxlength="4"><span class="hint">o elige uno:</span></div>
        <div class="tags" style="margin-top:6px">${ICONS.map((i) => `<button type="button" class="tag" style="font-size:20px" data-act="t-icon" data-i="${i}">${i}</button>`).join('')}</div></div>
      <div class="field"><label>Acción</label>
        <div class="seg" id="t-verb">${Object.keys(VERBS).map((v) => `<button type="button" data-v="${v}" class="${T.verb === v ? 'on' : ''}">${v[0].toUpperCase() + v.slice(1)} (${VERBS[v].doing})</button>`).join('')}</div></div>
      ${isNew ? `<div class="field"><label>Copiar campos de</label><select class="input" id="t-base">${S.types.map((t) => `<option value="${esc(t.id)}" ${t.id === 'pelicula' ? 'selected' : ''}>${esc(t.icon + ' ' + t.name)}</option>`).join('')}</select></div>` : ''}
    </div>

    <div class="panel"><h3>Campos <span style="text-transform:none;letter-spacing:0">activa, renombra u ordena</span></h3>
      <div id="t-fields">${typeFieldsHTML(T)}</div>
      <button class="btn small" style="margin-top:10px" data-act="t-addfield">＋ Agregar campo</button>
    </div>

    <div class="panel"><h3>Géneros / tramas disponibles</h3>
      <div id="t-genres">${typeGenresHTML(T)}</div>
    </div>

    <div class="panel"><h3>Temas (calificación con íconos)</h3>
      <p class="hint" style="margin:-4px 0 8px">Como en tu ficha: Romántico ❤️, Alegre 😊, Triste 💧, Spicy 🌶️…</p>
      <div id="t-scales">${typeScalesHTML(T)}</div>
    </div>

    <div class="panel"><h3>Orden predeterminado</h3>
      <div class="row">
        <div class="field"><label>Ordenar por</label><select class="input" id="t-sort">${sortOptions(T).map(([v, l]) => `<option value="${esc(v)}" ${T.view.sort === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select></div>
        <div class="field"><label>Dirección</label><select class="input" id="t-dir"><option value="desc" ${T.view.dir === 'desc' ? 'selected' : ''}>Descendente</option><option value="asc" ${T.view.dir === 'asc' ? 'selected' : ''}>Ascendente</option></select></div>
      </div>
      <div class="field"><label>Agrupar por</label><select class="input" id="t-group">${groupOptions(T).map(([v, l]) => `<option value="${esc(v)}" ${T.view.group === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select></div>
    </div>

    ${isNew ? '' : '<button class="btn danger block" style="margin-top:16px" data-act="type-delete">🗑 Eliminar este tipo</button>'}
    <div style="height:20px"></div>`;

  $('#t-name').oninput = (e) => { T.name = e.target.value; };
  $('#t-icon').oninput = (e) => { T.icon = e.target.value; };
  $$('#t-verb button').forEach((b) => b.onclick = () => { T.verb = b.dataset.v; $$('#t-verb button').forEach((x) => x.classList.toggle('on', x === b)); });
  const baseSel = $('#t-base');
  if (baseSel) baseSel.onchange = () => {
    const src = typeById(baseSel.value);
    T.fields = clone(src.fields); T.scales = clone(src.scales); T.genres = clone(src.genres); T.verb = src.verb;
    renderTypeEditor(app, id);
  };
  $('#t-sort').onchange = (e) => { T.view.sort = e.target.value; };
  $('#t-dir').onchange = (e) => { T.view.dir = e.target.value; };
  $('#t-group').onchange = (e) => { T.view.group = e.target.value; };
}
document.addEventListener('input', onTypeInput);
function onTypeInput(e) {
  const t = e.target, T = S.draftType;
  if (!T) return;
  if (t.dataset.flabel != null) T.fields[+t.dataset.flabel].label = t.value;
  if (t.dataset.fon != null) T.fields[+t.dataset.fon].on = t.checked;
  if (t.dataset.fopts != null) T.fields[+t.dataset.fopts].options = t.value.split(',').map((s) => s.trim()).filter(Boolean);
  if (t.dataset.sname != null) T.scales[+t.dataset.sname].name = t.value;
  if (t.dataset.sicon != null) T.scales[+t.dataset.sicon].icon = t.value;
}
function typeFieldsHTML(T) {
  return T.fields.map((f, i) => `
    <div class="field-cfg">
      <div class="move-btns"><button type="button" data-act="f-up" data-i="${i}" aria-label="Subir">▲</button><button type="button" data-act="f-down" data-i="${i}" aria-label="Bajar">▼</button></div>
      <div style="flex:1;display:flex;flex-direction:column;gap:4px">
        <input class="input" data-flabel="${i}" value="${esc(f.label)}">
        ${f.kind === 'select' ? `<input class="input" data-fopts="${i}" value="${esc((f.options || []).join(', '))}" placeholder="Opciones separadas por comas" style="font-size:13px">` : ''}
        <span class="hint">${esc(KINDS[f.kind] || f.kind)}</span>
      </div>
      ${f.custom ? `<button type="button" class="x-btn" data-act="f-del" data-i="${i}" aria-label="Eliminar campo">✕</button>` : ''}
      <label class="switch"><input type="checkbox" data-fon="${i}" ${f.on ? 'checked' : ''}><span></span></label>
    </div>`).join('');
}
function typeGenresHTML(T) {
  return `<div class="tags">${T.genres.map((g, i) => `<span class="tag">${esc(g)} <button type="button" data-act="tg-del" data-i="${i}" style="border:0;background:none;padding:0 0 0 4px;font-weight:900">×</button></span>`).join('') || '<span class="hint">Sin géneros todavía</span>'}</div>
    <div style="display:flex;gap:6px;margin-top:8px"><input class="input" id="tg-new" placeholder="Nuevo género (puedes poner varios separados por coma)"><button type="button" class="btn small" data-act="tg-add">Agregar</button></div>`;
}
function typeScalesHTML(T) {
  return `<div class="list-edit">${T.scales.map((s, i) => `<div class="li"><input class="input" data-sicon="${i}" value="${esc(s.icon)}" style="max-width:64px;text-align:center;font-size:20px"><input class="input" data-sname="${i}" value="${esc(s.name)}"><button type="button" class="x-btn" data-act="ts-del" data-i="${i}">✕</button></div>`).join('')}
    <button type="button" class="btn small" data-act="ts-add">＋ Agregar tema</button></div>`;
}
function openAddFieldSheet() {
  const T = S.draftType;
  const kinds = Object.entries(KINDS).filter(([k]) => !(UNIQUE_KINDS.includes(k) && T.fields.some((f) => f.kind === k)));
  openSheet(`
    <h2>Nuevo campo</h2>
    <div class="field"><label>Nombre del campo</label><input class="input" id="nf-label" placeholder="Ej. Plataforma, Editorial, Idioma, Mood…"></div>
    <div class="field"><label>Tipo de dato</label><select class="input" id="nf-kind">${kinds.map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></div>
    <div class="field" id="nf-opts-wrap" hidden><label>Opciones (separadas por coma)</label><input class="input" id="nf-opts" placeholder="Ej. Español, Inglés, Subtitulado"></div>
    <button class="btn primary block" id="nf-ok">Agregar</button>`, (sh) => {
    const kind = $('#nf-kind', sh);
    kind.onchange = () => { $('#nf-opts-wrap', sh).hidden = kind.value !== 'select'; };
    $('#nf-label', sh).focus();
    $('#nf-ok', sh).onclick = () => {
      const label = $('#nf-label', sh).value.trim();
      if (!label) return toast('Escribe un nombre');
      const f = { id: 'c' + uid(), label, kind: kind.value, on: true, custom: true };
      if (f.kind === 'select') f.options = $('#nf-opts', sh).value.split(',').map((s) => s.trim()).filter(Boolean);
      T.fields.push(f);
      closeSheet();
      $('#t-fields').innerHTML = typeFieldsHTML(T);
    };
  });
}
async function saveDraftType() {
  const T = S.draftType;
  T.name = (T.name || '').trim();
  if (!T.name) return toast('Ponle un nombre al tipo');
  if (!T.icon.trim()) T.icon = '✨';
  T.fields.forEach((f) => { f.label = (f.label || '').trim() || KINDS[f.kind]; });
  T.scales = T.scales.filter((s) => s.name.trim());
  const isNew = T._isNew;
  delete T._key; delete T._isNew;
  T.updatedAt = now();
  const i = S.types.findIndex((t) => t.id === T.id);
  if (i >= 0) S.types[i] = T; else S.types.push(T);
  await saveTypes();
  S.draftType = null;
  toast('Tipo guardado ✔️');
  if (isNew) { S.tab = T.id; replaceRoute('#/'); } else back('#/settings');
}

/* =========================================================
   Acciones (delegación de clics)
   ========================================================= */
const ACT = {
  go: (el) => go(el.dataset.to),
  back: () => back(),
  home: () => replaceRoute('#/'),
  lock: () => lockNow(),
  tab: (el) => { S.tab = el.dataset.tab; render(); },
  open: (el) => go('#/item/' + encodeURIComponent(el.dataset.id)),
  add: () => openAddChooser(),
  'view-opts': () => openViewOptions(),
  'filter-status': async (el) => {
    const type = S.tab === 'all' ? null : typeById(S.tab);
    const view = type ? type.view : S.settings.allView;
    view.status = view.status === el.dataset.status ? 'all' : el.dataset.status;
    if (type) await saveTypes(); else await saveSettings();
    render();
  },

  /* ficha */
  'd-fav': async () => { const it = currentItem(); it.fav = !it.fav; it.updatedAt = now(); await DB.putItem(it); render(); },
  'd-rate': async (el) => { const it = currentItem(); const n = +el.dataset.n; it.rating = it.rating === n ? 0 : n; it.updatedAt = now(); await DB.putItem(it); render(); },
  'd-status': async (el) => {
    const it = currentItem();
    if (el.dataset.s === 'done') await markDone(it, false); else it.status = el.dataset.s;
    if (el.dataset.s === 'progress') { const t = typeById(it.typeId); if (t.fields.some((f) => f.id === 'startDate' && f.on) && !it.values.startDate) it.values.startDate = todayStr(); }
    it.updatedAt = now(); await DB.putItem(it); render();
  },
  'd-ch': (el) => openChapterSheet(el.dataset.f, +el.dataset.i, true),
  'd-dur': (el) => { const it = currentItem(); openProgressSheet(it, typeById(it.typeId).fields.find((f) => f.id === el.dataset.f)); },
  'd-pages': (el) => { const it = currentItem(); openProgressSheet(it, typeById(it.typeId).fields.find((f) => f.id === el.dataset.f)); },
  'd-delete': async () => {
    const it = currentItem();
    if (!confirm(`¿Eliminar "${it.title}"? No se puede deshacer.`)) return;
    await DB.delItem(it.id);
    S.items = S.items.filter((x) => x.id !== it.id);
    S.settings.deleted = { ...(S.settings.deleted || {}), [it.id]: now() };
    await saveSettings();
    toast('Eliminado');
    back('#/');
  },
  'ch-add': (el) => openChapterSheet(el.dataset.f, null, !!el.dataset.detail),
  'ch-bulk': (el) => openBulkChapters(el.dataset.f, !!el.dataset.detail),
  'ch-edit': (el) => openChapterSheet(el.dataset.f, +el.dataset.i, false),

  /* formulario */
  'form-save': () => saveDraft(),
  'form-cancel': () => {
    if (S.dirty && !confirm('¿Salir sin guardar los cambios?')) return;
    S.draft = null; S.dirty = false;
    back();
  },
  'form-cfg': (el, e) => {
    if (S.dirty && !confirm('Si sales ahora perderás lo que no guardaste. ¿Continuar?')) return;
    S.draft = null; S.dirty = false;
    go(el.getAttribute('href'));
  },
  'cover-pick': () => { expectExternal(); $('#coverFile').click(); },
  'cover-url': () => {
    openTextSetting('Enlace de la imagen', S.draft.cover?.startsWith('http') ? S.draft.cover : '', 'https://…', 'url', async (v) => { if (v) { S.draft.cover = v; S.dirty = true; } });
  },
  'cover-del': () => { S.draft.cover = ''; S.dirty = true; render(); },
  rate: (el) => {
    const n = +el.dataset.n;
    S.draft.rating = S.draft.rating === n ? 0 : n;
    S.dirty = true;
    $$('#rate-input button').forEach((b) => b.classList.toggle('on', +b.dataset.n <= S.draft.rating));
  },
  seg: (el) => {
    const path = el.dataset.path;
    const cur = getPath(S.draft, path);
    const val = cur === el.dataset.val && !el.dataset.req ? '' : el.dataset.val;
    setPath(S.draft, path, val);
    S.dirty = true;
    $$('button', el.parentElement).forEach((b) => b.classList.toggle('on', b.dataset.val === val));
  },
  'set-today': (el) => {
    setPath(S.draft, el.dataset.path, todayStr());
    S.dirty = true;
    const inp = el.parentElement.querySelector('input');
    if (inp) inp.value = todayStr();
  },
  genre: (el) => {
    const f = el.dataset.f, g = el.dataset.g;
    const arr = Array.isArray(S.draft.values[f]) ? S.draft.values[f] : (S.draft.values[f] = []);
    const i = arr.indexOf(g);
    if (i >= 0) arr.splice(i, 1); else arr.push(g);
    S.dirty = true;
    el.classList.toggle('on', i < 0);
  },
  'genre-add': (el) => {
    const f = el.dataset.f;
    const inp = $('#gn-' + f);
    const names = inp.value.split(',').map((s) => s.trim()).filter(Boolean);
    if (!names.length) return;
    const arr = Array.isArray(S.draft.values[f]) ? S.draft.values[f] : (S.draft.values[f] = []);
    names.forEach((g) => { if (!arr.includes(g)) arr.push(g); });
    S.dirty = true;
    rerenderFx(f);
  },
  'cast-add': (el) => {
    const f = el.dataset.f;
    (S.draft.values[f] = Array.isArray(S.draft.values[f]) ? S.draft.values[f] : []).push({ name: '', role: '' });
    S.dirty = true; rerenderFx(f);
    const ins = $$(`[data-cast="${f}"][data-k=name]`); ins[ins.length - 1]?.focus();
  },
  'cast-del': (el) => { S.draft.values[el.dataset.f].splice(+el.dataset.i, 1); S.dirty = true; rerenderFx(el.dataset.f); },
  'dl-add': (el) => {
    const f = el.dataset.f;
    (S.draft.values[f] = Array.isArray(S.draft.values[f]) ? S.draft.values[f] : []).push(todayStr());
    S.dirty = true; rerenderFx(f);
  },
  'dl-del': (el) => { S.draft.values[el.dataset.f].splice(+el.dataset.i, 1); S.dirty = true; rerenderFx(el.dataset.f); },
  scale: (el) => {
    const f = el.dataset.f, name = el.dataset.name, n = +el.dataset.n;
    const v = (S.draft.values[f] = S.draft.values[f] && typeof S.draft.values[f] === 'object' ? S.draft.values[f] : {});
    v[name] = v[name] === n ? 0 : n;
    S.dirty = true;
    $$(`[data-act=scale][data-f="${f}"]`).forEach((b) => { if (b.dataset.name === name) b.classList.toggle('on', +b.dataset.n <= v[name]); });
  },

  /* ajustes */
  theme: async (el) => { S.settings.theme = el.dataset.t; applyTheme(); await saveSettings(); render(); },
  'set-idle': () => pickOption('Bloquear por inactividad', IDLE_OPTS, S.settings.lockIdleSec, async (v) => { S.settings.lockIdleSec = v; await saveSettings(); }),
  'set-away': () => pickOption('Bloquear al salir de la app', AWAY_OPTS, S.settings.lockAwaySec, async (v) => { S.settings.lockAwaySec = v; await saveSettings(); }),
  'set-pass': () => openPasswordSheet(),
  'set-bio': async () => {
    if (S.settings.bio) {
      if (!confirm('¿Desactivar el desbloqueo con huella? Seguirás entrando con tu contraseña.')) return;
      S.settings.bio = null; await saveSettings(); render(); return;
    }
    if (!(await Bio.available())) return toast(NATIVE ? 'Configura una huella o bloqueo de pantalla en tu teléfono primero' : 'Este navegador no permite usar la huella. Usa la APK o Chrome.', 4000);
    await enableBio();
  },
  'bio-unlock': () => tryBioUnlock(false),
  'set-schedule': () => openBackupSchedule(),
  snapshots: () => openSnapshots(),
  'set-name': () => openTextSetting('Tu nombre', S.settings.userName, 'Nombre', 'text', async (v) => { S.settings.userName = v; await saveSettings(); }),
  'set-email': () => openTextSetting('Correo para respaldos', S.settings.backupEmail, 'tucorreo@ejemplo.com', 'email', async (v) => { S.settings.backupEmail = v; await saveSettings(); }),
  'backup-email': () => backupByEmail(),
  'backup-download': async () => {
    if (NATIVE) {
      try { await nativeShareFile(backupFile(), 'Guardar respaldo', 'Elige "Guardar en Drive" o "Archivos"'); await markBackedUp(); render(); }
      catch (e) { if (!/cancel/i.test(e?.message || '')) toast('No se pudo guardar el respaldo'); }
      return;
    }
    downloadFile(backupFile()); await markBackedUp(); toast('Respaldo descargado 💾'); render();
  },
  import: () => { expectExternal(); $('#importFile').click(); },
  install: async () => { if (!S.installEvt) return; S.installEvt.prompt(); await S.installEvt.userChoice; S.installEvt = null; render(); },
  'install-help': () => openSheet(`
    <h2>Instalar en el teléfono</h2>
    <div class="panel" style="margin-top:0"><h3>🤖 Android (Chrome)</h3><p>Abre la app en Chrome → menú <b>⋮</b> → <b>Instalar app</b> o <b>Agregar a pantalla principal</b>.</p></div>
    <div class="panel"><h3>🍎 iPhone (Safari)</h3><p>Abre la app en Safari → botón <b>Compartir</b> ⬆️ → <b>Agregar a inicio</b>.</p></div>
    <p class="small-note">Una vez instalada se abre como una app normal, funciona sin internet y tus datos quedan guardados en el teléfono.</p>`),
  wipe: async () => {
    const r = prompt('Esto borrará TODOS tus datos y tu contraseña de este teléfono. Escribe BORRAR para confirmar.');
    if (r !== 'BORRAR') return;
    await DB.clearAll();
    location.replace(location.pathname);
  },
  forgot: async () => {
    openSheet(`
      <h2>¿Olvidaste tu contraseña?</h2>
      <p>Por seguridad la contraseña no se puede recuperar. Puedes borrar los datos de este teléfono y empezar de nuevo; si tienes un respaldo (por ejemplo en tu correo) podrás restaurarlo después.</p>
      <button class="btn danger block" id="fg-ok" style="margin-top:12px">Borrar datos y crear nuevo acceso</button>`, (sh) => {
      $('#fg-ok', sh).onclick = async () => {
        const r = prompt('Escribe BORRAR para confirmar.');
        if (r !== 'BORRAR') return;
        await DB.clearAll();
        location.replace(location.pathname);
      };
    });
  },
  'restore-first': () => {
    toast('Primero crea tu acceso; luego ve a Ajustes → Importar / sincronizar.', 4500);
  },

  /* editor de tipos */
  'type-save': () => saveDraftType(),
  'type-cancel': () => { S.draftType = null; back('#/settings'); },
  'type-delete': async () => {
    const T = S.draftType;
    const n = S.items.filter((i) => i.typeId === T.id).length;
    if (!confirm(n ? `Este tipo tiene ${n} ítems. Se eliminarán también. ¿Continuar?` : '¿Eliminar este tipo?')) return;
    for (const it of S.items.filter((i) => i.typeId === T.id)) { await DB.delItem(it.id); S.settings.deleted[it.id] = now(); }
    S.items = S.items.filter((i) => i.typeId !== T.id);
    S.types = S.types.filter((t) => t.id !== T.id);
    await saveTypes(); await saveSettings();
    S.draftType = null;
    if (S.tab === T.id) S.tab = 'all';
    toast('Tipo eliminado');
    back('#/settings');
  },
  't-icon': (el) => { S.draftType.icon = el.dataset.i; $('#t-icon').value = el.dataset.i; },
  't-addfield': () => openAddFieldSheet(),
  'f-up': (el) => { const i = +el.dataset.i, F = S.draftType.fields; if (i > 0) { [F[i - 1], F[i]] = [F[i], F[i - 1]]; $('#t-fields').innerHTML = typeFieldsHTML(S.draftType); } },
  'f-down': (el) => { const i = +el.dataset.i, F = S.draftType.fields; if (i < F.length - 1) { [F[i + 1], F[i]] = [F[i], F[i + 1]]; $('#t-fields').innerHTML = typeFieldsHTML(S.draftType); } },
  'f-del': (el) => { if (!confirm('¿Eliminar este campo? Los datos guardados en él dejarán de mostrarse.')) return; S.draftType.fields.splice(+el.dataset.i, 1); $('#t-fields').innerHTML = typeFieldsHTML(S.draftType); },
  'tg-add': () => {
    const T = S.draftType;
    $('#tg-new').value.split(',').map((s) => s.trim()).filter(Boolean).forEach((g) => { if (!T.genres.includes(g)) T.genres.push(g); });
    $('#t-genres').innerHTML = typeGenresHTML(T);
  },
  'tg-del': (el) => { S.draftType.genres.splice(+el.dataset.i, 1); $('#t-genres').innerHTML = typeGenresHTML(S.draftType); },
  'ts-add': () => { S.draftType.scales.push({ name: '', icon: '⭐' }); $('#t-scales').innerHTML = typeScalesHTML(S.draftType); },
  'ts-del': (el) => { S.draftType.scales.splice(+el.dataset.i, 1); $('#t-scales').innerHTML = typeScalesHTML(S.draftType); },
};

document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-act]');
  if (!el) return;
  const fn = ACT[el.dataset.act];
  if (!fn) return;
  e.preventDefault();
  fn(el, e);
});
// Enter en campos de agregar género
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter') return;
  const t = e.target;
  if (t.id?.startsWith('gn-')) { e.preventDefault(); ACT['genre-add']({ dataset: { f: t.id.slice(3) } }); }
  if (t.id === 'tg-new') { e.preventDefault(); ACT['tg-add'](); }
});

window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); S.installEvt = e; });

/* =========================================================
   Arranque
   ========================================================= */
async function init() {
  try {
    await DB.open();
  } catch (e) {
    document.body.innerHTML = '<p style="padding:20px">No se pudo abrir el almacenamiento del navegador. Si estás en modo incógnito, abre la app en una ventana normal.</p>';
    return;
  }
  S.settings = { ...defaultSettings(), ...((await DB.get('settings')) || {}) };
  S.settings.backup = { ...defaultBackupCfg(), ...(S.settings.backup || {}) };
  S.types = (await DB.get('types')) || defaultTypes();
  S.types.forEach((t) => { t.view = { ...defaultView(), ...(t.view || {}) }; t.genres = t.genres || []; t.scales = t.scales || []; });
  if (!(await DB.get('types'))) await saveTypes();
  S.items = (await DB.allItems()) || [];
  applyTheme();
  if (navigator.storage?.persist) navigator.storage.persist().catch(() => {});
  nav.stack = [location.hash || '#/'];
  showLock();
  if (S.settings.backup.enabled) scheduleBackupNotifications();
  if (!NATIVE && 'serviceWorker' in navigator && (location.protocol === 'https:' || ['localhost', '127.0.0.1'].includes(location.hostname))) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
}
init();
