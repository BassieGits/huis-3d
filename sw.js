// Levert alles onder huis/ door het versleutelde bestand op te halen en in de browser te ontsleutelen.
// Gedeeld door de wachtwoordpagina en de service worker. __ZOUT__ en __RONDES__ worden ingevuld door scripts/deel.mjs.
const ZOUT = 'fd590d47e3a1e56fe3f9991a89aa820f', RONDES = 600000;
const te = new TextEncoder(), sub = crypto.subtle;
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');

const maak = async (bits) => ({
  bits,
  aes: await sub.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['decrypt']),
  naam: await sub.importKey('raw', bits.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
});

async function afleiden(woord) {
  const basis = await sub.importKey('raw', te.encode(woord), 'PBKDF2', false, ['deriveBits']);
  const zout = Uint8Array.from(ZOUT.match(/../g), (h) => parseInt(h, 16));
  const bits = new Uint8Array(await sub.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: zout, iterations: RONDES }, basis, 512));
  return maak(bits);
}

// na een update moeten deze bij elkaar passen: altijd navragen of er een nieuwere is, niet uit de browsercache
const VERS = /\.html$|^data\/|shell\.glb$|lightmap\w*\.webp$/;

async function ontsleutel(s, pad, basis) {
  const id = hex(await sub.sign('HMAC', s.naam, te.encode('naam\0' + pad))).slice(0, 40);
  let r;
  try { r = await fetch(`${basis}d/${id.slice(0, 2)}/${id.slice(2)}`, { cache: VERS.test(pad) ? 'no-cache' : 'default' }); } catch (e) { throw Object.assign(new Error('netwerk'), { netwerk: true }); }
  if (r.status === 404) throw Object.assign(new Error('bestaat niet'), { weg: true });
  if (!r.ok) throw Object.assign(new Error('status ' + r.status), { netwerk: true });
  let b;
  try { b = new Uint8Array(await r.arrayBuffer()); } catch (e) { throw Object.assign(new Error('afgebroken'), { netwerk: true }); }
  const p = new Uint8Array(await sub.decrypt({ name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: te.encode(pad) }, s.aes, b.subarray(12)));
  const inhoud = p.subarray(1);
  return p[0] ? new Uint8Array(await new Response(new Blob([inhoud]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()) : inhoud;
}

// De afgeleide sleutel (niet het wachtwoord) blijft in deze browser bewaard, als gewone bytes: een CryptoKey-object
// komt op de iPhone leeg terug in de service worker, en dan blijven wachtwoordpagina en model elkaar doorsturen.
const db = () => new Promise((ja, nee) => {
  const q = indexedDB.open('model-sleutel', 1);
  q.onupgradeneeded = () => q.result.createObjectStore('s');
  q.onsuccess = () => ja(q.result); q.onerror = () => nee(q.error);
});
const doe = async (soort, f) => {
  const d = await db();
  try {
    return await new Promise((ja, nee) => { const t = d.transaction('s', soort), q = f(t.objectStore('s')); t.oncomplete = () => ja(q.result); t.onerror = t.onabort = () => nee(t.error); });
  } finally { d.close(); }
};
const plek = new URL('./', self.location.href).pathname;       // elk gedeeld model zijn eigen sleutel
const bewaar = (s) => doe('readwrite', (o) => o.put(s.bits, plek));
const lees = async () => {
  const v = await doe('readonly', (o) => o.get(plek));
  return v?.length === 64 ? maak(new Uint8Array(v)) : v?.aes && v?.naam ? v : null;       // het laatste: bewaard door een eerdere versie
};
const wis = () => doe('readwrite', (o) => o.delete(plek));

const BASIS = new URL('./', self.location.href).href, HUIS = BASIS + 'huis/';
const SOORT = { html: 'text/html; charset=utf-8', js: 'text/javascript', css: 'text/css', json: 'application/json', md: 'text/plain; charset=utf-8', webp: 'image/webp', jpg: 'image/jpeg', png: 'image/png', woff2: 'font/woff2', glb: 'model/gltf-binary' };
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
let sleutel = null;
/** Een bestand dat niet aankomt (haperende verbinding, net gepubliceerd) nog drie keer proberen */
const haal = async (pad) => {
  for (let i = 0; ; i++) {
    try { return await ontsleutel(sleutel, pad, BASIS); } catch (f) {
      if (i === 3 || !(f.netwerk || f.weg) || (f.weg && pad === 'index.html')) throw f;
      await new Promise((k) => setTimeout(k, 400 * 3 ** i));
    }
  }
};
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (!(u.origin + u.pathname).startsWith(HUIS) || e.request.method !== 'GET') return;
  e.respondWith((async () => {
    const start = e.request.mode === 'navigate', pad = decodeURIComponent((u.origin + u.pathname).slice(HUIS.length)) || 'index.html';
    const terug = () => (start ? Response.redirect(BASIS + u.search, 302) : new Response('', { status: 403 }));
    if (start || !sleutel) sleutel = await lees().catch(() => null);
    if (!sleutel) return terug();
    try {
      return new Response(await haal(pad), { headers: { 'content-type': SOORT[pad.split('.').pop()] || 'application/octet-stream', 'cache-control': 'no-store' } });
    } catch (f) {
      if (start && pad === 'index.html' && !f.netwerk) return terug();      // wachtwoord is intussen veranderd
      return new Response('', { status: f.weg ? 404 : 502 });
    }
  })());
});
