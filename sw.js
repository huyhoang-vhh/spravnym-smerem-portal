// Zaheslovaná verze portálu: tento skript běží v prohlížeči na pozadí a rozbaluje zašifrované soubory.
// Soubory portálu leží na serveru jen zašifrované (složka s/). Klíč vznikne po zadání hesla na přihlašovací
// stránce a je uložený v IndexedDB tohoto prohlížeče. Bez klíče se vrací jen přihlašovací stránka.
const DB = 'zamek-portalu';
const KOREN = new URL(self.registration.scope).pathname; // složka, ve které portál leží
const TYPY = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', json: 'application/json; charset=utf-8', png: 'image/png', jpg: 'image/jpeg', svg: 'image/svg+xml', pdf: 'application/pdf', woff: 'font/woff', woff2: 'font/woff2', ico: 'image/x-icon', txt: 'text/plain; charset=utf-8' };

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

const db = () =>
  new Promise((ok, ne) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore('klic');
    r.onsuccess = () => ok(r.result);
    r.onerror = () => ne(r.error);
  });
const sKlicem = async (rezim, f) => {
  const d = await db();
  return new Promise((ok, ne) => {
    const t = d.transaction('klic', rezim);
    const r = f(t.objectStore('klic'));
    t.oncomplete = () => ok(r?.result);
    t.onerror = () => ne(t.error);
  });
};

let cfg = null;
let pamet = null;
const nastaveni = async (znovu) => {
  if (!cfg || znovu) cfg = await (await fetch(KOREN + 'zamek/zamek.json', { cache: 'no-store' })).json();
  return cfg;
};
/** Platný klíč pro tuto verzi portálu, nebo null (nikdo se nepřihlásil, přihlášení vypršelo, nahrála se nová verze). */
const klic = async (c) => {
  // Klíč se pár vteřin drží v paměti: stránka žádá desítky souborů naráz a čtení z IndexedDB u každého zdržuje.
  // Po dvou vteřinách se ověří znovu, takže zamknutí nebo vypršení přihlášení platí skoro hned.
  if (pamet && pamet.id === c.id && pamet.do > Date.now() && pamet.plati > Date.now()) return pamet.klic;
  const z = await sKlicem('readonly', (s) => s.get('k')).catch(() => null);
  pamet = z && z.id === c.id && z.plati > Date.now() ? { id: z.id, plati: z.plati, klic: z.klic, do: Date.now() + 2000 } : null;
  return pamet ? pamet.klic : null;
};
const utf8 = (t) => new TextEncoder().encode(t);
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
/** Jméno zašifrovaného souboru: otisk cesty, aby z názvů nešlo nic vyčíst. */
const jmeno = async (c, cesta) => hex(await crypto.subtle.digest('SHA-256', utf8(`${c.id}\n${cesta}`))).slice(0, 40);

async function rozbal(c, k, cesta) {
  // Zašifrovaný soubor má při každém sestavení jiné jméno, proto se smí brát z mezipaměti prohlížeče bez dotazu na server.
  // V mezipaměti leží jen zašifrovaný; rozbalený obsah se neukládá nikam (no-store níže).
  const r = await fetch(`${KOREN}s/${await jmeno(c, cesta)}.bin`, { cache: 'force-cache' });
  if (!r.ok) return new Response('Soubor nenalezen.', { status: 404, headers: { 'content-type': TYPY.txt } });
  const d = new Uint8Array(await r.arrayBuffer());
  const obsah = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: d.slice(0, 12), additionalData: utf8(cesta) }, k, d.slice(12));
  const pripona = cesta.split('.').pop().toLowerCase();
  return new Response(obsah, { headers: { 'content-type': TYPY[pripona] ?? 'application/octet-stream', 'cache-control': 'no-store' } });
}
const prihlaseni = () => fetch(KOREN + 'index.html', { cache: 'no-store' });

async function odpovez(cesta, adresa) {
  const stranka = cesta === '' || cesta === 'index.html';
  try {
    const c = await nastaveni(stranka);
    if (stranka && adresa.searchParams.has('zamknout')) {
      pamet = null;
      await sKlicem('readwrite', (s) => s.delete('k'));
      return prihlaseni();
    }
    const k = await klic(c);
    if (!k) return stranka ? prihlaseni() : new Response('Portál je zamčený.', { status: 401, headers: { 'content-type': TYPY.txt } });
    return await rozbal(c, k, stranka ? 'index.html' : cesta);
  } catch {
    // klíč k této verzi nesedí nebo je soubor poškozený
    return stranka ? prihlaseni() : new Response('Soubor nejde otevřít.', { status: 403, headers: { 'content-type': TYPY.txt } });
  }
}

self.addEventListener('fetch', (e) => {
  const adresa = new URL(e.request.url);
  if (e.request.method !== 'GET' || adresa.origin !== self.location.origin || !adresa.pathname.startsWith(KOREN)) return;
  let cesta;
  try {
    cesta = decodeURIComponent(adresa.pathname.slice(KOREN.length));
  } catch {
    return;
  }
  // přihlašovací stránka, tento skript a zašifrované soubory jdou ze serveru tak, jak jsou
  if (cesta === 'sw.js' || cesta.startsWith('zamek/') || cesta.startsWith('s/')) return;
  e.respondWith(odpovez(cesta, adresa));
});
