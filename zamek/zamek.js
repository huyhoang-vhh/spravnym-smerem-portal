// Přihlášení do zaheslované verze portálu.
// Heslo se nikam neposílá: v prohlížeči se z něj spočítá klíč (PBKDF2), kterým se dešifrují soubory portálu (AES-GCM).
// Klíč se uloží v tomto prohlížeči (IndexedDB, nejde z něj vyčíst) a soubory pak rozbaluje sw.js.
const DB = 'zamek-portalu';
const PAMATOVAT_DNI = 30;
const BEZ_PAMATOVANI_HODIN = 12;

const el = (id) => document.getElementById(id);
const formular = el('formular');
const chyba = el('chyba');
const pod = el('pod');
const tlacitko = el('otevrit');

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
const ulozKlic = (zaznam) => sKlicem('readwrite', (s) => s.put(zaznam, 'k'));
const smazKlic = () => sKlicem('readwrite', (s) => s.delete('k'));
const nactiKlic = async (id) => {
  const z = await sKlicem('readonly', (s) => s.get('k'));
  return z && z.id === id && z.plati > Date.now() ? z : null;
};

const zB64 = (t) => Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
const utf8 = (t) => new TextEncoder().encode(t);

async function odvodKlic(heslo, cfg) {
  const zaklad = await crypto.subtle.importKey('raw', utf8(heslo.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: zB64(cfg.sul), iterations: cfg.iteraci, hash: 'SHA-256' }, zaklad, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function klicSedi(klic, cfg) {
  const d = zB64(cfg.kontrola);
  try {
    await crypto.subtle.decrypt({ name: 'AES-GCM', iv: d.slice(0, 12), additionalData: utf8('kontrola') }, klic, d.slice(12));
    return true;
  } catch {
    return false;
  }
}

/** Klíč je uložený: počká, až stránku převezme sw.js, a načte ji znovu – tentokrát už portál. */
async function otevri() {
  formular.hidden = true;
  pod.textContent = 'Otevírám portál…';
  // pojistka proti zacyklení: nejvýš 3 pokusy za 20 sekund
  const ted = Date.now();
  const pokusy = JSON.parse(sessionStorage.getItem('zamek-pokusy') ?? '[]').filter((t) => ted - t < 20000);
  if (pokusy.length >= 3) {
    sessionStorage.removeItem('zamek-pokusy');
    await smazKlic();
    pod.textContent = 'Portál se nepodařilo otevřít. Zavřete tuto záložku, otevřete stránku znovu a zadejte heslo.';
    return;
  }
  sessionStorage.setItem('zamek-pokusy', JSON.stringify([...pokusy, ted]));
  await navigator.serviceWorker.ready;
  if (!navigator.serviceWorker.controller) {
    await Promise.race([new Promise((r) => navigator.serviceWorker.addEventListener('controllerchange', r, { once: true })), new Promise((r) => setTimeout(r, 4000))]);
  }
  location.reload();
}

async function start() {
  if (!('serviceWorker' in navigator) || !window.crypto?.subtle || !window.indexedDB) {
    pod.textContent = 'V tomto okně prohlížeče portál otevřít nejde. Použijte běžné (ne anonymní) okno v aktuálním Chromu, Edgi, Safari nebo Firefoxu.';
    return;
  }
  const cfg = await (await fetch('./zamek/zamek.json', { cache: 'no-store' })).json();
  await navigator.serviceWorker.register('./sw.js');

  const adresa = new URL(location.href);
  if (adresa.searchParams.has('zamknout')) {
    await smazKlic();
    sessionStorage.removeItem('zamek-pokusy');
    adresa.searchParams.delete('zamknout');
    history.replaceState(null, '', adresa.pathname + adresa.search + adresa.hash);
    pod.textContent = 'Portál je zamčený. Pro otevření zadejte heslo.';
  } else if (await nactiKlic(cfg.id)) {
    await otevri();
    return;
  }

  formular.hidden = false;
  el('heslo').focus();
  // „Zobrazit“ ukáže napsané heslo, „Skrýt“ ho zase schová; kurzor zůstane v poli
  const ukazat = el('ukazat');
  ukazat.addEventListener('click', () => {
    const pole = el('heslo');
    const videt = pole.type === 'password';
    pole.type = videt ? 'text' : 'password';
    ukazat.textContent = videt ? 'Skrýt' : 'Zobrazit';
    ukazat.setAttribute('aria-label', videt ? 'Skrýt heslo' : 'Zobrazit heslo');
    pole.focus();
  });
  formular.addEventListener('submit', async (e) => {
    e.preventDefault();
    chyba.textContent = '';
    tlacitko.disabled = true;
    try {
      const klic = await odvodKlic(el('heslo').value, cfg);
      if (!(await klicSedi(klic, cfg))) {
        chyba.textContent = 'Heslo nesedí. Zkuste to znovu.';
        el('heslo').select();
        return;
      }
      const hodin = el('pamatovat').checked ? PAMATOVAT_DNI * 24 : BEZ_PAMATOVANI_HODIN;
      await ulozKlic({ id: cfg.id, klic, plati: Date.now() + hodin * 3600 * 1000 });
      sessionStorage.removeItem('zamek-pokusy');
      await otevri();
    } catch (err) {
      chyba.textContent = 'Přihlášení se nepovedlo. Zkuste stránku načíst znovu.';
      console.error(err);
    } finally {
      tlacitko.disabled = false;
    }
  });
}
start().catch((err) => {
  pod.textContent = 'Stránku se nepodařilo načíst. Zkuste to znovu.';
  console.error(err);
});
