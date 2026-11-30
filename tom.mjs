// TalesOfManiac (talesofmaniac.pl): odczyt listy projektów spolszczeń.
// Strona nie ma API: lista gier siedzi w skryptach (dane.js + moduły aktualizacji typu „zestiria-v15.js”, które nadpisują
// wersję, status i link). Dlatego wczytujemy te same skrypty co przeglądarka, w odciętej piaskownicy (node:vm, bez require,
// process i dostępu do plików), i bierzemy gotowy stan window.SITE_DATA.games. Pomijamy skrypty bez danych gier
// (poradniki, ankiety, czat, zgłoszenia, ceny) i app.js (rysowanie strony).
// Krok w szukaj.yml uruchamia ten plik osobno, bez sekretów w zmiennych środowiska i z ograniczonym dostępem do plików
// (node --permission: wolno czytać tylko ten plik i zapisać tylko tom-dane.json).
// Wynik: tom-dane.json → { pobrano, gry: [{ id, tytul, platforma, status, postep, wersja, data, pobierz }] } albo { blad }.
import fs from "node:fs";
import vm from "node:vm";

const ADRES = process.env.TOM_ADRES || "https://talesofmaniac.pl/";
const WYJSCIE = process.env.TOM_PLIK || "tom-dane.json";
const UA = "SpolszczeniaBot/1.0 (+https://grypopolsku.pl)";
const POMIJAJ = /(^|\/)(app|chat|ankiet[^/]*|zgloszenia|ceny|poradniki[^/]*)\.js(\?|$)/i;

const spij = ms => new Promise(r => setTimeout(r, ms));
async function pobierz(url) {
  const r = await fetch(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
  if (!r.ok) throw new Error(`HTTP ${r.status} (${url})`);
  return r.text();
}

export async function odczytajTom(adres = ADRES) {
  const html = await pobierz(adres);
  const baza = new URL(adres);
  // 29.11: strona zmieniła układ (zniknął dane.js) – bierzemy KAŻDY skrypt z tej samej domeny (cudzysłów ", ' albo bez, także type="module"
  // i <link rel="modulepreload">) oraz skrypty wpisane wprost w stronę; dane gier szukamy potem w window, nie po nazwie pliku.
  const adresy = [...html.matchAll(/<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi),
    ...html.matchAll(/<link\b[^>]*\brel\s*=\s*["']?modulepreload["']?[^>]*\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi)]
    .map(m => (m[1] || m[2] || m[3] || "").replace(/&amp;/g, "&")).filter(Boolean);
  const wszystkie = [...new Set(adresy)].map(a => { try { return new URL(a, adres); } catch { return null; } }).filter(Boolean);
  const skrypty = wszystkie.filter(u => u.origin === baza.origin && !POMIJAJ.test(u.pathname));
  const wbudowane = [...html.matchAll(/<script\b(?![^>]*\bsrc\s*=)([^>]*)>([\s\S]*?)<\/script>/gi)]
    .filter(m => !/type\s*=\s*["']?(?!text\/javascript|module|application\/javascript)[^"'\s>]+/i.test(m[1]) || /application\/json/i.test(m[1]))
    .map(m => ({ json: /application\/(ld\+)?json/i.test(m[1]), kod: m[2] })).filter(x => x.kod.trim());
  const doWczytania = [];
  const opis = () => `wczytane pliki: ${doWczytania.map(u => u.pathname).join(", ") || "brak"}; skrypty na stronie: ${wszystkie.map(u => u.origin === baza.origin ? u.pathname : u.host + u.pathname).slice(0, 20).join(", ") || "brak"}`
    + `; skrypty wbudowane: ${wbudowane.length}` + (wbudowane.length ? ` (początki: ${wbudowane.map(w => JSON.stringify(w.kod.trim().replace(/\s+/g, " ").slice(0, 160))).join(" | ")})` : "");
  if (!skrypty.length && !wbudowane.length) throw new Error(`na stronie nie ma skryptów z danymi (zmienił się układ strony?) – ${opis()}`);
  // atrapa przeglądarki: tyle, ile potrzebują skrypty danych; nic z Node nie trafia do środka
  const atrapa = { addEventListener() {}, removeEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; },
    getElementById() { return null; }, createElement() { return { style: {}, dataset: {}, setAttribute() {}, appendChild() {}, classList: { add() {}, remove() {} } }; },
    documentElement: { dataset: {}, style: {} }, body: null, head: null, readyState: "loading" };
  const okno = { document: atrapa, addEventListener() {}, removeEventListener() {}, setTimeout() { return 0; }, clearTimeout() {},
    setInterval() { return 0; }, clearInterval() {}, requestAnimationFrame() { return 0; },
    localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} }, sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
    location: { href: adres, hash: "", search: "", pathname: "/", origin: new URL(adres).origin }, navigator: { userAgent: UA, language: "pl" },
    console: { log() {}, warn() {}, error() {}, info() {} } };
  const ctx = vm.createContext(okno, { codeGeneration: { strings: false, wasm: false } });
  vm.runInContext("var window = this, self = this, globalThis = this, global = this;", ctx);
  const bledy = [];
  // moduły ES (import/export) nie działają w vm jako zwykły skrypt: usuwamy same słowa „export”, a linie „import …” pomijamy
  const jakSkrypt = kod => /^\s*(import|export)\b/m.test(kod)
    ? kod.replace(/^\s*import\b[^;\n]*;?\s*$/gm, "").replace(/^(\s*)export\s+default\s+/gm, "$1var __domyslny = ").replace(/^(\s*)export\s+(?=(const|let|var|function|class|async)\b)/gm, "$1")
        .replace(/^\s*export\s*\{[^}]*\};?\s*$/gm, "")
    : kod;
  const uruchom = (kod, nazwa) => {
    try { vm.runInContext(jakSkrypt(kod), ctx, { filename: nazwa, timeout: 10000 }); }
    catch (e) { bledy.push(`${nazwa}: ${String(e && e.message || e).slice(0, 120)}`); }
  };
  wbudowane.forEach((w, i) => {
    if (!w.json) return uruchom(w.kod, `(wbudowany ${i + 1})`);
    try { ctx[`__json${i}`] = vm.runInContext("JSON.parse(" + JSON.stringify(w.kod) + ")", ctx, { timeout: 2000 }); } catch { /* to nie JSON z danymi */ }
  });
  // 29.11: strona ładuje pliki dopiero skryptem (createElement('script') / fetch) – adresy .js i .json wyciągamy z tekstu skryptów
  doWczytania.push(...skrypty);
  const znane = new Set(doWczytania.map(u => u.href));
  const wyciagnij = kod => {
    for (const m of String(kod).matchAll(/["'`]((?:\.{0,2}\/)?[\w\-./]+\.(?:js|json))(?:\?[^"'`]*)?["'`]/gi)) {
      let u; try { u = new URL(m[1], adres); } catch { continue; }
      if (u.origin !== baza.origin || POMIJAJ.test(u.pathname) || znane.has(u.href) || znane.size > 40) continue;
      znane.add(u.href); doWczytania.push(u);
    }
  };
  wbudowane.forEach(w => { if (!w.json) wyciagnij(w.kod); });
  let nrJson = 0;
  for (let i = 0; i < doWczytania.length; i++) {
    const u = doWczytania[i];
    await spij(1000);
    let kod; try { kod = await pobierz(u.href); } catch (e) { bledy.push(`${u.pathname}: ${String(e.message || e).slice(0, 80)}`); continue; }
    if (/\.json$/i.test(u.pathname)) {
      try { ctx[`__plik${nrJson++}`] = vm.runInContext("JSON.parse(" + JSON.stringify(kod) + ")", ctx, { timeout: 2000 }); } catch { bledy.push(`${u.pathname}: to nie JSON`); }
      continue;
    }
    uruchom(kod, u.pathname);
    wyciagnij(kod);
  }
  // dane gier: window.SITE_DATA.games, a gdy ich nie ma – pierwsza tablica w window (albo o jeden poziom niżej) z obiektami {title, status}
  const gry = vm.runInContext(`(function(){
    var jestLista = function(a){ return Array.isArray(a) && a.length > 2 && a.filter(function(g){ return g && typeof g === "object" && g.title && g.status; }).length > 2; };
    var lista = (window.SITE_DATA || {}).games;
    if (!jestLista(lista)) { lista = null;
      var klucze = Object.keys(window);
      for (var i = 0; i < klucze.length && !lista; i++) { var v; try { v = window[klucze[i]]; } catch (e) { continue; }
        if (jestLista(v)) { lista = v; break; }
        if (v && typeof v === "object" && !Array.isArray(v)) { var k2 = Object.keys(v); for (var j = 0; j < k2.length; j++) { var w; try { w = v[k2[j]]; } catch (e) { continue; } if (jestLista(w)) { lista = w; break; } } }
      }
    }
    return JSON.stringify((lista || []).map(function(g){ return {id:g.id||g.slug,tytul:g.title,platforma:g.platform,status:g.status,postep:g.progress,wersja:g.version,data:g.updated,pobierz:g.downloadUrl}; }));
  })()`, ctx, { timeout: 5000 });
  const lista = JSON.parse(gry).map(g => ({
    id: String(g.id || ""), tytul: String(g.tytul || "").trim(), platforma: String(g.platforma || ""), status: String(g.status || ""),
    postep: typeof g.postep === "number" ? g.postep : null, wersja: String(g.wersja || "").trim(), data: /^\d{4}-\d{2}-\d{2}/.test(g.data || "") ? g.data.slice(0, 10) : "",
    pobierz: /^https?:\/\//.test(g.pobierz || "") ? g.pobierz : "" })).filter(g => g.id && g.tytul);
  if (lista.length < 3) throw new Error(`odczytano tylko ${lista.length} gier${bledy.length ? " (błędy skryptów: " + bledy.join("; ") + ")" : ""} – ${opis()}`);
  return { gry: lista, bledySkryptow: bledy };
}

if (process.argv[1] && process.argv[1].endsWith("tom.mjs")) {
  try {
    const { gry, bledySkryptow } = await odczytajTom();
    fs.writeFileSync(WYJSCIE, JSON.stringify({ pobrano: new Date().toISOString(), gry, bledySkryptow }, null, 1) + "\n");
    console.log(`TalesOfManiac: ${gry.length} projektów.` + (bledySkryptow.length ? ` Uwaga, błędy w skryptach strony: ${bledySkryptow.join("; ")}` : ""));
  } catch (e) {
    fs.writeFileSync(WYJSCIE, JSON.stringify({ pobrano: new Date().toISOString(), blad: String(e.message || e) }) + "\n");
    console.error("TalesOfManiac:", e.message || e);
  }
}
