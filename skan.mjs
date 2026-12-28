// Sprawdzanie plików spolszczeń antywirusem (29.11.2026, próba na VetSpolszczenia).
// Dla każdego projektu z linkiem do pliku: znajdź bezpośredni plik (GitHub, Google Drive, Pixeldrain, MediaFire, zwykły link),
// ściągnij go do folderu tymczasowego (NIGDY nie uruchamiamy plików), policz „odcisk” SHA-256, sprawdź:
//   1) ClamAV (darmowy antywirus na serwerze GitHuba, bez limitów, wolno też przy zarabianiu),
//   2) NASZ CZUJNIK: zaglądamy do archiwum (7-Zip), czytamy skrypty (.bat .ps1 .py .vbs …) i szukamy groźnych działań
//      (ukryty kod, autostart, wyłączanie antywirusa, ściąganie z obcych stron) + opis zwykłym językiem, co robi instalator,
//   3) (opcjonalnie) MalwareBazaar po odcisku – gdy jest sekret MB_KLUCZ,
// VirusTotal świadomie NIE jest używany automatem (darmowy klucz nie wolno używać przy zarabianiu na stronie) –
// na stronie gry jest tylko podpowiedź, jak każdy może sam sprawdzić plik na virustotal.com.
// Werdykt: 🔴 zagrożenie (ClamAV / MalwareBazaar / groźne działanie w skrypcie), 🟡 do sprawdzenia, 🟢 czysto.
// Wyniki: skan-wyniki.json (klucz „vet:<id>” albo „bz:<slug>” dla Bazarowych). Plik jest usuwany zaraz po sprawdzeniu.
// Ustawienia (zmienne): MB_KLUCZ (opcjonalny sekret), LIMIT (ile plików na przebieg, domyślnie 25), ODNOW_DNI (po ilu dniach sprawdzić ponownie, 30).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync, execFile } from "node:child_process";
import { promisify } from "node:util";
const execFileP = promisify(execFile);

// Osobne, publiczne repozytorium bez żadnych kluczy (29.11): nawet gdyby złośliwe archiwum wykorzystało błąd w 7-Zip / ClamAV,
// nie ma tu nic, co dotyka strony GryPoPolsku.pl ani głównego bota.
const UA = "SpolszczeniaBot/1.0 (+https://grypopolsku.pl)";
const VET_API = "https://vetspolszczenia.pl/api/projects";
const BZ_API = "https://bazarowespolszczenia.pl/api/games?sort=date";
const KATALOG = "https://raw.githubusercontent.com/Harddrive-dev/Spolszczenia/main/spolszczenia.json";
// katalog: Vet i Bazarowe mają własne źródła; Steam/YouTube/Nexus/CurseForge to nie pliki albo wymagają logowania
export const POMIN = /^(vetspolszczenia\.pl|bazarowespolszczenia\.pl|steamcommunity\.com|store\.steampowered\.com|youtube\.com|youtu\.be|nexusmods\.com|curseforge\.com)$/;
// (19.12) pliki spolszczeń przeniesione z cdn.grypopolsku.pl na pliki.grypopolsku.pl (osobny bucket) – ten sam klucz, wyniki skanu zostają
export const kluczLinku = u => "u:" + crypto.createHash("sha1").update(String(u || "").trim().replace(/^https:\/\/pliki\.grypopolsku\.pl\//,"https://cdn.grypopolsku.pl/")).digest("hex").slice(0, 12);
const PLIK_WYNIKOW = process.env.SKAN_PLIK || "skan-wyniki.json";
const LIMIT = Math.max(1, +process.env.LIMIT || 25);
const ODNOW_DNI = +process.env.ODNOW_DNI || 30;
let MAKS_ROZMIAR = 1024 * 1024 * 1024;              // większych paczek nie ściągamy (1 GB – całe obrazy gier to nie spolszczenia)
let CZAS_POBIERANIA = 15 * 60000;
let ZAPAS_DYSKU = 0;                                // (1.3.19) ile miejsca ma zostać na dysku po pobraniu z megawrzuta.pl / OneDrive (program na PC: 20 GB)
// (2.12) program na komputerze (pc/app.mjs) używa tych samych funkcji pobierania – duże pliki (po potwierdzeniu) i dłuższy czas
let MEGA_NODE = false;
// (17.12) SONDA = tylko sprawdzenie, czy plik pod linkiem nadal istnieje (program na PC, cotygodniowe sprawdzanie linków):
// cała droga jak przy pobieraniu (strona → link → hosting), ale bez ściągania pliku – zwracamy nazwę i rozmiar
let SONDA = false;                                // (2.12) Mega bez megatools (na Windows megatools potrafi stanąć na 0 bajtach)
export function ustaw(o = {}) { if (o.maks) MAKS_ROZMIAR = o.maks; if (o.czas) CZAS_POBIERANIA = o.czas; if (o.megaNode !== undefined) MEGA_NODE = !!o.megaNode; if (o.sonda !== undefined) SONDA = !!o.sonda; if (o.zapas !== undefined) ZAPAS_DYSKU = +o.zapas || 0; }
const spij = ms => new Promise(r => setTimeout(r, ms));
const WERSJA_SKANERA = 18;                            // podnieść, gdy skaner nauczy się czegoś nowego – wtedy stare błędy są sprawdzane od razu
const dzis = () => new Date().toISOString().slice(0, 10);

// ---------- skąd wziąć sam plik ----------
const ROZSZ = /\.(zip|rar|7z|exe|msi|xdelta|ppf|ips|bps|pak|tar|gz)(\?|#|$)/i;
export function rozwiaz(url) {
  let u; try { u = new URL(url); } catch { return { blad: "zły adres" }; }
  const h = u.hostname.replace(/^www\./, "");
  if (h === "mega.nz" || h === "mega.co.nz") {
    // publiczny link Mega ma klucz do odszyfrowania po „#” – ściągamy go zwykłym, publicznym API (megatools), jak przeglądarka
    if (!/#./.test(url)) return { blad: "link Mega bez klucza (#…) – nie da się otworzyć" };
    return { adres: url, rodzaj: /\/folder\/|#F!/.test(url) ? "Mega (folder)" : "Mega", mega: true };
  }
  if (/(^|\.)drive\.google\.com$/.test(h) || h === "drive.usercontent.google.com") {
    const id = (u.pathname.match(/\/file\/d\/([\w-]{10,})/) || [])[1] || u.searchParams.get("id");
    if (u.pathname.includes("/folders/")) { const f = (u.pathname.match(/\/folders\/([\w-]{10,})/) || [])[1]; return f ? { folder: "gd", id: f, rodzaj: "Google Drive (folder)" } : { blad: "folder Google Drive bez numeru" }; }
    return id ? { adres: `https://drive.usercontent.google.com/download?id=${id}&export=download&confirm=t`, rodzaj: "Google Drive" } : { blad: "Google Drive bez numeru pliku" };
  }
  if (h === "pixeldrain.com") {
    const id = (u.pathname.match(/\/(?:u|api\/file)\/([\w-]+)/) || [])[1];
    return id ? { adres: `https://pixeldrain.com/api/file/${id}?download`, rodzaj: "Pixeldrain" } : { blad: "Pixeldrain bez numeru pliku" };
  }
  if (h === "dropbox.com" || h === "dl.dropboxusercontent.com") {
    u.searchParams.set("dl", "1");                       // dl=1 = od razu plik (a przy folderze – cały folder jako ZIP) zamiast strony podglądu
    return { adres: u.href, rodzaj: /\/scl\/fo\/|\/sh\//.test(u.pathname) ? "Dropbox (folder)" : "Dropbox" };
  }
  if (/(^|\.)pcloud\.(link|com)$/.test(h)) {               // pCloud: publiczne API zwraca adres pliku (jak przycisk „Pobierz”); e.pcloud.link = serwery w UE
    const code = u.searchParams.get("code");
    return code ? { pcloud: `https://${h.startsWith("e.") ? "eapi" : "api"}.pcloud.com/getpublinkdownload?code=${encodeURIComponent(code)}`, rodzaj: "pCloud" } : { blad: "pCloud bez kodu linku" };
  }
  if (h === "megawrzuta.pl" && /^\/(?:(?:pl|en)\/)?[\w-]{4,}\/?$/i.test(u.pathname)) return { megawrzuta: true, adres: url, rodzaj: "Megawrzuta" };   // (1.3.19)
  if (h === "1drv.ms" || h === "onedrive.live.com") {      // (1.3.21) OneDrive: publiczny link „każdy, kto ma link”; download=1 = od razu plik zamiast strony podglądu
    let c = u; try { const o = new URL(Buffer.from(u.searchParams.get("redeem") || "", "base64").toString()); if (o.hostname === "1drv.ms") c = o; } catch { /* zwykły link */ }   // adres skopiowany z paska – w „redeem” jest pierwotny link
    c.protocol = "https:"; c.hostname = c.hostname.replace(/^www\./, ""); if (c.pathname === "/embed") c.pathname = "/download"; c.searchParams.set("download", "1");
    return { onedrive: true, adres: c.href, rodzaj: "OneDrive" };
  }
  if (h === "mediafire.com" && /^\/folder\//.test(u.pathname)) { const f = (u.pathname.match(/^\/folder\/(\w+)/) || [])[1]; return f ? { folder: "mf", id: f, rodzaj: "MediaFire (folder)" } : { blad: "folder MediaFire bez numeru" }; }
  if (h === "mediafire.com") return { adres: url, rodzaj: "MediaFire", strona: true };
  if (h === "github.com" && /\/releases\/download\//.test(u.pathname)) return { adres: url, rodzaj: "GitHub" };
  // (3.12) GitHub: strona projektu albo wydań (bez gotowego linku do pliku) → pliki z najnowszego wydania przez publiczne API
  const gh = h === "github.com" && u.pathname.match(/^\/([\w.-]+)\/([\w.-]+?)(?:\.git)?(?:\/releases(?:\/latest|\/tag\/([^/]+))?)?\/?$/);
  if (gh && !/^(orgs|sponsors|features|about|login|topics|marketplace|settings|notifications)$/i.test(gh[1])) return { github: `${gh[1]}/${gh[2]}`, tag: gh[3] ? decodeURIComponent(gh[3]) : "", rodzaj: "GitHub (wydanie)" };
  return { adres: url, rodzaj: ROZSZ.test(u.pathname) ? "bezpośredni link" : "strona", strona: !ROZSZ.test(u.pathname) };
}
// strona (np. MediaFire albo strona autora) – szukamy na niej linku do archiwum
const HOSTY = /^(mega\.nz|mega\.co\.nz|drive\.google\.com|drive\.usercontent\.google\.com|dropbox\.com|dl\.dropboxusercontent\.com|mediafire\.com|pixeldrain\.com|e?\.?pcloud\.link|u\.pcloud\.link|cdn\.grypopolsku\.pl)$/;
// WordPress Download Manager (np. grajpopolsku.pl/download/<gra>/): przycisk „Pobierz” prowadzi do <strona>?wpdmdl=<numer wpisu>
function wpdmPrzycisk(html, baza) {
  let b; try { b = new URL(baza); } catch { return null; }
  if (!/^\/download\/[^/]+\/?$/.test(b.pathname) || !/wpdm/i.test(html)) return null;
  const id = (String(html).match(/[?&]p=(\d+)["'&]/) || String(html).match(/\bpostid-(\d+)\b/) || String(html).match(/data-(?:package-)?id=["'](\d+)["']/) || [])[1];
  if (!id) return null;
  const u = new URL(b.origin + b.pathname); u.searchParams.set("wpdmdl", id); u.searchParams.set("refresh", Date.now().toString(36));
  return u;
}
// przycisk pobierania na tej samej stronie (np. gamesub.pl/pliki/<gra>/, promptowy.com/download.php) – tylko gdy nazwa pasuje do tej gry,
// żeby nie wziąć pliku innej gry z listy obok
function naTejStronie(linki, baza) {
  let b; try { b = new URL(baza); } catch { return null; }
  const slowa = x => new Set(decodeURIComponent(x).toLowerCase().split(/[^a-z0-9]+/).filter(w => w.length >= 4 && !/^(spolszczenie|download|pliki|pobierz|polski|edition|edycja|https?)$/.test(w)));
  const mojeSlowa = slowa(b.pathname);
  let naj = null, ile = 0;
  for (const u of linki) {
    if (u.hostname !== b.hostname || u.pathname === b.pathname) continue;
    if (/\/(feed|wp-json|category|tag|author|page)\b|\/downloads?\/?$/i.test(u.pathname)) continue;
    const pobieranie = /\/pliki\/[^/]+\/?$|\/download\/[^/]+\/?$|\/pobierz\/[^/]+\/?$|download\.php$|\/dl\//i.test(u.pathname) || u.searchParams.has("tmstv") || u.searchParams.has("download");
    if (!pobieranie) continue;
    if (/download\.php$/i.test(u.pathname) && !u.search) return u;                // jedyny przycisk strony z jedną grą (promptowy.com)
    const wsp = [...slowa(u.pathname)].filter(w => mojeSlowa.has(w)).length;
    if (wsp > ile) { naj = u; ile = wsp; }
  }
  return naj;
}
// strona (np. MediaFire, GPP, strona autora) → lista linków, które mogą prowadzić do pliku, od najbardziej pewnego
export function linkiZeStrony(html, baza) {
  html = String(html)
    // (17.12) bez komentarzy pod wpisem WordPress – tam ludzie wklejają stare / cudze linki (Papers, Please na gamesub.pl: Mega z komentarza zamiast przycisku „Pobierz”)
    .replace(/<article\b[^>]*\bid=["'](?:div-)?comment-\d+["'][\s\S]*?<\/article>/gi, "")
    .replace(/<div\b[^>]*\bclass=["'][^"']*\bcomment-(?:content|text)\b[^"']*["'][^>]*>[\s\S]*?<\/div>/gi, "");
  const mf = html.match(/href="(https:\/\/download\d*\.mediafire\.com\/[^"]+)"/i);
  if (mf) return [mf[1]];
  // Google Drive: strona „nie można przeskanować pliku” – formularz z ukrytymi polami (id, confirm, uuid) prowadzi do pliku
  const gd = html.match(/<form[^>]+action="(https:\/\/drive\.usercontent\.google\.com\/download)"[^>]*>([\s\S]*?)<\/form>/i);
  if (gd) { const u = new URL(gd[1]); for (const m of gd[2].matchAll(/<input[^>]+name="([^"]+)"[^>]+value="([^"]*)"/gi)) u.searchParams.set(m[1], m[2]); return [u.href]; }
  const linki = [];
  for (const m of html.matchAll(/(?:href|data-downloadurl|data-download-url|data-href|data-url)=["']([^"']+)["']|location(?:\.href)?\s*=\s*["']([^"']+)["']/gi)) {
    let u; try { u = new URL((m[1] || m[2]).replace(/&amp;/g, "&"), baza); } catch { continue; }
    if (/^https?:$/.test(u.protocol)) linki.push(u);
  }
  const h = u => u.hostname.replace(/^www\./, "");
  let hBazy = ""; try { hBazy = h(new URL(baza)); } catch { /* bez */ }
  const zasob = u => /\.(ico|png|jpe?g|gif|svg|webp|css|js|woff2?|ttf|json|xml)$/i.test(u.pathname);   // ikonki, style, skrypty strony – to nie spolszczenie
  const plikNaHostingu = u => !zasob(u) && (HOSTY.test(h(u)) && (/\/file\/d\/|[?&]id=|\/(s|scl|sh)\/|\/file\/|\/folder\/|#|\/u\/|publink|code=/.test(u.pathname + u.search + u.hash) || h(u) === "cdn.grypopolsku.pl" || h(u) === "pliki.grypopolsku.pl"));
  // <a …> z atrybutem download albo z nazwą archiwum w treści (np. GPP /?gppdl=<numer>, załączniki forum phpBB)
  const zDownload = [], zNazwy = [];
  for (const m of html.matchAll(/<a\b([^>]*)>([\s\S]{0,200}?)<\/a>/gi)) {
    const hr = (m[1].match(/\shref=["']([^"']+)["']/i) || m[1].match(/^href=["']([^"']+)["']/i) || [])[1];
    if (!hr || /^(#|javascript:|data:)/i.test(hr)) continue;
    let u; try { u = new URL(hr.replace(/&amp;/g, "&"), baza); } catch { continue; }
    if (/\sdownload(\s*=|\s|$)/i.test(" " + m[1])) zDownload.push(u);
    else if (ROZSZ.test(m[2].replace(/<[^>]*>/g, "").trim())) zNazwy.push(u);
  }
  const kandydaci = [
    ...linki.filter(u => ROZSZ.test(u.pathname)),                                           // 1. link prosto do archiwum
    ...zDownload,                                                                           // 2. link oznaczony jako plik do pobrania
    ...linki.filter(u => u.searchParams.has("gppdl") || u.searchParams.has("wpdmdl")),       // 3. przyciski „Pobierz” GPP / WordPress Download Manager
    ...linki.filter(u => plikNaHostingu(u) || (h(u) === "github.com" && /\/releases\/download\//.test(u.pathname))),  // 4. znany hosting plików
    ...zNazwy,                                                                              // 5. link z nazwą archiwum w treści (załącznik forum)
    ...(/(^|\.)grajpopolsku\.pl$/i.test(hBazy) ? linki.filter(u => h(u) === "github.com" && rozwiaz(u.href).github) : []),   // 5b. (3.12) wątek na forum GPP z linkiem do projektu na GitHubie
    naTejStronie(linki, baza),                                                              // 6. przycisk pobierania na tej samej stronie
    wpdmPrzycisk(html, baza),                                                               // 7. WordPress Download Manager rysowany skryptem
  ].filter(Boolean).filter(u => !zasob(u) || ROZSZ.test(u.pathname));
  return [...new Set(kandydaci.map(u => u.href))];
}
export const linkZeStrony = (html, baza) => linkiZeStrony(html, baza)[0] || "";

export async function sciagnij(adres, cel, skad) {
  const naglowki = { "user-agent": UA, ...(skad ? { referer: skad } : {}) };     // referer = strona, z której kliknięto „Pobierz” (jak w przeglądarce)
  let r = await fetch(adres, { headers: naglowki, redirect: "follow", signal: AbortSignal.timeout(CZAS_POBIERANIA) });
  if (r.status === 429 || r.status === 503) {                 // serwer prosi o wolniejsze tempo – czekamy i próbujemy jeszcze raz
    r.body?.cancel(); await spij(Math.min(120, +r.headers.get("retry-after") || 30) * 1000);
    r = await fetch(adres, { headers: naglowki, redirect: "follow", signal: AbortSignal.timeout(CZAS_POBIERANIA) });
  }
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const typ = r.headers.get("content-type") || "";
  const dlugosc = +r.headers.get("content-length") || 0;
  if (dlugosc > MAKS_ROZMIAR && !SONDA) { r.body?.cancel(); throw new Error(`plik za duży (${Math.round(dlugosc / 1048576)} MB)`); }
  if (/text\/html/i.test(typ)) return { html: await r.text(), koniec: r.url };
  if (/^(image|font)\/|text\/(css|javascript)/i.test(typ) || /favicon/i.test(new URL(r.url).pathname)) { r.body?.cancel(); throw new Error("zamiast spolszczenia przyszedł obrazek albo plik strony"); }
  const nazwa = decodeURIComponent(((r.headers.get("content-disposition") || "").match(/filename\*?=(?:UTF-8'')?"?([^";]+)/i) || [])[1] || new URL(r.url).pathname.split("/").pop() || "plik");
  if (SONDA) { r.body?.cancel(); return { nazwa, rozmiar: dlugosc, sonda: true }; }
  return { nazwa, ...(await zapiszStrumien(r, cel)) };
}
async function zapiszStrumien(r, cel) {
  const skrot = crypto.createHash("sha256");
  let ile = 0;
  const fd = fs.openSync(cel, "w");
  try {
    for await (const k of r.body) {                    // zapis kawałkami, bez trzymania całego pliku w pamięci
      ile += k.length;
      if (ile > MAKS_ROZMIAR) throw new Error(`plik za duży (ponad ${Math.round(MAKS_ROZMIAR / 1073741824)} GB)`);
      skrot.update(k); fs.writeSync(fd, k);
    }
  } finally { fs.closeSync(fd); }
  return { rozmiar: ile, sha256: skrot.digest("hex") };
}

// (1.3.19, 27.12) megawrzuta.pl: strona ma zwykły formularz „Pobierz” (jednorazowy token + ciasteczko sesji), serwer od razu odsyła plik.
// Captcha (Turnstile) i „Zaloguj się” na tej stronie dotyczą tylko „Zgłoś transfer” / „Kontakt” / menu. Gdyby captcha pojawiła się kiedyś
// w samym formularzu pobierania – nie omijamy jej, plik idzie do pobrania ręcznego.
// Serwer nie podaje rozmiaru (Content-Length), więc całość sprawdzamy rozmiarem ze strony (zaokrąglonym) i testem archiwum.
const JEDN = { B: 1, KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12 };   // strona liczy po 1000 (398339525 B = „398.34 MB”)
export function megawrzutaStrona(html) {
  html = String(html);
  const form = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)].find(m => /<input\b[^>]*name="type"[^>]*value="download"/i.test(m[2]));
  const lista = (html.match(/class="list-area[\s\S]*?(?=id="download-area"|$)/i) || [""])[0];
  const r = lista.match(/>\s*(\d[\d\s]*(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB)\s*</i);
  let rozmiar = 0, dokl = 0;
  if (r) {
    const l = r[1].replace(/\s/g, "").replace(",", "."), j = JEDN[r[2].toUpperCase()];
    rozmiar = Math.round(+l * j); dokl = j === 1 ? 0 : Math.ceil(j / 10 ** (l.split(".")[1] || "").length);   // zaokrąglenie: najwyżej 1 na ostatnim miejscu
  }
  const nazwy = [...((lista.match(/download-files--scroll[\s\S]*/i) || [""])[0]).matchAll(/<span class="ml-2">\s*([^<]+?)\s*<\/span>/gi)].map(m => m[1].replace(/&amp;/g, "&").replace(/&#0?39;/g, "'").replace(/&quot;/g, '"'));
  const pola = {};
  if (form) for (const m of form[2].matchAll(/<input\b[^>]*>/gi)) {
    const n = (m[0].match(/\sname="([^"]*)"/i) || [])[1]; if (n) pola[n] = (m[0].match(/\svalue="([^"]*)"/i) || [])[1] || "";
  }
  return { form: !!form, action: form ? (form[1].match(/\saction="([^"]*)"/i) || [])[1] || "" : "", pola, rozmiar, dokl, nazwy,
    captcha: !!form && /captcha|turnstile/i.test(form[2]), haslo: !!form && /type="password"/i.test(form[2]) };
}
// 7-Zip „t”: czy archiwum jest całe. Zwraca opis błędu albo "" (całe, na hasło albo nie da się sprawdzić).
export async function testArchiwum(plik, nazwa) {
  if (!SZ || !/\.(zip|rar|7z|tar|gz)$/i.test(nazwa || plik)) return "";
  try { await execFileP(SZ, ["t", "-p-", "-bd", plik], { timeout: 2 * 3600e3, windowsHide: true, maxBuffer: 64 << 20 }); return ""; }
  catch (e) {
    const t = String(e.stdout || "") + String(e.stderr || "");
    if (/Unexpected end/i.test(t)) return "archiwum ucięte";
    if (/Wrong password|in encrypted file|Encrypted = \+|Unsupported Method/i.test(t)) return "";
    return "archiwum uszkodzone (" + ((t.match(/^.*(?:ERROR|Error).*$/m) || [e.message || "?"])[0]).trim().replace(plik, "").slice(0, 60) + ")";
  }
}
async function sciagnijMegawrzuta(adres, folder) {
  const pobierz = async (u, o) => {
    let r = await fetch(u, { ...o, signal: AbortSignal.timeout(CZAS_POBIERANIA) });
    if (r.status === 429 || r.status === 503) { r.body?.cancel(); await spij(Math.min(120, +r.headers.get("retry-after") || 30) * 1000); r = await fetch(u, { ...o, signal: AbortSignal.timeout(CZAS_POBIERANIA) }); }
    if (!r.ok) { r.body?.cancel(); throw new Error("HTTP " + r.status); }
    return r;
  };
  let r = await pobierz(adres, { headers: { "user-agent": UA } });
  const s = megawrzutaStrona(await r.text()), koniec = r.url;
  if (!s.form) throw new Error("Megawrzuta: strona bez linku do pliku (brak przycisku „Pobierz”)");
  if (s.captcha) throw new Error("Megawrzuta: captcha przy pobieraniu – trzeba pobrać ręcznie");
  if (s.haslo) throw new Error("Megawrzuta: transfer na hasło – nie da się pobrać pliku");
  const jeden = s.nazwy.length === 1, zeStrony = jeden ? s.nazwy[0] : "megawrzuta.zip";
  if (SONDA) return { nazwa: zeStrony, rozmiar: s.rozmiar, sonda: true };
  if (s.rozmiar > MAKS_ROZMIAR) throw new Error(`plik za duży (${Math.round(s.rozmiar / 1048576)} MB)`);
  if (ZAPAS_DYSKU) {
    const d = fs.statfsSync(folder), wolne = d.bavail * d.bsize;
    if (wolne - s.rozmiar < ZAPAS_DYSKU) throw new Error(`za mało miejsca na dysku (plik ${Math.round(s.rozmiar / 1048576)} MB, wolne ${Math.round(wolne / 1048576)} MB)`);
  }
  const cel = new URL(s.action || koniec, koniec);
  if (cel.hostname.replace(/^www\./, "") !== "megawrzuta.pl") throw new Error("Megawrzuta: strona bez linku do pliku (nieznany formularz)");
  const ciastka = r.headers.getSetCookie().map(c => c.split(";")[0]).join("; ");
  r = await pobierz(cel.href, { method: "POST", headers: { "user-agent": UA, referer: koniec, ...(ciastka ? { cookie: ciastka } : {}) }, body: new URLSearchParams({ ...s.pola, download: "" }) });
  if (/text\/html/i.test(r.headers.get("content-type") || "")) { r.body?.cancel(); throw new Error("Megawrzuta: serwer nie oddał pliku (przyszła strona)"); }
  let nazwa = ((r.headers.get("content-disposition") || "").match(/filename="?([^";]+)/i) || [])[1] || zeStrony;
  try { nazwa = decodeURIComponent(nazwa); } catch { /* zostaje jak jest */ }
  const plik = path.join(folder, "plik"), mb = b => (b / 1048576).toFixed(1).replace(".", ",") + " MB";
  let w; try { w = await zapiszStrumien(r, plik); }
  catch (e) {
    if (e.code === "ENOSPC" || /za duży/.test(e.message || "")) throw e;
    let ile = 0; try { ile = fs.statSync(plik).size; } catch { /* brak */ }
    throw new Error(`Megawrzuta: niepełny plik – przerwane po ${mb(ile)} (${String(e.cause?.code || e.message || e).slice(0, 50)})`);
  }
  // kilka plików = serwer pakuje je w ZIP, rozmiar ze strony wtedy nie musi się zgadzać – zostaje test archiwum
  if (jeden && s.rozmiar && Math.abs(w.rozmiar - s.rozmiar) > s.dokl) throw new Error(`Megawrzuta: niepełny plik – jest ${mb(w.rozmiar)}, na stronie ${mb(s.rozmiar)}`);
  const zle = await testArchiwum(plik, nazwa);
  if (zle) throw new Error("Megawrzuta: niepełny plik – " + zle);
  return { nazwa, ...w };
}

// (1.3.21, 28.12) OneDrive: publiczny link → przekierowania (po drodze anonimowe ciasteczko gościa, bez żadnego konta) → plik z nazwą i dokładnym
// rozmiarem w nagłówkach. Sumy kontrolnej OneDrive nie podaje, więc całość sprawdzamy rozmiarem co do bajta i testem archiwum.
// Folder, hasło i logowanie – nie omijamy, plik idzie do pobrania ręcznego.
async function sciagnijOneDrive(adres, folder) {
  const ciastka = {}, usuniety = d => new Error(`OneDrive: link wygasł albo plik usunięty – nie da się pobrać pliku${d}`);
  let r, a = adres, katalog = false;
  for (let i = 0; ; i++) {
    const u = new URL(a), h = u.hostname;
    if (/^login\.(live|microsoftonline)\.com$/.test(h)) throw new Error("OneDrive: link wymaga logowania – trzeba pobrać ręcznie");
    if (i >= 10 || u.protocol !== "https:" || !/^(1drv\.ms|onedrive\.live\.com|([\w-]+\.)?microsoftpersonalcontent\.com)$/.test(h)) throw new Error(`OneDrive: strona bez linku do pliku (nieznane przekierowanie: ${h})`);
    if (/^\/(f|:f:)\//.test(u.pathname)) katalog = true;
    const pobierz = () => fetch(a, { redirect: "manual", signal: AbortSignal.timeout(CZAS_POBIERANIA), headers: { "user-agent": UA, "accept-language": "en", "accept-encoding": "identity",
      ...(ciastka[h] ? { cookie: Object.entries(ciastka[h]).map(([k, v]) => k + "=" + v).join("; ") } : {}) } });
    r = await pobierz();
    if (r.status === 429 || r.status === 503) { r.body?.cancel(); await spij(Math.min(120, +r.headers.get("retry-after") || 30) * 1000); r = await pobierz(); }
    for (const c of r.headers.getSetCookie()) { const p = c.split(";")[0], j = p.indexOf("="); if (j > 0) (ciastka[h] ||= {})[p.slice(0, j)] = p.slice(j + 1); }
    const dalej = r.status >= 300 && r.status < 400 && r.headers.get("location");
    if (!dalej) break;
    r.body?.cancel(); a = new URL(dalej, a).href;
  }
  if (r.status === 404 || r.status === 410) { r.body?.cancel(); throw usuniety(` (HTTP ${r.status})`); }
  if (!r.ok) { r.body?.cancel(); throw new Error("OneDrive: HTTP " + r.status); }
  const cd = r.headers.get("content-disposition") || "";
  if (/text\/html/i.test(r.headers.get("content-type") || "") && !/attachment/i.test(cd)) {
    const t = (await r.text()).replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, "");
    if (/has been removed|has expired|no longer available|might not exist|been deleted/i.test(t)) throw usuniety("");
    if (/<input\b[^>]*type=["']?password/i.test(t)) throw new Error("OneDrive: link na hasło (bez logowania hasłem się nie otworzy) – trzeba pobrać ręcznie");
    if (katalog && SONDA) return { nazwa: "folder OneDrive", rozmiar: 0, sonda: true };   // link działa, tylko nie umiemy pobrać całego folderu
    throw new Error(katalog ? "OneDrive: link do folderu – nie da się pobrać pliku automatycznie, trzeba pobrać ręcznie" : "OneDrive: strona bez linku do pliku");
  }
  let nazwa = (cd.match(/filename\*=(?:UTF-8'')?"?([^";]+)/i) || cd.match(/filename="?([^";]+)/i) || [])[1] || new URL(a).pathname.split("/").pop() || "plik";
  try { nazwa = decodeURIComponent(nazwa); } catch { /* zostaje jak jest */ }
  const rozmiar = +r.headers.get("content-length") || 0;
  if (SONDA) { r.body?.cancel(); return { nazwa, rozmiar, sonda: true }; }
  if (rozmiar > MAKS_ROZMIAR) { r.body?.cancel(); throw new Error(`plik za duży (${Math.round(rozmiar / 1048576)} MB)`); }
  if (ZAPAS_DYSKU) {
    const d = fs.statfsSync(folder), wolne = d.bavail * d.bsize;
    if (wolne - rozmiar < ZAPAS_DYSKU) { r.body?.cancel(); throw new Error(`za mało miejsca na dysku (plik ${Math.round(rozmiar / 1048576)} MB, wolne ${Math.round(wolne / 1048576)} MB)`); }
  }
  const plik = path.join(folder, "plik"), mb = b => (b / 1048576).toFixed(1).replace(".", ",") + " MB";
  let w; try { w = await zapiszStrumien(r, plik); }
  catch (e) {
    if (e.code === "ENOSPC" || /za duży/.test(e.message || "")) throw e;
    let ile = 0; try { ile = fs.statSync(plik).size; } catch { /* brak */ }
    throw new Error(`OneDrive: niepełny plik – przerwane po ${mb(ile)} (${String(e.cause?.code || e.message || e).slice(0, 50)})`);
  }
  if (rozmiar && w.rozmiar !== rozmiar) throw new Error(`OneDrive: niepełny plik – jest ${w.rozmiar} z ${rozmiar} bajtów`);
  const zle = await testArchiwum(plik, nazwa);
  if (zle) throw new Error("OneDrive: niepełny plik – " + zle);
  return { nazwa, ...w };
}

// Mega: megatools ściąga i odszyfrowuje plik albo cały folder z publicznego linku; potem liczymy odciski gotowych plików
export const odcisk = plik => {
  const skrot = crypto.createHash("sha256"), fd = fs.openSync(plik, "r"), buf = Buffer.alloc(1 << 20);
  try { let n; while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) skrot.update(buf.subarray(0, n)); } finally { fs.closeSync(fd); }
  return skrot.digest("hex");
};
export async function sciagnijMega(adres, folder) {      // (2.12) bez blokowania – program na komputerze w tym czasie odpowiada w oknie
  fs.rmSync(folder, { recursive: true, force: true }); fs.mkdirSync(folder, { recursive: true });
  try { await execFileP("megatools", ["dl", "--no-progress", "--path", folder, adres], { timeout: Math.max(20 * 60000, CZAS_POBIERANIA), maxBuffer: 16 << 20, windowsHide: true }); }
  catch (e) {
    if (e.code === "ENOENT") throw new Error("brak programu megatools");
    throw new Error("Mega: " + String(e.stderr || e.message).trim().split("\n").pop().slice(0, 120));
  }
  const pliki = [];
  const przejdz = d => { for (const n of fs.readdirSync(d)) { const p = path.join(d, n); const st = fs.statSync(p); if (st.isDirectory()) przejdz(p); else pliki.push({ sciezka: p, nazwa: path.relative(folder, p), rozmiar: st.size }); } };
  przejdz(folder);
  if (!pliki.length) throw new Error("Mega: pusty folder");
  const razem = pliki.reduce((a, f) => a + f.rozmiar, 0);
  if (razem > MAKS_ROZMIAR) throw new Error(`za dużo danych (${Math.round(razem / 1048576)} MB)`);
  for (const f of pliki) f.sha256 = odcisk(f.sciezka);
  return pliki;
}


// (2.12) Mega bez zewnętrznego programu – publiczne API Mega (jak przeglądarka): plik albo cały folder, odszyfrowanie AES-128-CTR.
// Dane pobierane przez HTTPS (ssl:1). Używa tego program na komputerze (Windows); w chmurze zostaje megatools.
const b64u = t => Buffer.from(String(t).replace(/-/g, "+").replace(/_/g, "/").replace(/,/g, ""), "base64");
const a32 = b => { const a = []; for (let i = 0; i + 3 < b.length; i += 4) a.push(b.readUInt32BE(i)); return a; };
const z32 = a => { const b = Buffer.alloc(a.length * 4); a.forEach((x, i) => b.writeUInt32BE(x >>> 0, i * 4)); return b; };
async function megaApi(zad, folder) {
  for (let proba = 0; proba < 6; proba++) {
    const r = await fetch(`https://g.api.mega.co.nz/cs?id=${Date.now() % 1e9}${folder ? "&n=" + folder : ""}`, { method: "POST", headers: { "content-type": "application/json", "user-agent": UA }, body: JSON.stringify([zad]), signal: AbortSignal.timeout(60000) });
    const j = await r.json().catch(() => null);
    const kod = typeof j === "number" ? j : Array.isArray(j) && typeof j[0] === "number" ? j[0] : null;
    if (kod === -3 || kod === -4 || r.status === 500) { await spij(2000 * (proba + 1)); continue; }   // Mega prosi o chwilę przerwy
    if (kod !== null) throw new Error(`Mega: ${({ "-2": "zły link", "-9": "plik usunięty albo nie istnieje", "-11": "brak dostępu", "-16": "konto autora zablokowane", "-17": "przekroczony limit pobierania Mega", "-18": "Mega chwilowo niedostępna" })[kod] || "błąd " + kod}`);
    if (!Array.isArray(j)) throw new Error(`Mega: zła odpowiedź (HTTP ${r.status})`);
    return j[0];
  }
  throw new Error("Mega: serwer zajęty – spróbuj później");
}
const megaAttr = (at, klucz) => { try { const d = crypto.createDecipheriv("aes-128-cbc", klucz, Buffer.alloc(16)); d.setAutoPadding(false);
  const t = Buffer.concat([d.update(b64u(at)), d.final()]).toString("utf8"); const m = t.match(/^MEGA(\{.*\})/); return m ? JSON.parse(m[1]) : {}; } catch { return {}; } };
const megaKluczPliku = k8 => ({ aes: z32([k8[0] ^ k8[4], k8[1] ^ k8[5], k8[2] ^ k8[6], k8[3] ^ k8[7]]), iv: z32([k8[4], k8[5], 0, 0]) });
async function megaPobierzDane(url, cel, k, rozmiar) {
  const r = await fetch(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(CZAS_POBIERANIA) });
  if (!r.ok) throw new Error(`Mega: HTTP ${r.status} przy pobieraniu`);
  const d = crypto.createDecipheriv("aes-128-ctr", k.aes, k.iv), skrot = crypto.createHash("sha256"), fd = fs.openSync(cel, "w");
  let ile = 0, cisza = null;
  try {
    const it = r.body[Symbol.asyncIterator]();
    for (;;) {
      // brak danych przez 2 minuty = zerwane połączenie (zamiast czekać bez końca)
      const n = await Promise.race([it.next(), new Promise((_, no) => { cisza = setTimeout(() => no(new Error("Mega: pobieranie stanęło (brak danych przez 2 min)")), 120000); })]);
      clearTimeout(cisza); if (n.done) break;
      const b = d.update(n.value); ile += b.length; if (ile > MAKS_ROZMIAR) throw new Error(`plik za duży (ponad ${Math.round(MAKS_ROZMIAR / 1073741824)} GB)`);
      skrot.update(b); fs.writeSync(fd, b);
    }
    const f = d.final(); if (f.length) { skrot.update(f); fs.writeSync(fd, f); ile += f.length; }
  } finally { clearTimeout(cisza); fs.closeSync(fd); }
  if (rozmiar && ile !== rozmiar) throw new Error(`Mega: pobrano ${ile} z ${rozmiar} bajtów`);
  return { rozmiar: ile, sha256: skrot.digest("hex") };
}
const bezpiecznaNazwa = t => String(t || "plik").replace(/[<>:"/\\|?*\x00-\x1f]+/g, "_").replace(/[. ]+$/, "").slice(0, 120) || "plik";
export async function sciagnijMegaNode(adres, folder) {
  fs.rmSync(folder, { recursive: true, force: true }); fs.mkdirSync(folder, { recursive: true });
  const u = new URL(adres), h = u.pathname + u.hash;
  let m = h.match(/\/file\/([\w-]+)#([\w-]+)/) || h.match(/#!([\w-]+)!([\w-]+)/);
  if (m) {                                                  // pojedynczy plik
    const k8 = a32(b64u(m[2])); if (k8.length < 8) throw new Error("Mega: zły klucz w linku");
    const k = megaKluczPliku(k8);
    const g = await megaApi({ a: "g", g: 1, ssl: 1, p: m[1] });
    if (SONDA) return [{ nazwa: megaAttr(g.at, k.aes).n || "plik", rozmiar: g.s || 0 }];
    if (g.s > MAKS_ROZMIAR) throw new Error(`plik za duży (${Math.round(g.s / 1048576)} MB)`);
    const nazwa = megaAttr(g.at, k.aes).n || "plik", cel = path.join(folder, bezpiecznaNazwa(nazwa));
    const w = await megaPobierzDane(g.g, cel, k, g.s);
    return [{ sciezka: cel, nazwa, rozmiar: w.rozmiar, sha256: w.sha256 }];
  }
  m = h.match(/\/folder\/([\w-]+)#([\w-]+)/) || h.match(/#F!([\w-]+)!([\w-]+)/);
  if (!m) throw new Error("Mega: nieznany rodzaj linku");
  const fid = m[1], kf = b64u(m[2]).subarray(0, 16);
  const ecb = b => { const d = crypto.createDecipheriv("aes-128-ecb", kf, null); d.setAutoPadding(false); return Buffer.concat([d.update(b), d.final()]); };
  const lista = await megaApi({ a: "f", c: 1, ca: 1, r: 1 }, fid);
  const wezly = {}, pliki = [];
  for (const n of lista.f || []) {
    // pole k może mieć kilka par „właściciel:klucz” – bierzemy tę, która odszyfrowuje nazwę (klucz folderu z linku)
    let klucz = null, nazwa = "";
    for (const kz of String(n.k || "").split("/").map(x => x.split(":").pop()).filter(Boolean)) {
      const kb = b64u(kz); if (kb.length < (n.t === 0 ? 32 : 16)) continue;
      const kd = ecb(kb.subarray(0, n.t === 0 ? 32 : 16)), kk = n.t === 0 ? megaKluczPliku(a32(kd)) : { aes: kd }, at = megaAttr(n.a, kk.aes);
      if (at.n) { klucz = kk; nazwa = at.n; break; }
    }
    if (!klucz) continue;
    wezly[n.h] = { ...n, klucz, nazwa };
  }
  const sciezka = n => { const cz = []; let x = n, g = 0; while (x && g++ < 20) { cz.unshift(bezpiecznaNazwa(x.nazwa)); x = wezly[x.p]; } cz.shift(); return cz; };   // bez nazwy głównego folderu
  const doPobrania = Object.values(wezly).filter(n => n.t === 0);
  if (!doPobrania.length) throw new Error("Mega: pusty folder");
  if (SONDA) return doPobrania.map(n => ({ nazwa: n.nazwa, rozmiar: n.s || 0 }));
  if (doPobrania.length > 200) throw new Error(`Mega (folder): za dużo plików (${doPobrania.length})`);
  const razem = doPobrania.reduce((a, n) => a + (n.s || 0), 0);
  if (razem > MAKS_ROZMIAR) throw new Error(`za dużo danych (${Math.round(razem / 1048576)} MB)`);
  for (const n of doPobrania) {
    const rel = sciezka(n), cel = path.join(folder, ...rel); fs.mkdirSync(path.dirname(cel), { recursive: true });
    const g = await megaApi({ a: "g", g: 1, ssl: 1, n: n.h }, fid);
    const w = await megaPobierzDane(g.g, cel, n.klucz, n.s);
    pliki.push({ sciezka: cel, nazwa: rel.join("/"), rozmiar: w.rozmiar, sha256: w.sha256 });
    await spij(500);
  }
  return pliki;
}

// folder Google Drive / MediaFire: publiczna lista plików (jak w przeglądarce), każdy plik pobierany osobno do jednego katalogu
export async function listaFolderu(roz, glebokosc = 0) {
  const pliki = [];
  if (roz.folder === "gd") {
    const r = await fetch(`https://drive.google.com/embeddedfolderview?id=${roz.id}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
    if (!r.ok) throw new Error(`Google Drive (folder): HTTP ${r.status}`);
    const html = await r.text();
    for (const m of html.matchAll(/href="https:\/\/drive\.google\.com\/file\/d\/([\w-]{10,})\/[^"]*"[\s\S]*?class="flip-entry-title">([^<]*)</g)) pliki.push({ adres: `https://drive.usercontent.google.com/download?id=${m[1]}&export=download&confirm=t`, nazwa: m[2].trim() || m[1] });
    if (glebokosc < 2) for (const m of html.matchAll(/href="https:\/\/drive\.google\.com\/drive\/folders\/([\w-]{10,})"/g)) if (m[1] !== roz.id) pliki.push(...(await listaFolderu({ folder: "gd", id: m[1] }, glebokosc + 1)));
  } else {
    for (const typ of ["files", "folders"]) {
      const r = await fetch(`https://www.mediafire.com/api/1.5/folder/get_content.php?folder_key=${roz.id}&content_type=${typ}&chunk=1&response_format=json`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
      const d = await r.json().catch(() => ({}));
      const fc = d?.response?.folder_content;
      if (!fc) { if (typ === "files") throw new Error("MediaFire (folder): nie udało się pobrać listy plików"); continue; }
      if (typ === "files") for (const f of fc.files || []) pliki.push({ adres: `https://www.mediafire.com/file/${f.quickkey}/`, nazwa: f.filename, rozmiar: +f.size || 0, strona: true });
      else if (glebokosc < 2) for (const f of fc.folders || []) pliki.push(...(await listaFolderu({ folder: "mf", id: f.folderkey }, glebokosc + 1)));
    }
  }
  return pliki;
}
export async function sciagnijFolder(roz, folder) {
  fs.rmSync(folder, { recursive: true, force: true }); fs.mkdirSync(folder, { recursive: true });
  const lista = await listaFolderu(roz);
  if (!lista.length) throw new Error(`${roz.rodzaj}: pusty folder albo brak dostępu`);
  if (SONDA) return lista.map(f => ({ nazwa: f.nazwa, rozmiar: f.rozmiar || 0 }));
  if (lista.length > 40) throw new Error(`${roz.rodzaj}: za dużo plików (${lista.length})`);
  if (lista.reduce((a, f) => a + (f.rozmiar || 0), 0) > MAKS_ROZMIAR) throw new Error(`za dużo danych w folderze (${Math.round(lista.reduce((a, f) => a + (f.rozmiar || 0), 0) / 1048576)} MB)`);
  const pliki = []; let razem = 0;
  for (const [i, f] of lista.entries()) {
    const cel = path.join(folder, `${i}-` + String(f.nazwa || "plik").replace(/[^\w.\- ]+/g, "_").slice(0, 80));
    let s = await sciagnij(f.adres, cel);
    if (s.html) { const dalej = linkZeStrony(s.html, s.koniec); if (!dalej) throw new Error(`${roz.rodzaj}: nie da się pobrać pliku ${f.nazwa}`); s = await sciagnij(dalej, cel); if (s.html) throw new Error(`${roz.rodzaj}: zamiast pliku ${f.nazwa} strona`); }
    razem += s.rozmiar; if (razem > MAKS_ROZMIAR) throw new Error(`za dużo danych w folderze (ponad ${Math.round(MAKS_ROZMIAR / 1073741824)} GB)`);
    pliki.push({ sciezka: cel, nazwa: f.nazwa || s.nazwa, rozmiar: s.rozmiar, sha256: s.sha256 });
    await spij(1000);
  }
  return pliki;
}

// ---------- ClamAV ----------
// clamd (demon) ma bazę wirusów w pamięci – sprawdzenie trwa chwilę, a nie ~30 s ładowania bazy przy każdym pliku jak clamscan
let DEMON = null;
function demonDziala() {
  if (DEMON === null) { try { execFileSync("clamdscan", ["--version"], { stdio: "pipe", timeout: 20000 }); execFileSync("clamdscan", ["--no-summary", "--fdpass", "/etc/hostname"], { stdio: "pipe", timeout: 120000 }); DEMON = true; } catch { DEMON = false; } }
  return DEMON;
}
function clam(plik) {
  if (demonDziala()) {
    try { execFileSync("clamdscan", ["--no-summary", "--infected", "--fdpass", plik], { stdio: "pipe", timeout: 10 * 60000 }); return { wynik: "czysty" }; }
    catch (e) {
      if (e.status === 1) return { wynik: "ZAGROŻENIE", nazwa: (String(e.stdout || "").match(/:\s*(.+?)\s+FOUND/) || [])[1] || "?" };
      // błąd demona (np. plik za duży dla jego limitów) – spróbuj zwykłym clamscan poniżej
    }
  }
  try { execFileSync("clamscan", ["--no-summary", "--infected", "--max-filesize=700M", "--max-scansize=2000M", plik], { stdio: "pipe", timeout: 10 * 60000 }); return { wynik: "czysty" }; }
  catch (e) {
    if (e.code === "ENOENT") return { wynik: "brak ClamAV" };
    const out = String(e.stdout || "");
    if (e.status === 1) return { wynik: "ZAGROŻENIE", nazwa: (out.match(/:\s*(.+?)\s+FOUND/) || [])[1] || "?" };
    return { wynik: "błąd", opis: String(e.stderr || e.message).trim().slice(0, 120) };
  }
}

// ---------- nasz czujnik: co jest w archiwum i co robią skrypty ----------
const SKRYPTY = /\.(bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|py|pyw|reg|sh)$/i;
const ZAUFANE = /(^|\.)(drive\.google\.com|drive\.usercontent\.google\.com|docs\.google\.com|googleapis\.com|github\.com|githubusercontent\.com|python\.org|pythonhosted\.org|pypi\.org|grypopolsku\.pl|vetspolszczenia\.pl|grajpopolsku\.pl|bazarowespolszczenia\.pl|bazaspolszczen\.pl|microsoft\.com|steampowered\.com|steamstatic\.com|nexusmods\.com|eveonline\.com|gog\.com|epicgames\.com|ea\.com|ubisoft\.com)$/i;
// [poziom, opis, wzorzec]  –  "red" = groźne działanie, "yel" = do sprawdzenia, "info" = tylko do opisu „co robi instalator”
const REGULY = [
  ["red", "ukryty, zakodowany kod PowerShella (-EncodedCommand)", /powershell[^\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i],
  ["red", "rozkodowuje i uruchamia ukryty kod (base64 + uruchomienie)", /(FromBase64String|b64decode|atob)\s*\([^\n]{0,200}(Invoke-Expression|\biex\b|exec\(|eval\(|marshal\.loads|Start-Process)|(Invoke-Expression|\biex\b|exec\(|eval\()[^\n]{0,80}(FromBase64String|b64decode|zlib\.decompress|marshal\.loads)/i],
  ["red", "uruchamia kod prosto z internetu (DownloadString / iwr | iex)", /(DownloadString|DownloadData)\s*\(|(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^\n|]{0,200}\|\s*(iex|Invoke-Expression)/i],
  ["red", "wyłącza antywirusa albo dodaje wyjątek w Windows Defender", /Add-MpPreference|Set-MpPreference[^\n]*Disable|DisableRealtimeMonitoring|DisableAntiSpyware/i],
  ["red", "dopisuje się do autostartu Windows", /CurrentVersion\\Run(Once)?\b|\\Start Menu\\Programs\\Startup|shell:startup|%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup/i],
  ["red", "tworzy zaplanowane zadanie Windows", /schtasks(\.exe)?\s+\/create|Register-ScheduledTask/i],
  ["red", "usuwa kopie zapasowe systemu albo wyłącza UAC", /vssadmin[^\n]*delete\s+shadows|EnableLUA[^\n]*\b0\b|bcdedit[^\n]*recoveryenabled/i],
  ["red", "ściąga pliki narzędziem często używanym przez wirusy (certutil / bitsadmin / mshta)", /certutil(\.exe)?[^\n]*-urlcache|bitsadmin(\.exe)?[^\n]*\/transfer|mshta(\.exe)?\s+["']?https?:/i],
  ["yel", "uruchamia PowerShella w ukrytym oknie", /powershell[^\n]*-(w|win|window|windowstyle)\s+hidden/i],
  ["info", "prosi o uprawnienia administratora", /-Verb\s+RunAs|\brunas\b|elevate\.exe|ShellExecute[^\n]*runas/i],
  ["info", "instaluje program po cichu (bez okienek)", /\/(quiet|silent|verysilent|qn)\b|InstallAllUsers=/i],
];
const ADRES_W_KODZIE = /https?:\/\/[^\s"'`<>)\]]+/gi;
function siedem() { for (const k of ["7zz", "7z"]) { try { execFileSync(k, ["i"], { stdio: "ignore" }); return k; } catch { /* brak */ } } return ""; }
const SZ = siedem();
function zawartosc(plik) {
  if (SZ) {
    const out = execFileSync(SZ, ["l", "-slt", "-p-", ...(process.platform === "win32" ? ["-sccUTF-8"] : []), plik], { encoding: "utf8", maxBuffer: 64 << 20, timeout: 120000, stdio: ["ignore", "pipe", "pipe"] }).replace(/\r/g, "");   // Windows: \r\n; stderr do nas, nie na konsolę (3.12 – „Cannot open the file as archive” przy .exe/.ips)
    const wpisy = out.split(/\n\n/).map(b => Object.fromEntries(b.split("\n").map(l => l.split(" = ")).filter(x => x.length === 2)))
      .filter(w => w.Path && w.Size !== undefined && w.Folder !== "+");
    return wpisy.slice(1).map(w => ({ nazwa: w.Path, rozmiar: +w.Size || 0, haslo: w.Encrypted === "+" }));
  }
  const out = execFileSync("unzip", ["-Z1", plik], { encoding: "utf8", maxBuffer: 64 << 20 });   // zapas bez 7-Zip (tylko ZIP)
  return out.split("\n").filter(n => n && !n.endsWith("/")).map(n => ({ nazwa: n, rozmiar: 0, haslo: false }));
}
function czytajPoczatek(plik, nazwa) {                     // pierwsze bajty pliku z archiwum (bez czytania całego dużego pliku)
  const args = SZ ? [SZ, ["e", "-so", "-p-", plik, nazwa]] : ["unzip", ["-p", plik, nazwa]];
  try { return execFileSync(args[0], args[1], { maxBuffer: 4096, timeout: 60000 }); }
  catch (e) { if (e.stdout && e.stdout.length) return e.stdout; throw e; }
}
function wyciagnijBajty(plik, nazwa) {
  const args = SZ ? [SZ, ["e", "-so", "-p-", plik, nazwa]] : ["unzip", ["-p", plik, nazwa]];
  return execFileSync(args[0], args[1], { maxBuffer: 1 << 20, timeout: 60000 });
}
// cel skrótu .lnk: ścieżki i argumenty są zapisane jako tekst (ASCII albo UTF-16) – zbieramy czytelne kawałki
export function celSkrotu(buf) {
  const kawalki = [];
  const ascii = buf.toString("latin1").match(/[\x20-\x7e]{4,}/g) || [];
  const utf16 = buf.toString("utf16le").match(/[\x20-\x7e\u00a0-\u017f]{4,}/g) || [];
  for (const k of [...utf16, ...ascii]) if (/[\\/.]|powershell|cmd|http/i.test(k) && !kawalki.includes(k)) kawalki.push(k.trim());
  return kawalki.slice(0, 6).join(" ");
}
function wyciagnijTekst(plik, nazwa) {
  const args = SZ ? [SZ, ["e", "-so", "-p-", plik, nazwa]] : ["unzip", ["-p", plik, nazwa]];
  return execFileSync(args[0], args[1], { maxBuffer: 2 << 20, timeout: 60000 }).toString("utf8");
}
export function ocenSkrypt(tekst) {
  const znalezione = [];
  const info = [];
  for (const [poziom, opis, wz] of REGULY) if (wz.test(tekst)) (poziom === "info" ? info : znalezione).push({ poziom, opis });
  const hosty = [...new Set([...tekst.matchAll(ADRES_W_KODZIE)].map(m => { try { return new URL(m[0]).hostname.replace(/^www\./, ""); } catch { return ""; } }).filter(Boolean))];
  const sciaga = /Invoke-WebRequest|\biwr\b|curl(\.exe)?\s|wget\s|urlretrieve|urlopen|requests\.get|WebClient|Start-BitsTransfer/i.test(tekst);
  const obce = hosty.filter(h => h.includes(".") && !ZAUFANE.test(h) && !/^(127\.|localhost)/.test(h));
  if (sciaga && obce.length) znalezione.push({ poziom: "yel", opis: `ściąga pliki z mniej znanych stron: ${obce.slice(0, 3).join(", ")}` });
  const opis = [];
  if (sciaga) opis.push(`ściąga pliki${hosty.length ? " z: " + hosty.slice(0, 3).join(", ") : ""}`);
  if (/python\.org\/ftp\/python/i.test(tekst)) opis.push("instaluje Pythona z oficjalnej strony python.org");
  if (/pip["']?,?\s*["']?install|-m\s+pip\s+install/i.test(tekst)) opis.push("doinstalowuje biblioteki Pythona (pip)");
  if (/Expand-Archive|zipfile|7z(\.exe)?\s+x|tar\s+-x/i.test(tekst)) opis.push("rozpakowuje archiwum");
  if (/steamapps|SteamPath|Valve\\Steam/i.test(tekst)) opis.push("szuka folderu gry w bibliotece Steam");
  opis.push(...info.map(x => x.opis));
  return { znalezione, opis };
}
export function czujnik(plik, nazwaPliku) {
  const wynik = { znalezione: [], opis: [], pliki: 0, exe: 0, skrypty: 0, archiwa: 0, haslo: false };
  const dodajZ = (z, skad) => { for (const x of z) if (!wynik.znalezione.some(y => y.opis === x.opis)) wynik.znalezione.push({ ...x, plik: skad }); };
  let lista;
  if (/\.(zip|rar|7z|tar|gz)$/i.test(nazwaPliku) || SZ) { try { lista = zawartosc(plik); } catch { lista = null; } }
  if (!lista) {                                            // nie archiwum – sam plik (np. instalator .exe albo skrypt)
    if (SKRYPTY.test(nazwaPliku)) { const o = ocenSkrypt(fs.readFileSync(plik, "utf8")); dodajZ(o.znalezione, nazwaPliku); wynik.opis.push(...o.opis); wynik.skrypty = 1; }
    if (/\.(exe|msi)$/i.test(nazwaPliku)) { wynik.exe = 1; wynik.opis.push("to instalator .exe – sprawdza go tylko ClamAV"); }
    wynik.opis = [...new Set(wynik.opis)]; return wynik;
  }
  wynik.pliki = lista.length;
  for (const f of lista) {
    const n = f.nazwa.split(/[\\/]/).pop();
    if (f.haslo) wynik.haslo = true;
    if (/\.(exe|msi|dll|scr|com|pif)$/i.test(n)) wynik.exe++;
    if (/\.(zip|rar|7z)$/i.test(n)) wynik.archiwa++;
    if (/\.(txt|pdf|doc|docx|jpg|png|mp3|mp4)\.(exe|scr|bat|cmd|com|pif|vbs|js)$/i.test(n)) dodajZ([{ poziom: "red", opis: `plik udaje dokument (podwójne rozszerzenie): ${n}` }], n);
    // .lnk: prawdziwy skrót Windows zaczyna się od bajtów 4C 00 00 00 01 14 02 00 i ma kilka KB; duży plik .lnk to dane gry
    // (np. archiwa Koei Tecmo – Fatal Frame II Remake „archive_06.lnk”), nie skrót – wtedy nic nie zgłaszamy
    let lnkDane = false;
    if (/\.lnk$/i.test(n) && !f.haslo) {
      if (f.rozmiar > 1048576) lnkDane = true;
      else { try { const b = wyciagnijBajty(plik, f.nazwa); lnkDane = !(b.length >= 8 && b.readUInt32LE(0) === 0x4c && b[4] === 0x01 && b[5] === 0x14 && b[6] === 0x02); } catch { /* nieczytelny – zostaje jak skrót */ } }
      if (lnkDane) wynik.opis.push(`${n} to plik danych gry (nie skrót Windows)`);
    }
    if (lnkDane) { /* dane gry – pomijamy */ }
    else if (/\.lnk$/i.test(n) && f.rozmiar <= 65536 && !f.haslo) {     // skrót Windows: sprawdzamy, co uruchamia
      let cel = ""; try { cel = celSkrotu(wyciagnijBajty(plik, f.nazwa)); } catch { /* nieczytelny */ }
      if (/powershell|cmd(\.exe)?\s*\/c|mshta|wscript|cscript|rundll32|regsvr32|https?:\/\//i.test(cel)) dodajZ([{ poziom: "red", opis: `skrót ${n} uruchamia polecenie: ${cel.slice(0, 120)}` }], n);
      else wynik.opis.push(`skrót ${n} → ${cel ? cel.slice(0, 100) : "(bez celu)"}`);
    } else if (/\.(scr|pif)$/i.test(n) && !f.haslo) {          // .scr bywa plikiem ustawień (Quake, Source) albo danych gry (Sierra) – groźny tylko jako program (MZ)
      let mz = false; try { mz = czytajPoczatek(plik, f.nazwa).slice(0, 2).toString("latin1") === "MZ"; } catch { mz = true; }
      if (mz) dodajZ([{ poziom: "yel", opis: `program udający wygaszacz ekranu: ${n}` }], n);
    } else if (/\.hta$/i.test(n)) dodajZ([{ poziom: "yel", opis: `nietypowy plik w paczce: ${n}` }], n);
    else if (/\.jar$/i.test(n)) wynik.opis.push(`program Java w paczce: ${n} (sprawdza go ClamAV)`);
    if (SKRYPTY.test(n) && f.rozmiar <= 1048576 && !f.haslo) {
      wynik.skrypty++;
      try { const o = ocenSkrypt(wyciagnijTekst(plik, f.nazwa)); dodajZ(o.znalezione, n); wynik.opis.push(...o.opis); } catch { /* nieczytelny – pomijamy */ }
    }
  }
  if (wynik.haslo) wynik.opis.push("archiwum na hasło – zawartości nie dało się sprawdzić");
  if (wynik.archiwa) wynik.opis.push(`w środku są kolejne archiwa (${wynik.archiwa}) – ich zawartość sprawdza tylko ClamAV`);
  if (wynik.exe) wynik.opis.push(`zawiera programy .exe/.dll (${wynik.exe}) – sprawdza je ClamAV`);
  wynik.opis = [...new Set(wynik.opis)];
  return wynik;
}

// ---------- MalwareBazaar (abuse.ch): czy ktoś już zgłosił ten plik jako złośliwy ----------
async function malwareBazaar(sha) {
  const r = await fetch("https://mb-api.abuse.ch/api/v1/", { method: "POST", headers: { "Auth-Key": process.env.MB_KLUCZ, "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ query: "get_info", hash: sha }), signal: AbortSignal.timeout(60000) });
  const d = await r.json().catch(() => ({}));
  if (d.query_status === "hash_not_found" || d.query_status === "no_results") return { wynik: "nieznany (dobrze)" };
  if (d.query_status === "ok") return { wynik: "ZNANY WIRUS", nazwa: (d.data?.[0]?.signature) || "?" };
  return { wynik: "błąd", opis: String(d.query_status || r.status) };
}
export const werdykt = w => {
  if (w.blad) return "✗";
  if (w.clam?.wynik === "ZAGROŻENIE" || w.mb?.wynik === "ZNANY WIRUS" || w.czujnik?.znalezione.some(z => z.poziom === "red")) return "🔴";
  if (w.czujnik?.znalezione.length || w.clam?.wynik !== "czysty") return "🟡";
  return "🟢";
};

// ---------- (1.3.22) kosz: które stare wersje z kopii na PC są zbędne (tylko wybór – niczego nie przenosi ani nie kasuje) ----------
// To samo spolszczenie = gra + autor + wydanie z nawiasu na końcu wersji (Steam / GOG…), także pod różnymi linkami. Zostaje najnowsza wersja
// i jedna poprzednia; kilka plików z tym samym numerem = jedna wersja (zostaje najnowszy plik). Bez numeru albo bez autora: tylko w obrębie jednego linku.
// blad = źródła listy z błędem ("kat" / "vet" / "bz"), maPliki(v) = czy pliki wersji są na dysku.
export function planKosza(kopia, lista, { blad = new Set(), maPliki = v => !v.brakPlikow } = {}) {
  const n = t => String(t || "").toLowerCase().replace(/\s+/g, " ").trim(), pusty = t => !/[\p{L}\p{N}]/u.test(t || "");
  const zrodlo = k => k.startsWith("vet:") ? "vet" : k.startsWith("bz:") ? "bz" : "kat", czas = v => Date.parse(v.data) || 0;
  const wpisy = Object.entries(kopia.wpisy || {}), zle = new Set(blad), kosz = [], pominiete = [];
  // pusta albo podejrzanie krótka lista ze źródła = traktujemy jak błąd (inaczej aktualne pliki wyglądałyby na stare)
  for (const z of ["kat", "vet", "bz"]) { const ile = (lista || []).filter(p => zrodlo(p.klucz) === z).length; if (!ile || ile < wpisy.filter(([k]) => zrodlo(k) === z).length / 2) zle.add(z); }
  const linki = new Set((lista || []).map(p => kluczLinku(p.link))), naLiscie = new Map((lista || []).map(p => [p.klucz, p]));
  const numer = w => { w = n(w); const d = w.match(/^\d{4}-\d\d-\d\d[ t\d:.z-]*$/); return d ? { typ: "data", t: w.match(/\d+/g).map(Number) } : /^v?\d+(\.\d+)*$/.test(w) ? { typ: "nr", t: w.match(/\d+/g).map(Number) } : null; };
  const wyzszy = (a, b) => { const x = numer(a), y = numer(b); if (!x || !y || x.typ !== y.typ) return false; for (let i = 0; i < Math.max(x.t.length, y.t.length); i++) { const r = (x.t[i] || 0) - (y.t[i] || 0); if (r) return r > 0; } return false; };
  const grupy = {};
  for (const [klucz, w] of wpisy) {
    const wersje = w.wersje || [], chronione = new Set(), p = naLiscie.get(klucz);
    // plik spod linku, który jest teraz na liście: najnowszy pod tym linkiem i ten, który odpowiada bieżącej wersji
    const najLink = {}; for (const v of wersje) { const u = kluczLinku(v.url); if (linki.has(u) && (!najLink[u] || czas(v) >= czas(najLink[u]))) najLink[u] = v; }
    for (const v of Object.values(najLink)) chronione.add(v);
    if (p) { const v = wersje.slice().reverse().find(x => x.wersja === p.wersja && kluczLinku(x.url) === kluczLinku(p.link)); if (v) chronione.add(v); }
    for (const v of wersje) {
      if (v.zostaw) continue;                              // przywrócona z kosza – nie liczy się i nie wraca do kosza
      const m = String(v.wersja || "").match(/^(.*?)((?:\s*\([^()]*\))*)\s*$/s), nr = n(m[1]);
      const id = [n(w.gra), n(w.autor), n(m[2]), pusty(nr) || pusty(w.gra) || pusty(w.autor) ? klucz : ""].join("|");
      (grupy[id] ||= []).push({ klucz, gra: w.gra, autor: w.autor, v, nr, chroniona: chronione.has(v), jest: maPliki(v) });
    }
  }
  for (const g of Object.values(grupy)) {
    g.sort((a, b) => czas(b.v) - czas(a.v));
    const mam = g.filter(x => x.jest); if (mam.length <= 2) continue;
    const pomin = powod => pominiete.push({ gra: g[0].gra, autor: g[0].autor, wersje: mam.map(x => x.v.wersja), powod });
    const z = g.map(x => zrodlo(x.klucz)).find(x => zle.has(x)); if (z) { pomin("źródło listy z błędem: " + z); continue; }
    if (!g[0].jest) { pomin("najnowsza wersja nie ma plików na dysku"); continue; }
    if (g[0].v.werdykt !== "🟢" || g[0].v.doSkanu) { pomin("najnowsza wersja nie jest 🟢 (" + (g[0].v.werdykt || "?") + ")"); continue; }
    const zostaja = [];
    for (const x of mam) {
      const taSama = !pusty(x.nr) && zostaja.some(y => y.nr === x.nr);
      if (!taSama && zostaja.length < 2) { zostaja.push(x); continue; }
      if (x.chroniona) continue;
      if (!czas(x.v)) { pomin("brak daty przy wersji " + x.v.wersja); continue; }
      // numer wyższy niż w wersji, która zostaje (np. starsza pobrana później) – nie zgadujemy, plik zostaje
      if (zostaja.some(y => wyzszy(x.nr, y.nr))) { pomin("wersja " + x.v.wersja + " ma wyższy numer niż ta, która zostaje"); continue; }
      kosz.push({ klucz: x.klucz, gra: x.gra, autor: x.autor, v: x.v });
    }
  }
  return { kosz, pominiete };
}

// ---------- przebieg ----------

// (2.12) samo pobieranie (wspólne dla chmury i programu na komputerze): pliki lądują w „folder”, nic nie jest uruchamiane.
// Zwraca { zrodlo, pliki: [{ sciezka, nazwa, rozmiar, sha256 }] }. Strona → szukamy na niej linku (najwyżej 2 przejścia).
// Błąd „strona bez linku” ma w e.strona opis strony (logowanie / captcha / linki), żeby było wiadomo, co zrobić ręcznie.
export async function pobierzPliki(link, folder, krok = 0, skad = undefined, info = {}) {
  const roz = rozwiaz(link);
  if (roz.blad) throw new Error(roz.blad);
  if (!info.zrodlo) info.zrodlo = roz.rodzaj;
  fs.mkdirSync(folder, { recursive: true });
  if (roz.mega || roz.folder) {                          // Mega / folder Drive / folder MediaFire: każdy plik osobno
    const pliki = roz.mega ? await (MEGA_NODE || SONDA ? sciagnijMegaNode(roz.adres, folder) : sciagnijMega(roz.adres, folder)) : await sciagnijFolder(roz, folder);
    return { zrodlo: info.zrodlo, pliki };
  }
  if (roz.pcloud) {
    const pr = await fetch(roz.pcloud, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(30000) }).then(x => x.json());
    if (pr.result !== 0 || !pr.hosts?.length || !pr.path) throw new Error(`pCloud: ${pr.error || "brak pliku (może to folder)"}`.slice(0, 120));
    roz.adres = `https://${pr.hosts[0]}${pr.path}`;
  }
  if (roz.github) return { zrodlo: info.zrodlo, pliki: await sciagnijGithub(roz, folder) };
  const cel = path.join(folder, "plik");
  const s = roz.megawrzuta ? await sciagnijMegawrzuta(roz.adres, folder) : roz.onedrive ? await sciagnijOneDrive(roz.adres, folder) : await sciagnij(roz.adres, cel, skad);
  if (s.html) {                                          // dostaliśmy stronę – spróbuj znaleźć na niej plik albo link do hostingu
    fs.rmSync(cel, { force: true });
    const kandydaci = linkiZeStrony(s.html, s.koniec).filter(x => x !== link && x !== s.koniec);
    const dalej = kandydaci[0];
    if (!dalej || krok >= 2) {
      const strona = { adres: s.koniec, linki: [...new Set([...String(s.html).matchAll(/(?:href|data-[\w-]*url)=["']([^"'#][^"']*)["']/gi)].map(m => m[1]).filter(x => /download|pobierz|wpdm|plik|file|dl=|mega|drive|dropbox|mediafire|zip|rar|7z/i.test(x)))].slice(0, 8),
        logowanie: /zaloguj|log ?in to download|please login|wp-login|members only/i.test(s.html), captcha: /captcha|turnstile|g-recaptcha/i.test(s.html) };
      const e = new Error(`${roz.rodzaj}: strona bez linku do pliku${strona.logowanie ? " (wymaga logowania?)" : ""}${strona.captcha ? " (captcha)" : ""}`);
      e.strona = strona; throw e;
    }
    let blad = null;
    for (const k of kandydaci.slice(0, 3)) {                       // gdy pierwszy link okaże się obrazkiem albo stroną – spróbuj następnego
      await spij(1500);
      try { return await pobierzPliki(k, folder, krok + 1, s.koniec, info); }
      catch (e) { blad = e; if (!/obrazek|strona bez linku|zamiast pliku|HTTP 4|plik usunięty|nie istnieje|pusty folder|Download failed|ENOENT/i.test(String(e.message || e))) throw e; }   // (17.12) martwy pierwszy link (np. stary Mega) – też następny
    }
    throw blad;
  }
  if (s.sonda) return { zrodlo: info.zrodlo, pliki: [{ nazwa: s.nazwa, rozmiar: s.rozmiar }] };
  // nazwa z serwera (bez znaków niedozwolonych w Windows) – w chmurze plik i tak jest od razu usuwany
  const nazwa = String(s.nazwa || "plik").replace(/[<>:"/\\|?*\x00-\x1f]+/g, "_").replace(/[. ]+$/, "").slice(0, 120) || "plik";
  const docel = path.join(folder, nazwa);
  if (docel !== cel) fs.renameSync(cel, docel);
  return { zrodlo: info.zrodlo, pliki: [{ sciezka: docel, nazwa: s.nazwa, rozmiar: s.rozmiar, sha256: s.sha256 }] };
}

// (3.12) GitHub: pliki (archiwa) z najnowszego wydania projektu – publiczne API, bez logowania. Gdy plików jest kilka, pierwszeństwo mają
// te z „pl / pol / spolszcz” w nazwie; inaczej bierzemy wszystkie archiwa (najwyżej 4). Projekt bez wydań = „strona bez linku do pliku”.
async function sciagnijGithub(roz, folder) {
  const api = async sc => { const r = await fetch(`https://api.github.com/repos/${roz.github}/${sc}`, { headers: { "user-agent": UA, accept: "application/vnd.github+json", ...(process.env.GITHUB_TOKEN ? { authorization: "Bearer " + process.env.GITHUB_TOKEN } : {}) }, signal: AbortSignal.timeout(30000) });
    if (r.status === 403 || r.status === 429) throw new Error("GitHub: limit zapytań – spróbuję później"); return r.ok ? await r.json() : null; };
  let wyd = await api(roz.tag ? `releases/tags/${encodeURIComponent(roz.tag)}` : "releases/latest");
  if (!wyd && !roz.tag) wyd = ((await api("releases?per_page=5")) || []).find(w => (w.assets || []).length) || null;   // same wydania „pre-release”
  let pliki = ((wyd && wyd.assets) || []).filter(a => ROZSZ.test(a.name) && a.state !== "starter");
  if (!pliki.length) throw new Error("GitHub: strona bez linku do pliku (projekt bez wydań z plikami)");
  const pl = pliki.filter(a => /(^|[^a-z])(pl|pol|polish|polski)([^a-z]|$)|spolszcz/i.test(a.name));
  pliki = (pl.length ? pl : pliki).slice(0, 4);
  if (SONDA) return pliki.map(a => ({ nazwa: a.name, rozmiar: a.size || 0 }));
  const out = [];
  for (const [i, a] of pliki.entries()) {
    if (a.size > MAKS_ROZMIAR) throw new Error(`plik za duży (${Math.round(a.size / 1048576)} MB)`);
    const tmp = path.join(folder, "plik" + i), s = await sciagnij(a.browser_download_url, tmp);
    if (s.html) { fs.rmSync(tmp, { force: true }); throw new Error("GitHub: zamiast pliku przyszła strona"); }
    const nazwa = String(a.name).replace(/[<>:"/\\|?*\x00-\x1f]+/g, "_").replace(/[. ]+$/, "").slice(0, 120) || "plik" + i, docel = path.join(folder, nazwa);
    fs.renameSync(tmp, docel); out.push({ sciezka: docel, nazwa: a.name, rozmiar: s.rozmiar, sha256: s.sha256 });
    await spij(1000);
  }
  return out;
}

// pobiera i sprawdza plik spod linku (chmura): ClamAV + czujnik, potem plik jest usuwany
async function skanuj(link, w, tmp) {
  const folder = path.join(tmp, "mega");
  try {
    const info = {};
    let wynik;
    try { wynik = await pobierzPliki(link, folder, 0, undefined, info); }
    catch (e) { if (!w.zrodlo && info.zrodlo) w.zrodlo = info.zrodlo; if (e.strona) w.strona = e.strona; throw e; }
    if (!w.zrodlo) w.zrodlo = wynik.zrodlo;
    const pliki = wynik.pliki;
    Object.assign(w, { plik: pliki.length === 1 ? pliki[0].nazwa : `${pliki.length} plików (${pliki.map(f => f.nazwa).slice(0, 3).join(", ")}${pliki.length > 3 ? "…" : ""})`,
      rozmiar: pliki.reduce((a, f) => a + f.rozmiar, 0), sha256: pliki.length === 1 ? pliki[0].sha256 : "" });
    if (pliki.length > 1 || /Mega|folder/.test(wynik.zrodlo)) w.pliki = pliki.map(({ nazwa, rozmiar, sha256 }) => ({ nazwa, rozmiar, sha256 }));   // jak dotąd: Mega i foldery zawsze z listą plików
    const clamy = pliki.map(f => clam(f.sciezka));
    w.clam = clamy.find(c => c.wynik === "ZAGROŻENIE") || clamy.find(c => c.wynik !== "czysty") || clamy[0];
    const cz = { znalezione: [], opis: [] };
    for (const f of pliki) {
      try { const c = czujnik(f.sciezka, f.nazwa); for (const z of c.znalezione) if (!cz.znalezione.some(y => y.opis === z.opis)) cz.znalezione.push(z); cz.opis.push(...c.opis); if (c.haslo) cz.haslo = true; }
      catch (e) { cz.znalezione.push({ poziom: "yel", opis: pliki.length > 1 ? `nie udało się zajrzeć do ${f.nazwa}` : "nie udało się zajrzeć do środka: " + String(e.message || e).slice(0, 80) }); }
    }
    cz.opis = [...new Set(cz.opis)]; w.czujnik = cz;
    if (process.env.MB_KLUCZ) for (const f of pliki) { try { const m = await malwareBazaar(f.sha256); if (!w.mb || m.wynik === "ZNANY WIRUS") w.mb = m; } catch (e) { if (!w.mb) w.mb = { wynik: "błąd", opis: String(e.message || e).slice(0, 80) }; } }
  } finally { fs.rmSync(folder, { recursive: true, force: true }); }
}

// (2.12) lista spolszczeń do sprawdzenia – wspólna dla chmury (main) i programu na komputerze (pc/app.mjs)
// zrodlo: "vet" | "bz" | "kat"; zwraca [{ klucz, gra, autor, wersja, link, pobierz?, zamiast? }]
export async function zbierzListe(ZRODLO, { TOM = null, ZAMIAST = {} } = {}) {
  let lista;
  if (ZRODLO === "kat") {
    // (16.12) KATALOG_ADRES: program na PC podaje adres świeżego katalogu ze strony (raw z GitHuba bywa 5 min nieaktualny)
    const r = await fetch(process.env.KATALOG_ADRES || KATALOG, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
    if (!r.ok) throw new Error(`katalog HTTP ${r.status}`);
    const widziane = new Set();
    // (2.12) oprócz głównego linku także kolejne spolszczenia tej samej gry (pole „spolszczenia”, np. druga ekipa) – strona gry
    // pokazuje plakietkę przy każdym z nich, a dotąd te były zawsze „Nie sprawdzone automatycznie”
    const wpis = (g, s) => ({ klucz: kluczLinku(s.link), gra: String(g.game || "").trim() + (g.platform ? ` [${g.platform}]` : ""), autor: String(s.author || "").trim(),
      wersja: String(s.ver || s.upd || "").trim().slice(0, 40), link: String(s.link || "").trim() });
    lista = (await r.json()).flatMap(g => [wpis(g, g), ...(Array.isArray(g.spolszczenia) ? g.spolszczenia.filter(s => s && s.link).map(s => wpis(g, s)) : [])])
      .map(p => {                                                           // TalesOfManiac: link do projektu (#projekt-x) → link „Pobierz” z danych strony (tom-dane.json)
        const t = p.link.match(/talesofmaniac\.pl\/?#projekt-([\w-]+)/i);
        if (t && TOM) { const g = TOM.find(x => x.id === t[1]); if (g && g.pobierz) p.pobierz = g.pobierz; }
        if (ZAMIAST[p.link]) { p.pobierz = ZAMIAST[p.link]; p.zamiast = true; }
        return p; })
      .filter(p => { if (!p.link || widziane.has(p.klucz)) return false; widziane.add(p.klucz);
        let h; try { h = new URL(p.pobierz || p.link).hostname.replace(/^www\./, ""); } catch { return false; }
        return !POMIN.test(h); });
  } else if (ZRODLO === "bz") {
    const r = await fetch(BZ_API, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
    if (!r.ok) throw new Error(`Bazarowe API HTTP ${r.status}`);
    const d = await r.json();
    lista = (Array.isArray(d) ? d : d.games || []).map(v => {
      let link = String(v.download_url || "").trim();
      if (link) { try { link = new URL(link, "https://bazarowespolszczenia.pl/").href; } catch { link = ""; } }
      return { klucz: `bz:${String(v.slug || "").toLowerCase()}`, gra: String(v.title || "").trim(), autor: String(v.author || "").trim(),
        wersja: String(v.version || v.last_update_at || v.updated_at || "").trim().slice(0, 40), link };
    }).filter(p => p.klucz !== "bz:" && p.link);
  } else {
    const r = await fetch(process.env.VET_ADRES || VET_API, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) });
    if (!r.ok) throw new Error(`Vet API HTTP ${r.status}`);
    const d = await r.json();
    lista = (Array.isArray(d) ? d : d.projects || []).map(v => {
      let linki = v.linki; if (typeof linki === "string") { try { linki = JSON.parse(linki); } catch { linki = []; } }
      return { klucz: `vet:${String(v.id)}`, gra: String(v.gra || "").trim(), autor: String(v.przygotowal?.nick || v.ekipa?.nazwa || "").trim(),
        wersja: String(v.wersja_tlumaczenia || "").trim(), link: String(v.link || "") || ((Array.isArray(linki) ? linki : []).find(l => l && l.url) || {}).url || "" };
    }).filter(p => p.klucz !== "vet:" && p.link);
  }
  return lista;
}

async function main() {
  const wyniki = fs.existsSync(PLIK_WYNIKOW) ? JSON.parse(fs.readFileSync(PLIK_WYNIKOW, "utf8")) : { pliki: {} };
  // źródło: VetSpolszczenia (domyślnie) albo Bazarowe Spolszczenia (29.11); AUTOR = tylko spolszczenia danego autora (np. bearded1305)
  const zr = (process.env.ZRODLO || "vet").toLowerCase();
  const ZRODLO = zr.startsWith("baz") ? "bz" : zr.startsWith("kat") ? "kat" : "vet";
  const AUTOR = String(process.env.AUTOR || "").trim().toLowerCase();
  const NAZWA_ZR = process.env.PLIK ? "Plik wgrany przez stronę" : ZRODLO === "bz" ? "Bazarowe Spolszczenia" : ZRODLO === "kat" ? "Katalog GryPoPolsku.pl" : "VetSpolszczenia";
  let TOM = null; try { TOM = JSON.parse(fs.readFileSync("tom-dane.json", "utf8")).gry || null; } catch { /* brak danych TalesOfManiac */ }
  // (2.12) pliki-zamiast.json: { "<link w katalogu, np. film na YouTube>": "<link do samego pliku>" } – gdy w katalogu musi zostać
  // strona/film, a plik leży gdzie indziej. Ściągamy plik spod drugiego linku, wynik zapisujemy pod linkiem z katalogu (plakietka na stronie).
  let ZAMIAST = {}; try { ZAMIAST = JSON.parse(fs.readFileSync("pliki-zamiast.json", "utf8")) || {}; } catch { /* brak pliku */ }
  // (15.12) PLIK = jeden plik wgrany przez stronę (funkcja „pliki-dev” uruchamia ten przebieg od razu po wgraniu) – bez katalogu;
  // wersja pusta = tarcza na stronie przyjmuje wynik przy każdym numerze wersji (nocny skan katalogu dopisze potem wersję)
  const PLIK = String(process.env.PLIK || "").trim();
  let lista = /^https:\/\/cdn\.grypopolsku\.pl\/\S+$/i.test(PLIK)
    ? [{ klucz: kluczLinku(PLIK), gra: String(process.env.PLIK_GRA || "").trim() || PLIK.split("/").slice(-2, -1)[0], autor: String(process.env.PLIK_AUTOR || "").trim(), wersja: "", link: PLIK, wymus: true }]
    : await zbierzListe(ZRODLO, { TOM, ZAMIAST });
  if (AUTOR) lista = lista.filter(p => p.autor.toLowerCase().includes(AUTOR));
  const TYLKO = String(process.env.LINK || "").trim().toLowerCase();               // np. „grajpopolsku.pl” – tylko linki z tym tekstem
  if (TYLKO) lista = lista.filter(p => p.link.toLowerCase().includes(TYLKO));
  const BEZ = String(process.env.BEZ || "").trim().toLowerCase();                   // np. „grajpopolsku.pl” – pomiń linki z tym tekstem
  if (BEZ) lista = lista.filter(p => !p.link.toLowerCase().includes(BEZ));

  const teraz = Date.now();
  const tenSamUrl = (a, b) => String(a || "").trim() === String(b || "").trim() || kluczLinku(a) === kluczLinku(b);   // (19.12) cdn → pliki = ten sam plik (kluczLinku je zrównuje)
  // (16.12) NOWE=1 – „zapas” za program na PC (funkcja Supabase „skan-zapas”, gdy PC milczy albo nie zdążył w 30 min):
  // tylko pliki, których nie sprawdził jeszcze nikt – ani chmura, ani PC (skan-pc.json) – pod tym linkiem i w tej wersji
  if (process.env.NOWE === "1") {
    let pc = {}; try { pc = JSON.parse(fs.readFileSync("skan-pc.json", "utf8")).pliki || {}; } catch { /* brak wyników z PC */ }
    const znany = (w, p) => w && tenSamUrl(w.url, p.link) && w.wersja === p.wersja;
    lista = lista.filter(p => !znany(wyniki.pliki[p.klucz], p) && !znany(pc[p.klucz], p));
  }
  const doZrobienia = lista.filter(p => {
    const w = wyniki.pliki[p.klucz];
    if (p.wymus) return true;                                                             // plik wgrany przez stronę – zawsze od razu
    if (!w || !tenSamUrl(w.url, p.link) || w.wersja !== p.wersja) return true;                    // nowy albo zmieniony plik
    if (p.zamiast && w.pobierz !== p.pobierz) return true;                                // zmieniony link do pliku w pliki-zamiast.json
    if ((w.blad || w.werdykt !== "🟢") && (w.skaner || 1) < WERSJA_SKANERA) return true;  // skaner się poprawił – błędy i 🟡/🔴 sprawdź od razu
    if (w.blad && /za duży|za dużo/.test(w.blad)) return false;                          // ponad 1 GB – to robota dla programu na komputerze, chmura nie próbuje
    if (w.blad && teraz - Date.parse(w.sprawdzono) > 30 * 864e5) return true;             // inny błąd – spróbuj raz w miesiącu (strona mogła się zmienić)
    return !w.blad && teraz - Date.parse(w.sprawdzono) > ODNOW_DNI * 864e5;
  }).slice(0, LIMIT);
  console.log(`${NAZWA_ZR}${AUTOR ? " (autor: " + AUTOR + ")" : ""}: ${lista.length} projektów z linkiem, w tym przebiegu sprawdzam ${doZrobienia.length}.`);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "skan-"));
  for (const p of doZrobienia) {
    const klucz = p.klucz, stary = wyniki.pliki[klucz] || {};
    const w = { gra: p.gra, autor: p.autor || undefined, wersja: p.wersja, url: p.link, ...(p.zamiast ? { pobierz: p.pobierz } : {}), sprawdzono: new Date().toISOString(), skaner: WERSJA_SKANERA };
    try {
      await skanuj(p.pobierz || p.link, w, tmp);
    } catch (e) { if (!(e && e.gotowe)) w.blad = String(e.message || e).slice(0, 160); }
    w.werdykt = werdykt(w);
    if (w.werdykt !== "🔴" && w.werdykt !== "✗" && (w.czujnik?.haslo || (w.czujnik?.opis || []).some(o => /archiwum na hasło/.test(o)))) { w.blad = "archiwum na hasło – nie da się zajrzeć do środka"; w.werdykt = "✗"; }
    await spij(4000);
    wyniki.pliki[klucz] = w;
    fs.writeFileSync(PLIK_WYNIKOW, JSON.stringify(wyniki, null, 1) + "\n");      // zapis po każdym pliku – przerwany przebieg nic nie traci
    console.log(`${w.werdykt} ${p.gra}: ${w.blad || `${w.plik} (${w.rozmiar < 1048576 ? Math.max(1, Math.round(w.rozmiar / 1024)) + " KB" : Math.round(w.rozmiar / 1048576) + " MB"}) · ClamAV: ${w.clam?.wynik}${w.clam?.nazwa ? " " + w.clam.nazwa : ""}`
      + ` · czujnik: ${w.czujnik?.znalezione?.length ? w.czujnik.znalezione.map(z => (z.poziom === "red" ? "‼ " : "") + z.opis).join("; ") : "nic podejrzanego"}`
      + (w.mb ? ` · MalwareBazaar: ${w.mb.wynik}` : "")
      + (w.czujnik?.opis?.length ? `\n     co robi: ${w.czujnik.opis.join("; ")}` : "")}`);
  }
  fs.rmSync(tmp, { recursive: true, force: true });

  // podsumowanie (widoczne w GitHub → Actions → przebieg)
  const klucze = new Set(lista.map(p => p.klucz));
  const wsz = Object.entries(wyniki.pliki).filter(([k]) => klucze.has(k)).map(([, w]) => w);
  const ile = f => wsz.filter(f).length;
  const md = [`## Skan plików – ${NAZWA_ZR}${AUTOR ? " – " + AUTOR : ""} (${dzis()})`, "",
    `- sprawdzone pliki: **${ile(w => !w.blad)}** z ${lista.length} projektów z linkiem`,
    `- 🟢 czysto: ${ile(w => w.werdykt === "🟢")}`,
    `- 🟡 do sprawdzenia: ${ile(w => w.werdykt === "🟡")}`,
    `- 🔴 zagrożenie: ${ile(w => w.werdykt === "🔴")}`,
    `- ✗ nie dało się sprawdzić: ${ile(w => w.blad)}`, "",
    "| | Gra | Co znaleziono | Co robi instalator |", "|---|---|---|---|",
    ...wsz.filter(w => w.werdykt !== "🟢").map(w => `| ${w.werdykt} | ${w.gra} | ${w.blad || [w.clam?.wynik !== "czysty" ? "ClamAV: " + w.clam?.wynik + (w.clam?.nazwa ? " " + w.clam.nazwa : "") : "", w.mb?.wynik === "ZNANY WIRUS" ? "MalwareBazaar: " + w.mb.nazwa : "", ...(w.czujnik?.znalezione || []).map(z => z.opis)].filter(Boolean).join("; ")} | ${(w.czujnik?.opis || []).join("; ")} |`)].join("\n");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + "\n");
  console.log("\n" + md);
}

function scal(inny) {          // node skan.mjs --scal <plik z GitHuba>: łączy wyniki, przy tym samym kluczu wygrywa nowsze sprawdzenie
  const a = JSON.parse(fs.readFileSync(PLIK_WYNIKOW, "utf8")), b = JSON.parse(fs.readFileSync(inny, "utf8"));
  for (const [k, w] of Object.entries(b.pliki || {})) { const m = a.pliki[k]; if (!m || Date.parse(w.sprawdzono || 0) > Date.parse(m.sprawdzono || 0)) a.pliki[k] = w; }
  fs.writeFileSync(PLIK_WYNIKOW, JSON.stringify(a, null, 1) + "\n"); console.log("Scalono wyniki:", Object.keys(a.pliki).length);
}
if (process.argv[2] === "--scal") scal(process.argv[3]);
else if (process.argv[1] && process.argv[1].endsWith("skan.mjs")) main().catch(e => { console.error("Skan:", e.message || e); process.exit(1); });
