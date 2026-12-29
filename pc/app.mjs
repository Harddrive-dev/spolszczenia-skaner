// GryPoPolsku.pl – „Kopia i skaner spolszczeń” (program na komputer z Windows, 2.12.2026)
// Robi kopię zapasową wszystkich spolszczeń z katalogu (+ VetSpolszczenia i Bazarowe) na dysku i sprawdza każdy plik:
//   ClamAV (lokalny demon clamd) + Microsoft Defender (MpCmdRun) + nasz czujnik skryptów (ten sam co w chmurze, skan.mjs).
// Wyniki idą na stronę: plik skan-pc.json w publicznym repozytorium spolszczenia-skaner (klucz GitHub tylko do tego repozytorium,
// zapisany zaszyfrowany przez Windows – DPAPI). Okno programu = strona w przeglądarce pod adresem 127.0.0.1 (tylko ten komputer).
// Pobranych plików NIGDY nie uruchamiamy – są tylko zapisywane, czytane przez antywirusy i odkładane do kopii.
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import { spawn, execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";

const execFileP = promisify(execFile);
const KAT = path.dirname(fileURLToPath(import.meta.url));
const WIN = process.platform === "win32";
const NARZ = process.env.GP_NARZEDZIA || path.join(KAT, "narzedzia");
const SKAN_MJS = fs.existsSync(path.join(KAT, "skan.mjs")) ? path.join(KAT, "skan.mjs") : path.join(KAT, "..", "skan.mjs");
const S = await import(pathToFileURL(SKAN_MJS).href);
const WERSJA = "1.3.25 (29.12.2026)";
const UA = "SpolszczeniaBot/1.0 (+https://grypopolsku.pl)";
const RAW = process.env.GP_RAW || "https://raw.githubusercontent.com/Harddrive-dev/spolszczenia-skaner/main";
const KATALOG = process.env.GP_KATALOG || "https://raw.githubusercontent.com/Harddrive-dev/Spolszczenia/main/spolszczenia.json";
const REPO = "Harddrive-dev/spolszczenia-skaner";
const PLIK_USTAWIEN = path.join(KAT, "ustawienia.json");
const PLIK_PC = path.join(KAT, "skan-pc.json");          // wyniki z tego komputera (kopia lokalna tego, co idzie na stronę)
const POBRANE = process.env.GP_POBRANE || path.join(os.homedir(), "Downloads");
const PORT = +process.env.GP_PORT || 47123;
const CLAM_PORT = +process.env.GP_CLAM_PORT || 3310;
const GB = 1073741824, MB = 1048576;
const spij = ms => new Promise(r => setTimeout(r, ms));
const teraz = () => new Date().toISOString();
const czytajJson = (p, d) => { try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return d; } };
const zapiszJson = (p, o) => { const t = p + ".tmp"; fs.writeFileSync(t, JSON.stringify(o, null, 1) + "\n"); fs.renameSync(t, p); };
// nazwa folderu bez znaków, których Windows nie pozwala użyć
// (1.3.5) kropki i spacje z końca usuwamy PO skróceniu do 80 znaków – Windows je obcina, a program szukał potem folderu z kropką (Unicorn Overlord pobierany w kółko)
const bezKropki = t => String(t || "").replace(/[. ]+$/, "");
const bezpieczna = (t, d = "bez nazwy") => bezKropki(String(t || "").replace(/[<>:"/\\|?*\x00-\x1f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 80)) || d;
const rozm = b => b >= GB ? (b / GB).toFixed(1).replace(".", ",") + " GB" : b >= MB ? Math.round(b / MB) + " MB" : Math.max(1, Math.round((b || 0) / 1024)) + " KB";

// ---------- stan programu ----------
const UST = czytajJson(PLIK_USTAWIEN, {});                 // { kopia: "D:\\Kopia spolszczeń", klucz: "<zaszyfrowany>" }
const ST = {
  lista: [], listaBlad: "", listaKiedy: 0,
  chmura: {},                                                // wyniki skanera w chmurze (skan-wyniki.json) – podpowiedź, co trzeba robić ręcznie
  pc: czytajJson(PLIK_PC, { pliki: {} }),                    // wyniki z tego komputera
  kopia: { wpisy: {}, proby: {} },                          // indeks kopii (kopia.json w folderze kopii)
  dziala: false, stop: false, praca: null, sesja: new Set(), pilne: [],   // pilne = „Pobierz teraz” (na początek kolejki)
  reczne: null,                                              // { klucz, od, pliki: { nazwa: { rozmiar, stabilny } } }
  clam: { stan: "przygotowanie", opis: "Czekam…" }, defender: { stan: "?", opis: "" }, github: { stan: "?", opis: "" },
  kopiowanie: null, log: [], doWyslania: 0, wyslano: 0, ostatnieWyslanie: 0,
};
function log(t, rodzaj = "") { const w = { t: new Date().toLocaleTimeString("pl-PL"), tekst: t, rodzaj }; ST.log.unshift(w); ST.log.length = Math.min(ST.log.length, 300); console.log(`[${w.t}] ${t}`); }
const zapiszUst = () => zapiszJson(PLIK_USTAWIEN, UST);
const folderKopii = () => UST.kopia || "";
const plikKopii = () => path.join(folderKopii(), "kopia.json");
function wczytajKopie() { ST.kopia = folderKopii() ? czytajJson(plikKopii(), { wersja: 1, wpisy: {}, proby: {} }) : { wpisy: {}, proby: {} }; ST.kopia.wpisy ||= {}; ST.kopia.proby ||= {}; ST.kopia.kosz ||= []; naprawKosz(); }
function zapiszKopie() {
  if (!folderKopii()) return;
  zapiszJson(plikKopii(), ST.kopia);
  const opis = path.join(folderKopii(), "Co to jest.txt");
  if (!fs.existsSync(opis)) fs.writeFileSync(opis, "Kopia zapasowa spolszczeń z katalogu GryPoPolsku.pl\r\nZrobiona programem „Kopia i skaner spolszczeń”.\r\n\r\n" +
    "Każda gra ma swój folder, w nim folder „autor – wersja” z oryginalnymi plikami (tak jak udostępnił je autor).\r\n" +
    "Spis wszystkiego: kopia.json. Folder można przenieść na inny dysk – program tylko trzeba wtedy wskazać nowe miejsce.\r\n" +
    "Te pliki są tylko do kopii – nie udostępniamy ich bez zgody autorów.\r\n");
}

// ---------- DPAPI: klucz GitHub zaszyfrowany kontem Windows (nie da się go odczytać na innym komputerze ani innym koncie) ----------
function dpapi(tryb, tekst) {
  if (!WIN) return tryb === "chron" ? "plain:" + Buffer.from(tekst).toString("base64") : Buffer.from(String(tekst).replace(/^plain:/, ""), "base64").toString();
  const ps = tryb === "chron"
    ? "[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($env:GP_T),$null,'CurrentUser'))"
    : "[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($env:GP_T),$null,'CurrentUser'))";
  return execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", "Add-Type -AssemblyName System.Security; " + ps],
    { env: { ...process.env, GP_T: tekst }, encoding: "utf8", windowsHide: true }).trim();
}
let KLUCZ = "";
try { if (UST.klucz) KLUCZ = dpapi("odkryj", UST.klucz); } catch { KLUCZ = ""; }

// ---------- lista spolszczeń (to samo co w chmurze: katalog + VetSpolszczenia + Bazarowe) ----------
const RECZNE_HOSTY = /(^|\.)(nexusmods\.com|curseforge\.com)$/i;    // tylko po zalogowaniu – zawsze ręcznie
async function wczytajListe() {
  log("Pobieram listę spolszczeń (katalog, VetSpolszczenia, Bazarowe)…");
  let ZAMIAST = {}; try { const r = await fetch(RAW + "/pliki-zamiast.json", { signal: AbortSignal.timeout(30000) }); if (r.ok) ZAMIAST = await r.json(); } catch { /* bez */ }
  const lista = [], bledy = [], zrBlad = new Set();
  for (const zr of ["kat", "vet", "bz"]) {
    try { lista.push(...(await S.zbierzListe(zr, { ZAMIAST })).map(p => ({ ...p, zr }))); }
    catch (e) {
      // (1.3.11) źródło chwilowo nie działa (17.12: Bazarowe „fetch failed”) – zostaje jego poprzednia lista, zamiast „gubić” setki pozycji
      const stare = (ST.lista || []).filter(p => p.zr === zr && !p.tylkoRecznie); lista.push(...stare); zrBlad.add(zr);
      bledy.push(`${zr === "kat" ? "katalog" : zr === "vet" ? "VetSpolszczenia" : "Bazarowe"}: ${e.message || e}${stare.length ? ` (zostaje poprzednia lista: ${stare.length})` : ""}`);
    }
  }
  // Nexus Mods / CurseForge: w chmurze pomijane (logowanie) – tu na liście „ręcznie”
  try {
    const kat = await (await fetch(KATALOG, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(60000) })).json();
    const juz = new Set(lista.map(p => p.klucz)), lnd = new Set();
    for (const g of kat) for (const s of [g, ...(Array.isArray(g.spolszczenia) ? g.spolszczenia : [])]) {
      const link = String(s && s.link || "").trim(); let h = ""; try { h = new URL(link).hostname; } catch { continue; }
      if (s.lnd && String(s.lnd).trim() === link) lnd.add(link);   // (1.3.12) admin zaznaczył „Link nie działa” – nie pobieramy, nie sprawdzamy, nie zgłaszamy
      const k = S.kluczLinku(link);
      if (RECZNE_HOSTY.test(h) && !juz.has(k)) { juz.add(k); lista.push({ klucz: k, gra: String(g.game || "").trim() + (g.platform ? ` [${g.platform}]` : ""), autor: String(s.author || "").trim(), wersja: String(s.ver || s.upd || "").trim().slice(0, 40), link, zr: "kat", tylkoRecznie: true }); }
    }
    ST.lnd = lnd;
  } catch { zrBlad.add("kat"); /* bez Nexusa (i bez nowej listy „Link nie działa” – zostaje poprzednia) */ }
  await okLaduj(true);
  if (!lista.length) throw new Error(bledy.join("; ") || "pusta lista");
  ST.lista = lista; ST.zrBlad = zrBlad; ST.listaBlad = bledy.join("; "); ST.listaKiedy = Date.now();
  try { const r = await fetch(RAW + "/skan-wyniki.json", { signal: AbortSignal.timeout(60000) }); if (r.ok) ST.chmura = (await r.json()).pliki || {}; } catch { /* bez podpowiedzi z chmury */ }
  log(`Lista gotowa: ${lista.length} spolszczeń.${bledy.length ? " Uwaga: " + bledy.join("; ") : ""}`);
  const zm = lista.filter(p => { const v = wersjaWKopii(p); return v && !v.brakPlikow && zmienionyUZrodla(p, v); });
  if (zm.length) log(`🔄 Chmura wykryła podmieniony plik u źródła (${zm.length}): ${zm.slice(0, 5).map(p => p.gra).join(", ")}${zm.length > 5 ? "…" : ""} – pobiorę ponownie przy „Start”, poprzednie zostają w archiwum.`, "uw");
}

// ---------- w jakim stanie jest spolszczenie ----------
// kopia = jest w kopii (ta sama wersja i link); czeka = do pobrania automatycznie; reczne = trzeba pobrać w przeglądarce;
// duze = ponad 1 GB (czeka na zgodę); nie_dziala = martwy link; blad = inny błąd (program spróbuje jeszcze raz przy następnym starcie)
const BLAD_RECZNE = /strona bez linku|captcha|logowania|HTTP 403|obrazek|zamiast pliku|nie da się pobrać pliku|link Mega bez klucza/i;
const BLAD_DUZE = /za duży|za dużo danych/i;
// (1.3.19) megawrzuta.pl: pobierana sama, także pliki ponad 1 GB (decyzja właściciela 27.12). Ucięty plik albo brak miejsca na dysku = ponowna próba
// po 6 h (ucięty najwyżej 5 razy). Stary błąd „strona: … (captcha)” sprzed 1.3.19 był fałszywy (captcha jest tam tylko przy „Zgłoś transfer”).
const zMegawrzuty = p => /^https?:\/\/(www\.)?megawrzuta\.pl\/(?:(?:pl|en)\/)?[\w-]{4,}\/?(?:[?#]|$)/i.test(p.pobierz || p.link || "");
// (1.3.21) OneDrive (publiczne linki) – te same zasady co megawrzuta.pl: samo, także duże pliki, zapas miejsca, ponowne próby
const zOneDrive = p => /^https?:\/\/(www\.)?(1drv\.ms|onedrive\.live\.com)\//i.test(p.pobierz || p.link || "");
const samDuzy = p => zMegawrzuty(p) || zOneDrive(p);
const BLAD_NIEPELNY = /niepełny plik/i, BLAD_MIEJSCE = /za mało miejsca na dysku/i, PONOW_CO = +process.env.GP_PONOW_CO || 6 * 3600e3, ZAPAS = 20 * GB;
// (1.2.1) Mega daje za darmo tylko kilka GB na kilka godzin (błąd 509). Taki plik nie idzie do „Błędów” – czeka, a program sam próbuje co godzinę.
const BLAD_LIMIT = /HTTP 509|over ?quota|bandwidth limit|limit transferu/i;
const LIMIT_PRZERWA = 60 * 60000;
const zMega = p => /^https?:\/\/(www\.)?mega(\.co)?\.nz\//i.test(p.link || "");
const wstrzymany = p => Date.now() < (ST.megaDo || 0) && (zMega(p) || BLAD_LIMIT.test(ST.kopia.proby[p.klucz]?.blad || ""));
const BLAD_MARTWY = /HTTP 404|HTTP 410|pusty folder|brak dostępu|ERROR: Download failed for|plik usunięty|File not found|ENOTFOUND|zły adres/i;   // (2.12) „chunk download failed” (megatools, certyfikat) to nie martwy link
// (1.3.12) decyzje admina z Pulpitu → Linki. ST.lnd = linki z ptaszkiem „Link nie działa” w katalogu (pole lnd),
// ST.ok = tabela Supabase linki_ok { link: kiedy kliknięto „✓ Działa – odrzuć” }. Odrzucony link nie wraca na stronę przez 14 dni;
// jeśli po tym czasie dalej nie działa – wraca z dopiskiem „nadal nie działa” (nadal: true).
ST.lnd = new Set(); ST.ok = {}; let okKiedy = 0;
const NADAL = 14 * 864e5;
async function okLaduj(teraz_) {
  if (!teraz_ && Date.now() - okKiedy < 10 * 60000) return;
  try {
    const r = await fetch(SB_URL + "/rest/v1/linki_ok?select=u,t&limit=5000", { headers: { apikey: SB_KLUCZ, Authorization: "Bearer " + SB_KLUCZ }, signal: AbortSignal.timeout(30000) });
    if (!r.ok) return;
    const m = {}; for (const x of await r.json()) if (x && x.u) m[x.u] = Date.parse(x.t) || 0;
    ST.ok = m; okKiedy = Date.now();
  } catch { /* zostaje poprzednia lista */ }
}
const okT = link => ST.ok[link] || 0;
function ponowPoOk(p, pr) {
  const o = okT(p.link); if (!o) return false;
  const k = Date.parse(pr.kiedy) || 0;
  return k < o || Date.now() - k > NADAL;
}
// czy błąd z chwili t pokazać na stronie: null = nie (odrzucony, 14 dni spokoju), {} = tak, { nadal: true } = tak, mimo odrzucenia
function okFiltr(link, t) {
  const o = okT(link); if (!o) return {};
  return (Date.parse(t) || 0) > o + NADAL ? { nadal: true } : null;
}
// (19.12) pliki spolszczeń przeniesione z cdn.grypopolsku.pl na pliki.grypopolsku.pl (osobny bucket, te same pliki) – nie pobieramy ich drugi raz
const tenSamUrl = (a, b) => { const n = u => String(u || "").trim().replace(/^https:\/\/pliki\.grypopolsku\.pl\//, "https://cdn.grypopolsku.pl/"); return n(a) === n(b); };
function wersjaWKopii(p) {
  const k = ST.kopia.wpisy[p.klucz]; if (!k) return null;
  return (k.wersje || []).slice().reverse().find(v => tenSamUrl(v.url, p.link) && v.wersja === p.wersja) || null;   // najnowsza (po podmianie pliku jest ich kilka)
}
// (2.12) chmura co 30 dni pobiera plik spod tego samego linku. Inny odcisk niż w kopii = autor podmienił plik → pobierz jeszcze raz
// (stary zostaje w archiwum). v.chm = odcisk z chmury zapamiętany przy pobieraniu – gdy strona za każdym razem daje inny plik, nie kręcimy się w kółko.
const odciskiChmury = c => (c && !c.blad ? (Array.isArray(c.pliki) && c.pliki.length ? c.pliki.map(f => f.sha256) : [c.sha256]).filter(Boolean).sort().join(",") : "");
function zmienionyUZrodla(p, v) {
  const c = ST.chmura[p.klucz]; if (!c || c.url !== p.link || c.blad) return false;
  const oc = odciskiChmury(c), my = (v.pliki || []).map(f => f.sha256).filter(Boolean).sort().join(",");
  if (!oc || !my || oc === my || v.chm === oc) return false;
  if (!(Date.parse(c.sprawdzono || 0) > Date.parse(v.data || 0))) return false;      // chmura sprawdzała przed naszym pobraniem
  if (ST.pc.pliki[p.klucz]?.zrodlo === "pobrane ręcznie") return false;               // plik wybrany ręcznie – nie podmieniamy sami
  return true;
}
function stan(p) {
  if (ST.praca && ST.praca.klucz === p.klucz) return "praca";
  const v = wersjaWKopii(p);
  if (v && !v.brakPlikow) return zmienionyUZrodla(p, v) && !ST.sesja.has(p.klucz) ? "czeka" : "kopia";
  if (ST.lnd.has(p.link)) return "nie_dziala";                  // (1.3.12) oznaczony na stronie „Link nie działa” – czekamy na nowy link
  const pr = ST.kopia.proby[p.klucz];
  if (pr && tenSamUrl(pr.url, p.link) && pr.wersja === p.wersja && (pr.pobierz || "") === (p.pobierz || "")) {   // (1.2.4) inny link do pliku (pliki-zamiast.json) = próbujemy od nowa
    if (pr.recznie) return "reczne";
    if (samDuzy(p) && /^strona: /.test(pr.blad || "")) return "czeka";                         // (1.3.19, 1.3.21) błąd ze starej wersji – teraz umiemy pobrać
    if (BLAD_MIEJSCE.test(pr.blad) || (BLAD_NIEPELNY.test(pr.blad) && (pr.n || 1) < 5)) return Date.now() - (Date.parse(pr.kiedy) || 0) > PONOW_CO ? "czeka" : "blad";
    if (BLAD_NIEPELNY.test(pr.blad)) return "blad";
    if (BLAD_DUZE.test(pr.blad)) return "duze";
    if (BLAD_RECZNE.test(pr.blad)) return "reczne";
    if (ponowPoOk(p, pr)) return "czeka";   // (1.3.12) admin: „✓ Działa – odrzuć” → próbujemy jeszcze raz (potem co 14 dni)
    if (BLAD_MARTWY.test(pr.blad)) return "nie_dziala";
    if (BLAD_LIMIT.test(pr.blad)) return "czeka";               // (1.2.1) limit transferu Mega – próbujemy znowu co godzinę (patrz wstrzymany())
    return ST.sesja.has(p.klucz) ? "blad" : "czeka";            // inny błąd – jedna próba na uruchomienie programu
  }
  if (p.tylkoRecznie) return "reczne";
  const c = ST.chmura[p.klucz];
  if (c && tenSamUrl(c.url, p.link) && c.blad && /captcha|logowania/i.test(c.blad) && !(samDuzy(p) && !/^(Megawrzuta|OneDrive): /.test(c.blad))) return "reczne";   // chmura już wie, że tu jest captcha – nie męczymy strony
  return "czeka";
}
function werdyktPc(w) {
  if (w.blad) return "✗";
  const av = [w.clam, w.defender].filter(x => x && (x.wynik === "czysty" || x.wynik === "ZAGROŻENIE"));
  if (!av.length) return "✗";                                   // żaden antywirus nie zadziałał – nie ma czego pokazać
  if (w.clam?.wynik === "ZAGROŻENIE" || (w.defender?.wynik === "ZAGROŻENIE" && !w.defender.lagodne) || w.czujnik?.znalezione?.some(z => z.poziom === "red")) return "🔴";
  if (w.defender?.wynik === "ZAGROŻENIE" || w.czujnik?.znalezione?.length || (w.clam && w.clam.wynik !== "czysty") || (w.defender && w.defender.wynik !== "czysty")) return "🟡";
  return "🟢";
}

// ---------- ClamAV: własny demon clamd na tym komputerze (baza wirusów wczytana raz) ----------
const CLAM_DIR = path.join(NARZ, "clamav"), CLAM_BAZA = path.join(NARZ, "clamav-baza");
let CLAMD = null;
function clamPing() {
  return new Promise(res => {
    const s = net.connect(CLAM_PORT, "127.0.0.1"); let out = "";
    const kon = v => { s.destroy(); res(v); };
    s.setTimeout(3000, () => kon(false)); s.on("error", () => kon(false));
    s.on("connect", () => s.write("zPING\0")); s.on("data", d => { out += d; if (/PONG/.test(out)) kon(true); }); s.on("end", () => kon(/PONG/.test(out)));
  });
}
async function przygotujClam() {
  if (await clamPing()) { ST.clam = { stan: "ok", opis: "działa" }; return; }
  const exe = n => path.join(CLAM_DIR, n + (WIN ? ".exe" : ""));
  if (!fs.existsSync(exe("clamd"))) { ST.clam = { stan: "brak", opis: "brak ClamAV w folderze narzedzia – uruchom program przez Uruchom.bat" }; return; }
  fs.mkdirSync(CLAM_BAZA, { recursive: true });
  const fc = path.join(NARZ, "freshclam.conf"), cd = path.join(NARZ, "clamd.conf");
  fs.writeFileSync(fc, `DatabaseDirectory ${CLAM_BAZA}\nDatabaseMirror database.clamav.net\nUpdateLogFile ${path.join(NARZ, "freshclam.log")}\n`);
  fs.writeFileSync(cd, `TCPSocket ${CLAM_PORT}\nTCPAddr 127.0.0.1\nDatabaseDirectory ${CLAM_BAZA}\nLogFile ${path.join(NARZ, "clamd.log")}\n` +
    "MaxFileSize 2000M\nMaxScanSize 4000M\nStreamMaxLength 2000M\nMaxRecursion 20\nMaxFiles 50000\nMaxThreads 2\n");
  const baza = fs.readdirSync(CLAM_BAZA).filter(n => /\.(cvd|cld)$/.test(n));
  const stara = !baza.length || Date.now() - Math.max(...baza.map(n => fs.statSync(path.join(CLAM_BAZA, n)).mtimeMs)) > 20 * 3600e3;
  if (stara) {
    ST.clam = { stan: "praca", opis: baza.length ? "aktualizuję bazę wirusów…" : "pobieram bazę wirusów (ok. 250 MB, pierwszy raz kilka minut)…" };
    log("ClamAV: " + ST.clam.opis);
    try { await execFileP(exe("freshclam"), [`--config-file=${fc}`, "--stdout"], { timeout: 30 * 60000, windowsHide: true, maxBuffer: 16 << 20 }); }
    catch (e) { log("ClamAV: aktualizacja bazy nie wyszła – " + String(e.stdout || e.message).trim().split("\n").pop().slice(0, 160), "uw"); }
  }
  if (!fs.readdirSync(CLAM_BAZA).some(n => /\.(cvd|cld)$/.test(n))) { ST.clam = { stan: "blad", opis: "brak bazy wirusów (freshclam nie pobrał) – spróbuj uruchomić program jeszcze raz" }; return; }
  ST.clam = { stan: "praca", opis: "wczytuję bazę wirusów (ok. 1 minuty)…" };
  CLAMD = spawn(exe("clamd"), [`--config-file=${cd}`], { stdio: "ignore", windowsHide: true });
  CLAMD.on("exit", c => { if (ST.clam.stan !== "koniec") { ST.clam = { stan: "blad", opis: `ClamAV się zamknął (kod ${c}) – zajrzyj do narzedzia\\clamd.log` }; log(ST.clam.opis, "uw"); } CLAMD = null; });
  for (let i = 0; i < 120; i++) { await spij(2000); if (await clamPing()) { ST.clam = { stan: "ok", opis: "działa" }; log("ClamAV gotowy."); return; } if (!CLAMD) return; }
  ST.clam = { stan: "blad", opis: "ClamAV nie odpowiada" };
}
// (1.3.15) skan ClamAV PRZERWANY (zerwane połączenie, ClamAV zamknięty, wyłączenie komputera) ≠ wynik. Taki „błąd” nie daje żółtej tarczy:
// zostaje poprzedni wynik (albo sam Defender), a plik jest sprawdzany jeszcze raz, gdy ClamAV znów działa (dokonczClam, co 10 min).
// Prawdziwe powody żółtej zostają: plik > 2 GB, archiwum na hasło, coś podejrzanego w środku.
const CLAM_PRZERW = /ECONNRESET|ECONNREFUSED|ECONNABORTED|EPIPE|ETIMEDOUT|brak odpowiedzi|za długo|nie działa|przerwane/i;
const clamNiepelny = c => !!c && (c.wynik === "brak" || (c.wynik === "błąd" && CLAM_PRZERW.test(c.opis || "")));
// INSTREAM: plik wysyłany kawałkami do clamd (bez ścieżek – działa też z polskimi znakami w nazwach)
function clamSkanuj(plik) {
  return new Promise(res => {
    let out = "", koniec = false;
    const s = net.connect(CLAM_PORT, "127.0.0.1");
    const kon = v => { if (koniec) return; koniec = true; s.destroy(); res(v); };
    s.setTimeout(20 * 60000, () => kon({ wynik: "błąd", opis: "ClamAV: za długo" }));
    s.on("error", e => kon(/FOUND/.test(out) ? wynikClam(out) : { wynik: "błąd", opis: "ClamAV: " + (e.code || e.message) }));
    s.on("data", d => { out += d; if (out.includes("\0")) kon(wynikClam(out)); });
    s.on("end", () => kon(wynikClam(out)));
    s.on("connect", async () => {
      try {
        s.write("zINSTREAM\0");
        for await (const k of fs.createReadStream(plik, { highWaterMark: 1 << 20 })) {
          if (koniec) return;
          const d = Buffer.alloc(4); d.writeUInt32BE(k.length);
          if (!s.write(Buffer.concat([d, k]))) await new Promise(r => s.once("drain", r));
        }
        s.write(Buffer.alloc(4));
      } catch (e) { kon({ wynik: "błąd", opis: "ClamAV: " + String(e.message || e).slice(0, 80) }); }
    });
  });
}
// (1.2.7, 5.12) Pliki większe niż 2 GB: ClamAV ich nie przyjmuje (limit 2 GB). Archiwum rozpakowujemy 7-Zipem do folderu
// tymczasowego obok kopii i sprawdzamy ClamAV-em każdy plik ze środka (archiwum w archiwum też – do 3 poziomów). Nic nie jest uruchamiane;
// folder tymczasowy jest kasowany zaraz po skanie. Najgorszy wynik wygrywa (zagrożenie > błąd > czysty).
const ARCH = /\.(zip|rar|7z|tar|gz|tgz|bz2|xz|001)$/i, CLAM_MAX = +process.env.GP_CLAM_MAX || 1.95e9;
const SZ = (() => { for (const k of ["7z", "7zz"]) { try { execFileSync(k, ["i"], { stdio: "ignore", windowsHide: true }); return k; } catch { /* brak */ } } return ""; })();
function plikiW(dir) { const o = []; for (const e of fs.readdirSync(dir, { withFileTypes: true })) { const x = path.join(dir, e.name); if (e.isDirectory()) o.push(...plikiW(x)); else if (e.isFile()) o.push(x); } return o; }
async function clamSkanujGleboko(plik, poziom = 0) {
  let rozm = 0; try { rozm = fs.statSync(plik).size; } catch { /* niżej */ }
  if (rozm <= CLAM_MAX) {
    // (1.3.15) chwilowe zerwanie połączenia z ClamAV (18.12: Alice: Madness Returns – „ECONNRESET” = żółta tarcza) – próbujemy jeszcze 2 razy;
    // gdy ClamAV się zamknął – uruchamiamy go od nowa (ok. 1 minuty)
    let r = await clamSkanuj(plik);
    for (let i = 0; i < 2 && clamNiepelny(r) && !ST.stop; i++) {
      await spij(10000);
      if (!(await clamPing())) { if (!CLAMD) { log("ClamAV przestał odpowiadać – uruchamiam go ponownie."); await przygotujClam(); } else await spij(30000); }
      r = await clamSkanuj(plik);
    }
    return r;
  }
  const zaDuzy = { wynik: "błąd", opis: "ClamAV: plik większy niż 2 GB – sprawdza go tylko Defender" };
  if (!SZ || !ARCH.test(plik) || poziom >= 3) return zaDuzy;
  const baza = folderKopii() || os.tmpdir();
  let wolne = 0; try { const st = fs.statfsSync(baza); wolne = st.bavail * st.bsize; } catch { /* brak */ }
  if (wolne && wolne < rozm * 2.5) return { wynik: "błąd", opis: "ClamAV: za mało miejsca na dysku, żeby rozpakować duże archiwum – sprawdza go tylko Defender" };
  const tmp = path.join(baza, "_rozpakowane", crypto.randomBytes(4).toString("hex"));
  fs.mkdirSync(tmp, { recursive: true });
  if (ST.praca) ST.praca.etap = `ClamAV: rozpakowuję duże archiwum (${(rozm / 1e9).toFixed(1)} GB) i sprawdzam pliki ze środka…`;
  try {
    try { await execFileP(SZ, ["x", "-y", "-p-", "-bd", "-o" + tmp, plik], { timeout: 3 * 3600e3, windowsHide: true, maxBuffer: 64 << 20 }); }
    catch (e) { const t = String(e.stdout || "") + String(e.stderr || ""); return { wynik: "błąd", opis: /password|hasł|Wrong password|encrypted/i.test(t) ? "ClamAV: archiwum na hasło – nie da się zajrzeć do środka" : "ClamAV: nie udało się rozpakować dużego archiwum (" + (t.trim().split("\n").pop() || e.message || "").slice(0, 80) + ")" }; }
    const lista = plikiW(tmp);
    if (!lista.length) return { wynik: "błąd", opis: "ClamAV: duże archiwum jest puste po rozpakowaniu" };
    let blad = null, n = 0;
    for (const f of lista) {
      if (ST.stop) return { wynik: "błąd", opis: "ClamAV: przerwane" };
      const r = await clamSkanujGleboko(f, poziom + 1); n++;
      if (r.wynik === "ZAGROŻENIE") return { ...r, nazwa: r.nazwa + " (w środku: " + path.relative(tmp, f).slice(0, 80) + ")" };
      if (r.wynik !== "czysty" && !blad) blad = { ...r, opis: (r.opis || "ClamAV: błąd") + " – plik w środku: " + path.relative(tmp, f).slice(0, 80) };
    }
    return blad || { wynik: "czysty", opis: `sprawdzone po rozpakowaniu (${n} plików ze środka)` };
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}
function wynikClam(out) {
  out = String(out).replace(/\0/g, "").trim();
  const m = out.match(/stream:\s*(.+?)\s+FOUND/); if (m) return { wynik: "ZAGROŻENIE", nazwa: m[1] };
  if (/stream:\s*OK/.test(out)) return { wynik: "czysty" };
  if (/size limit exceeded/i.test(out)) return { wynik: "błąd", opis: "ClamAV: plik większy niż 2 GB – sprawdza go tylko Defender" };
  return { wynik: "błąd", opis: "ClamAV: " + (out || "brak odpowiedzi").slice(0, 100) };
}

// ---------- Microsoft Defender (MpCmdRun) – tylko skanowanie, bez usuwania (-DisableRemediation) ----------
function mpcmd() {
  const c = [];
  const pd = path.join(process.env.ProgramData || "C:\\ProgramData", "Microsoft", "Windows Defender", "Platform");
  try { for (const d of fs.readdirSync(pd).sort((a, b) => b.localeCompare(a, "en", { numeric: true }))) c.push(path.join(pd, d, "MpCmdRun.exe")); } catch { /* brak */ }
  c.push(path.join(process.env.ProgramFiles || "C:\\Program Files", "Windows Defender", "MpCmdRun.exe"));
  return c.find(x => fs.existsSync(x)) || "";
}
// (1.3.18, 20.12 – decyzja właściciela) Microsoft Defender WYŁĄCZONY w programie: pliki sprawdza tylko ClamAV + czujnik skryptów.
// Powód: fałszywe alarmy „po reputacji” (GTA 1 DRE 2.03 – Trojan:Win32/Pomal!rfn, autor potwierdził fałszywy alarm). Kod zostaje – żeby wrócić, ustaw DEFENDER_W_PROGRAMIE = true.
// Uwaga: sam Windows Defender na komputerze dalej działa i może zabrać plik z kopii do kwarantanny – to ochrona komputera, program jej nie rusza.
const DEFENDER_W_PROGRAMIE = !!process.env.GP_DEFENDER;
const MP = !DEFENDER_W_PROGRAMIE ? "" : WIN ? mpcmd() : process.env.GP_DEFENDER;
// HackTool / PUA (narzędzia, „niechciane programy”) i wykrycia uczenia maszynowego (!ml, Wacatac) to częste fałszywe alarmy przy łatkach gier → 🟡, nie 🔴
const LAGODNE = /^(HackTool|PUA|PUADlEnabler|Program|Misleading|SoftwareBundler|BrowserModifier|Adware|RemoteAccess|Tool|MonitoringTool):|!ml\b|Wacatac|!pz\b|Sabsik/i;
async function defender(folder) {
  if (!MP) return { wynik: "brak", opis: "Defender niedostępny" };
  try {
    await execFileP(MP, ["-Scan", "-ScanType", "3", "-File", folder, "-DisableRemediation"], { timeout: 60 * 60000, windowsHide: true, maxBuffer: 16 << 20 });
    return { wynik: "czysty" };
  } catch (e) {
    const out = String(e.stdout || "") + String(e.stderr || "");
    if (e.code === 2 || /Threat\s+:/i.test(out)) {
      const nazwy = [...out.matchAll(/Threat\s*:\s*(.+)/gi)].map(m => m[1].trim());
      return { wynik: "ZAGROŻENIE", nazwa: nazwy.join(", ") || "?", lagodne: nazwy.length > 0 && nazwy.every(n => LAGODNE.test(n)) };
    }
    return { wynik: "błąd", opis: "Defender: " + (out.trim().split("\n").pop() || e.message || "").slice(0, 120) };
  }
}
async function sprawdzDefendera() {
  if (!MP) { ST.defender = { stan: "brak", opis: !DEFENDER_W_PROGRAMIE ? "wyłączony – pliki sprawdza ClamAV" : WIN ? "nie znaleziono (inny antywirus?) – skanuje tylko ClamAV" : "tylko na Windows" }; return; }
  const t = path.join(os.tmpdir(), "gp-test-defender"); fs.mkdirSync(t, { recursive: true }); fs.writeFileSync(path.join(t, "test.txt"), "GryPoPolsku – test skanera");
  const w = await defender(t); fs.rmSync(t, { recursive: true, force: true });
  ST.defender = w.wynik === "czysty" ? { stan: "ok", opis: "działa" } : { stan: "blad", opis: w.opis || "nie odpowiada (wyłączony?) – skanuje tylko ClamAV" };
}

// ---------- pobieranie i sprawdzanie jednego spolszczenia ----------
const odciskAsync = plik => new Promise((res, rej) => { const h = crypto.createHash("sha256"); fs.createReadStream(plik).on("data", d => h.update(d)).on("end", () => res(h.digest("hex"))).on("error", rej); });
function rozmiarFolderu(d) { let n = 0; try { for (const x of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, x.name); n += x.isDirectory() ? rozmiarFolderu(p) : fs.statSync(p).size; } } catch { /* w trakcie */ } return n; }
async function zrobJeden(p, { duzy = false, recznePliki = null } = {}) {
  const baza = folderKopii(); if (!baza) throw new Error("nie wybrano folderu kopii");
  const tmp = path.join(baza, "_pobieranie", bezpieczna(p.klucz.replace(/:/g, "-")));
  fs.rmSync(tmp, { recursive: true, force: true }); fs.mkdirSync(tmp, { recursive: true });
  ST.praca = { klucz: p.klucz, gra: p.gra, autor: p.autor, etap: recznePliki ? "Biorę pliki z folderu Pobrane…" : "Pobieram…", bajty: 0, start: Date.now() };
  const poprz = ST.kopia.proby[p.klucz], autoDuzy = samDuzy(p);   // (1.3.19, 1.3.21)
  const licznik = setInterval(() => { if (ST.praca) ST.praca.bajty = rozmiarFolderu(tmp); }, 1000);
  ST.sesja.add(p.klucz);
  let niepelny = false, nowaWersja = false;
  const w = { gra: p.gra, autor: p.autor || undefined, wersja: p.wersja, url: p.link, ...(p.pobierz ? { pobierz: p.pobierz } : {}), sprawdzono: teraz(), skaner: "pc-1" };
  let pliki = [];
  try {
    if (recznePliki) {
      for (const src of recznePliki) {
        const cel = path.join(tmp, path.basename(src));
        await fsp.copyFile(src, cel);
        pliki.push({ sciezka: cel, nazwa: path.basename(src), rozmiar: fs.statSync(cel).size, sha256: await odciskAsync(cel) });
      }
      w.zrodlo = "pobrane ręcznie";
    } else {
      S.ustaw({ ...(duzy || autoDuzy ? { maks: 60 * GB, czas: 8 * 3600e3 } : { maks: GB, czas: 45 * 60000 }), megaNode: true, sonda: false, zapas: autoDuzy ? ZAPAS : 0 });   // (2.12) Mega własnym kodem – megatools na Windows stawał na 0 bajtach
      const info = {};
      try { const r = await S.pobierzPliki(p.pobierz || p.link, tmp, 0, undefined, info); pliki = r.pliki; w.zrodlo = r.zrodlo; }
      catch (e) {
        w.zrodlo = info.zrodlo;
        // Defender potrafi zablokować zapis zarażonego pliku już w trakcie pobierania
        if (/virus|wirus|potentially unwanted|EPERM|EACCES|unknown error/i.test(String(e.message || e)) && WIN) { const zn = await defenderOstatnie(); if (zn) { e.defender = zn; } }
        throw e;
      }
    }
    // (1.2.4) Pliku nie ma na dysku: alarm TYLKO wtedy, gdy Defender naprawdę coś wykrył. Bez wykrycia to zwykły błąd zapisu
    // (np. nazwa, której Windows nie przyjmuje) – 4.12 taki przypadek dostał fałszywe 🔴 (Corpse Party), choć historia Defendera była pusta.
    for (const f of pliki) if (!fs.existsSync(f.sciezka)) {
      const zn = await defenderOstatnie();
      if (zn) { const e = new Error("plik zniknął zaraz po pobraniu – zablokował go Windows Defender"); e.defender = zn; throw e; }
      throw new Error("plik nie zapisał się na dysku: " + String(f.nazwa || "").slice(0, 80) + " (Defender nic nie wykrył)");
    }
    // --- sprawdzanie ---
    ST.praca.etap = "Sprawdzam: ClamAV…";
    const clamy = [];
    for (const f of pliki) clamy.push(ST.clam.stan === "ok" ? await clamSkanujGleboko(f.sciezka) : { wynik: "brak", opis: "ClamAV nie działa" });
    w.clam = clamy.find(c => c.wynik === "ZAGROŻENIE") || clamy.find(c => c.wynik !== "czysty") || clamy[0];
    niepelny = clamy.some(clamNiepelny) && w.clam?.wynik !== "ZAGROŻENIE";   // (1.3.15) przerwany ClamAV – nie żółta tarcza, tylko ponowny skan
    if (w.clam?.wynik === "brak" || niepelny) delete w.clam;
    ST.praca.etap = "Sprawdzam: Microsoft Defender…";
    const d = await defender(tmp); if (d.wynik !== "brak") w.defender = d;
    ST.praca.etap = "Sprawdzam: skrypty w paczce…";
    const cz = { znalezione: [], opis: [] };
    for (const f of pliki) {
      try { const c = S.czujnik(f.sciezka, f.nazwa); for (const z of c.znalezione) if (!cz.znalezione.some(y => y.opis === z.opis)) cz.znalezione.push(z); cz.opis.push(...c.opis); if (c.haslo) cz.haslo = true; }
      catch (e) { cz.znalezione.push({ poziom: "yel", opis: `nie udało się zajrzeć do ${f.nazwa}` }); }
    }
    cz.opis = [...new Set(cz.opis)]; w.czujnik = cz;
    Object.assign(w, { plik: pliki.length === 1 ? pliki[0].nazwa : `${pliki.length} plików (${pliki.map(f => f.nazwa).slice(0, 3).join(", ")}${pliki.length > 3 ? "…" : ""})`,
      rozmiar: pliki.reduce((a, f) => a + f.rozmiar, 0), sha256: pliki.length === 1 ? pliki[0].sha256 : "" });
    if (pliki.length > 1) w.pliki = pliki.map(({ nazwa, rozmiar, sha256 }) => ({ nazwa, rozmiar, sha256 }));
    w.werdykt = werdyktPc(w);
    if (w.werdykt !== "🔴" && cz.haslo) { w.blad = "archiwum na hasło – nie da się zajrzeć do środka"; w.werdykt = "✗"; }
    // --- do kopii ---
    ST.praca.etap = "Odkładam do kopii…";
    const wpis = ST.kopia.wpisy[p.klucz] ||= { gra: p.gra, autor: p.autor, wersje: [] };
    Object.assign(wpis, { gra: p.gra, autor: p.autor });
    const odciski = pliki.map(f => f.sha256).sort().join(",");
    const ost = wpis.wersje[wpis.wersje.length - 1];
    if (ost && (ost.pliki || []).map(f => f.sha256).sort().join(",") === odciski && !ost.brakPlikow) {
      Object.assign(ost, { wersja: p.wersja, url: p.link, data: teraz(), werdykt: w.werdykt, chm: odciskiChmury(ST.chmura[p.klucz]) || undefined });     // te same pliki – nie trzymamy drugi raz
    } else {
      let wzgl = path.join(bezpieczna(p.gra, "Gra"), bezpieczna(`${p.autor || "autor nieznany"} - ${p.wersja || "bez wersji"}`)), n = 2;
      while (fs.existsSync(path.join(baza, wzgl))) wzgl = path.join(bezpieczna(p.gra, "Gra"), bezpieczna(`${p.autor || "autor nieznany"} - ${p.wersja || "bez wersji"}`) + ` (${n++})`);
      const docel = path.join(baza, wzgl); fs.mkdirSync(docel, { recursive: true });
      const zapisane = [];
      for (const f of pliki) {
        const rel = (path.relative(tmp, f.sciezka) || f.nazwa).split(/[\\/]/).map(c => bezKropki(c) || "plik").join(path.sep);   // (1.3.6) bez kropki/spacji na końcu – Windows ich „nie widzi”
        const cel = path.join(docel, rel); fs.mkdirSync(path.dirname(cel), { recursive: true });
        await fsp.rename(f.sciezka, cel);
        zapisane.push({ nazwa: rel, rozmiar: f.rozmiar, sha256: f.sha256 });
      }
      nowaWersja = true; wpis.wersje.push({ wersja: p.wersja, url: p.link, folder: wzgl, data: teraz(), pliki: zapisane, werdykt: w.werdykt, chm: odciskiChmury(ST.chmura[p.klucz]) || undefined });
      if (ost && tenSamUrl(ost.url, p.link) && ost.wersja === p.wersja) log(`🔄 ${p.gra}: autor podmienił plik pod tym samym linkiem – nowy w kopii, poprzedni zostaje w archiwum (${ost.folder}).`, "uw");
    }
    delete ST.kopia.proby[p.klucz];
    { const vk = wersjaWKopii(p); if (vk) { if (niepelny) vk.doSkanu = 1; else delete vk.doSkanu; } }
    if (niepelny) log(`⏳ ${p.gra}: ClamAV nie dokończył sprawdzania – na razie wynik z Defendera, ClamAV sprawdzi plik ponownie za kilka minut.`, "uw");
    if (recznePliki) for (const src of recznePliki) { try { fs.rmSync(src, { force: true }); } catch { /* zostaje w Pobranych */ } }   // przeniesione do kopii
    const zn = [w.clam?.nazwa, w.defender?.nazwa].filter(Boolean).join(", ");
    log(`${w.werdykt} ${p.gra}: ${w.plik} (${rozm(w.rozmiar)})${zn ? " – wykryto: " + zn : ""}${w.blad ? " – " + w.blad : ""}`, w.werdykt === "🔴" ? "zl" : w.werdykt === "🟡" ? "uw" : "ok");
  } catch (e) {
    w.blad = String(e.message || e).slice(0, 160);
    if (e.defender && e.defender.wynik === "ZAGROŻENIE") { delete w.blad; w.defender = e.defender; w.werdykt = werdyktPc(w) === "✗" ? (e.defender.lagodne ? "🟡" : "🔴") : werdyktPc(w); w.plik = w.plik || "(zablokowany przy pobieraniu)"; w.rozmiar = w.rozmiar || 0; }
    ST.kopia.proby[p.klucz] = { url: p.link, wersja: p.wersja, ...(p.pobierz ? { pobierz: p.pobierz } : {}), blad: w.blad || "zablokowany przez Defendera", kiedy: teraz(), ...(BLAD_NIEPELNY.test(w.blad || "") ? { n: (poprz && tenSamUrl(poprz.url, p.link) && poprz.wersja === p.wersja && poprz.n || 0) + 1 } : {}), ...(e.strona ? { strona: e.strona.adres, captcha: e.strona.captcha, logowanie: e.strona.logowanie } : {}) };
    log(`✗ ${p.gra}: ${w.blad || "Defender: " + w.defender?.nazwa}`, "uw");
  } finally {
    clearInterval(licznik);
    fs.rmSync(tmp, { recursive: true, force: true });
    ST.praca = null;
  }
  if (w.werdykt && w.werdykt !== "✗") { ST.pc.pliki[p.klucz] = w; ST.doWyslania++; zapiszJson(PLIK_PC, ST.pc); }
  zapiszKopie();
  if (nowaWersja) porzadkiKosza();                           // (1.3.22) najwyżej 2 wersje tego samego spolszczenia
  return w;
}
// ostatnie wykrycia Defendera (gdy zablokował plik w trakcie pobierania)
async function defenderOstatnie() {
  if (!WIN || !DEFENDER_W_PROGRAMIE) return null;
  try {
    const { stdout } = await execFileP("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command",
      "Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddMinutes(-15) } | ForEach-Object { (Get-MpThreat -ThreatID $_.ThreatID).ThreatName } | Select-Object -First 3"],
      { timeout: 60000, windowsHide: true });
    const n = stdout.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
    return n.length ? { wynik: "ZAGROŻENIE", nazwa: n.join(", "), lagodne: n.every(x => LAGODNE.test(x)) } : null;
  } catch { return null; }
}

// ---------- praca: po kolei wszystko, co da się pobrać automatycznie ----------
function nastepny() {
  while (ST.pilne.length) {                                  // (2.12) najpierw to, co kliknięto „Pobierz teraz”
    const p = ST.lista.find(x => x.klucz === ST.pilne[0]); ST.pilne.shift();
    if (p && stan(p) !== "kopia" && stan(p) !== "praca") return p;
  }
  return ST.lista.find(p => stan(p) === "czeka" && !wstrzymany(p));
}
async function praca() {
  if (ST.dziala) return; if (!folderKopii()) { log("Najpierw wybierz folder kopii.", "uw"); return; }
  // (1.2.5) „Start” w trakcie pojedynczego pobierania („Ponów”, „Pobierz duży”, plik z Pobranych) uruchamiał ten sam plik drugi raz –
  // drugie pobieranie nie znajdowało potem pliku w folderze roboczym (4.12, Corpse Party). Czekamy, aż pojedyncze pobieranie się skończy.
  if (ST.praca) { log("Trwa pobieranie pojedynczego pliku – kliknij „Start” ponownie, gdy się skończy.", "uw"); return; }
  ST.dziala = true; ST.stop = false; log("Start: pobieram i sprawdzam po kolei.");
  try {
    for (;;) {
      if (ST.stop) break;
      if (wolneMiejsce() < 3 * GB) { log("Na dysku z kopią zostało mniej niż 3 GB – zatrzymuję. Zwolnij miejsce albo wybierz inny dysk.", "zl"); break; }
      const p = nastepny();
      if (!p) {
        const naLimit = ST.lista.filter(x => stan(x) === "czeka" && wstrzymany(x)).length;
        if (!naLimit) { log("Gotowe – wszystko, co dało się pobrać automatycznie, jest w kopii. Reszta czeka na liście „Do pobrania ręcznie” i „Duże pliki”.", "ok"); break; }
        // (1.2.1) zostały tylko pliki z Mega – czekamy na odnowienie limitu (bez zamykania programu)
        log(`Reszta gotowa. ${naLimit} ${naLimit === 1 ? "plik czeka" : "plików czeka"} na limit Mega – następna próba o ${new Date(ST.megaDo).toLocaleTimeString("pl-PL", { hour: "2-digit", minute: "2-digit" })}. Program może zostać włączony (⏸ Zatrzymaj przerywa czekanie).`, "uw");
        await wyslijWyniki();
        while (!ST.stop && Date.now() < ST.megaDo && !ST.pilne.length) await spij(5000);
        if (!ST.stop && !ST.pilne.length) log("Limit Mega mógł się odnowić – próbuję ponownie.");
        continue;
      }
      await zrobJeden(p);
      if (ST.nowe.has(p.klucz)) { ST.nowe.delete(p.klucz); await wyslijWyniki(); nowosciGotowe(); }   // (1.3.4) nowość – wynik na stronę od razu
      if (BLAD_LIMIT.test(ST.kopia.proby[p.klucz]?.blad || "") && !(Date.now() < (ST.megaDo || 0))) {
        ST.megaDo = Date.now() + LIMIT_PRZERWA;
        log("Mega: wyczerpany darmowy limit transferu (błąd 509). Pliki z Mega odkładam na godzinę, reszta idzie dalej.", "uw");
      }
      if (ST.doWyslania >= 10 || Date.now() - ST.ostatnieWyslanie > 10 * 60000) await wyslijWyniki();
      await spij(3000);                                         // grzecznie dla serwerów autorów
    }
  } catch (e) { log("Błąd: " + (e.message || e), "zl"); }
  finally { ST.dziala = false; await wyslijWyniki(); if (ST.stop) log("Zatrzymano – można wznowić przyciskiem Start (zrobione pliki zostają)."); }
}
// (1.3.3) praca całą dobę (mini PC): sam start po uruchomieniu programu i co 3 godziny nowa lista + pobieranie.
// Nie rusza, gdy ktoś kliknął „⏸ Zatrzymaj” (do następnego „Start” albo ponownego uruchomienia), ani w trakcie skanu kopii / kopiowania / ręcznego pobierania.
const AUTO_CO = 3 * 3600e3;
async function autoPraca(nowaLista) {
  if (UST.auto === false || ST.recznyStop || ST.przeskan || ST.kopiowanie || !folderKopii()) return;
  // (1.3.4) nowa lista także w trakcie pobierania – kolejka bierze z ST.lista na bieżąco, więc nowe spolszczenie wskoczy bez czekania na następną rundę
  if (nowaLista) { try { await wczytajListe(); if (!ST.dziala) { sprawdzPliki(); zapiszKopie(); } } catch (e) { log("Nie udało się pobrać listy: " + (e.message || e), "zl"); return; } }
  if (!ST.lista.length || ST.dziala || ST.praca || ST.reczne) return;
  praca();
}
setInterval(() => autoPraca(true), AUTO_CO);
// (1.3.12) co 2 min decyzje z Pulpitu → Linki: świeże „✓ Działa – odrzuć” = ponowne pobranie od razu (na początek kolejki), bez czekania na rundę
setInterval(async () => {
  const przed = { ...ST.ok }; await okLaduj(true);
  const nowe = (ST.lista || []).filter(p => ST.ok[p.link] && ST.ok[p.link] !== przed[p.link] && stan(p) === "czeka" && !ST.pilne.includes(p.klucz));
  if (!nowe.length) return;
  for (const p of nowe) { ST.pilne.push(p.klucz); log(`🔗 „${p.gra}” – na stronie zaznaczono „Działa”, pobieram jeszcze raz.`); }
  autoPraca(false);
}, +process.env.GP_OK_CO || 2 * 60000);

// (1.3.4) nowe spolszczenie od razu: co 2 min zaglądamy do katalog-czas.json na stronie (zmienia się po każdym przebiegu automatu).
// Zmiana = świeża lista; nowe i zmienione pliki idą na początek kolejki, wynik leci na stronę zaraz po skanie.
// Co 5 min znak „działam” w Supabase (skaner_pc_zyje) z czasem katalogu, który PC już sprawdził (kat) – funkcja „skan-zapas”
// uruchamia skan w chmurze, gdy PC milczy ponad 15 min albo po 30 min nie sprawdził nowości.
const STRONA = process.env.GP_STRONA || "https://grypopolsku.pl";
const SB_URL = process.env.GP_SB || "https://qbozpokxgtspwdxvbevv.supabase.co", SB_KLUCZ = "sb_publishable_0StDDiTyHHv_ZIW0nh590g_ij3wNMTV";   // klucz publiczny (ten sam co na stronie)
ST.nowe = new Set(); ST.katT = ""; ST.katGotowe = ""; ST.katCzeka = "";
async function zyje() {
  if (process.env.GP_BEZ_ZYJE) return;
  try { await fetch(SB_URL + "/rest/v1/rpc/skaner_pc_zyje", { method: "POST", headers: { apikey: SB_KLUCZ, Authorization: "Bearer " + SB_KLUCZ, "content-type": "application/json" },
    body: JSON.stringify({ p_wersja: WERSJA, p_kat: ST.katGotowe || "" }), signal: AbortSignal.timeout(20000) }); } catch { /* bez sieci – chmura przejmie */ }
}
function nowosciGotowe() {                                     // katalog sprawdzony, gdy nic z nowości nie czeka już w kolejce
  for (const k of ST.nowe) { const p = ST.lista.find(x => x.klucz === k); if (!p || stan(p) !== "czeka") ST.nowe.delete(k); }   // czekające na limit Mega zostają – wtedy pomoże chmura
  if (ST.katCzeka && !ST.nowe.size && ST.katGotowe !== ST.katCzeka) { ST.katGotowe = ST.katCzeka; zyje(); }
}
async function sprawdzKatalog() {
  // (1.3.8) także w trakcie skanu kopii – nowość wchodzi między pliki skanu (przeskanujKopie), zamiast czekać godzinami na koniec
  if (UST.auto === false || ST.recznyStop || ST.kopiowanie || !folderKopii() || !ST.lista.length) return;
  let t = ""; try { t = String((await (await fetch(`${STRONA}/katalog-czas.json?z=${Date.now()}`, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(20000) })).json()).t || ""); } catch { return; }
  if (!t || t === ST.katT) return;
  ST.katT = t;
  process.env.KATALOG_ADRES = `${STRONA}/spolszczenia.json?z=${encodeURIComponent(t)}`;
  const czekaly = new Set(ST.lista.filter(p => stan(p) === "czeka").map(p => p.klucz));
  try { await wczytajListe(); if (!ST.dziala) { sprawdzPliki(); zapiszKopie(); } } catch (e) { log("Nie udało się pobrać listy: " + (e.message || e), "zl"); ST.katT = ""; return; }
  const nowe = ST.lista.filter(p => stan(p) === "czeka" && !czekaly.has(p.klucz));
  if (nowe.length) {
    log(`Nowość w katalogu: ${nowe.slice(0, 3).map(p => p.gra).join(", ")}${nowe.length > 3 ? ` i ${nowe.length - 3} więcej` : ""} – sprawdzam od razu.`, "ok");
    for (const p of nowe.reverse()) if (!ST.pilne.includes(p.klucz)) ST.pilne.unshift(p.klucz);
  }
  for (const p of nowe) ST.nowe.add(p.klucz);
  ST.katCzeka = t; nowosciGotowe();
  if (!ST.dziala && !ST.praca && !ST.reczne && ST.nowe.size) praca();
}
const KAT_CO = +process.env.GP_KAT_CO || 2 * 60000;
setInterval(() => { sprawdzKatalog().catch(() => {}); }, KAT_CO);
setInterval(zyje, 5 * 60000);
// ---------- (1.3.22, 28.12 – decyzja właściciela) najwyżej 2 wersje tego samego spolszczenia: nowa i jedna poprzednia ----------
// Które wersje są zbędne, wybiera S.planKosza (skan.mjs). Folder wersji idzie do „_kosz” w folderze kopii, po 14 dniach jest usuwany na stałe.
// Spis kosza: kopia.json → kosz [{ id, klucz, gra, autor, kiedy, folder, wersja }]. Na stałe usuwamy tylko pliki z tego spisu.
const KOSZ_MS = +process.env.GP_KOSZ_MS || 14 * 864e5, KOSZ_DOBA = +process.env.GP_KOSZ_DOBA || 864e5, KOSZ = "_kosz";
const opisWersji = e => `${e.gra}${e.autor ? " · " + e.autor : ""} · ${e.wersja.wersja || "bez wersji"}`;
const rozmWersji = v => (v.pliki || []).reduce((a, f) => a + (f.rozmiar || 0), 0);
// ścieżka wewnątrz „dir” (nigdy sam „dir” ani nic poza nim)
function wSrodku(dir, wzgl) {
  const d = path.resolve(dir), p = path.resolve(d, String(wzgl || "")), r = path.relative(d, p);
  if (!r || path.isAbsolute(r) || r.split(/[\\/]/)[0] === "..") throw new Error("ścieżka poza folderem kopii: " + wzgl);
  return p;
}
// prawdziwy folder (nie skrót / dowiązanie), który naprawdę leży w folderze kopii
function prawdziwyFolder(p) {
  const s = fs.lstatSync(p); if (s.isSymbolicLink() || !s.isDirectory()) throw new Error("to nie jest zwykły folder: " + p);
  wSrodku(fs.realpathSync(folderKopii()), fs.realpathSync(p)); return p;
}
function folderWersji(v) {
  const p = wSrodku(folderKopii(), v.folder), cz = path.relative(path.resolve(folderKopii()), p).split(/[\\/]/);
  if (cz.length < 2 || cz[0].startsWith("_")) throw new Error("nietypowy folder wersji: " + v.folder);
  return p;
}
function folderKosza(id) { if (!/^[a-z0-9]+-[0-9a-f]{8}$/.test(id || "")) throw new Error("zły numer w koszu"); return path.join(path.resolve(folderKopii()), KOSZ, id); }
const plikiSa = v => !!v.folder && (v.pliki || []).length > 0 && v.pliki.every(f => fs.existsSync(path.join(folderKopii(), v.folder, f.nazwa)));
const koszZajety = () => !folderKopii() || !!(ST.praca || ST.przeskan || ST.kopiowanie);
function wstawWersje(e, v) {                                  // z powrotem do spisu kopii, w kolejności dat (ostatnia = najnowsza)
  const w = ST.kopia.wpisy[e.klucz] ||= { gra: e.gra, autor: e.autor, wersje: [] }; w.wersje ||= [];
  const i = w.wersje.findIndex(x => (Date.parse(x.data) || 0) > (Date.parse(v.data) || 0)); w.wersje.splice(i < 0 ? w.wersje.length : i, 0, v);
}
function doKosza({ klucz, gra, autor, v }) {
  const src = prawdziwyFolder(folderWersji(v)), male = x => path.normalize(x).toLowerCase();
  const moje = new Set(v.pliki.map(f => male(wSrodku(src, f.nazwa))));
  if (plikiW(src).some(p => !moje.has(male(p)))) throw new Error("w folderze są też inne pliki – zostawiam");
  for (const w of Object.values(ST.kopia.wpisy)) for (const x of w.wersje || []) if (x !== v && x.folder && !path.relative(src, path.resolve(folderKopii(), x.folder)).startsWith("..")) throw new Error("ten sam folder ma inna wersja – zostawiam");
  const id = Date.now().toString(36) + "-" + crypto.randomBytes(4).toString("hex"), cel = folderKosza(id);
  fs.mkdirSync(path.dirname(cel), { recursive: true }); prawdziwyFolder(path.dirname(cel));
  // najpierw spis, potem przeniesienie – po zaniku prądu naprawKosz() widzi, na czym stanęło
  const wpis = ST.kopia.wpisy[klucz], i = wpis.wersje.indexOf(v), e = { id, klucz, gra, autor, kiedy: teraz(), folder: v.folder, wersja: v };
  if (i < 0) throw new Error("brak wersji w spisie");
  wpis.wersje.splice(i, 1); if (!wpis.wersje.length) delete ST.kopia.wpisy[klucz];
  ST.kopia.kosz.push(e); zapiszKopie();
  try { fs.renameSync(src, cel); }
  catch (b) { ST.kopia.kosz.splice(ST.kopia.kosz.indexOf(e), 1); wpis.wersje.splice(i, 0, v); ST.kopia.wpisy[klucz] = wpis; zapiszKopie(); throw b; }
  log(`🗑 Do kosza: ${opisWersji(e)} (${rozm(rozmWersji(v))}) – jest nowsza i jedna poprzednia. Zniknie na stałe za ${Math.round(KOSZ_MS / 864e5)} dni, do tego czasu można przywrócić.`);
}
function usunZKosza(e) {
  const dir = folderKosza(e.id);
  if (fs.existsSync(dir)) {
    prawdziwyFolder(path.dirname(dir)); prawdziwyFolder(dir);
    for (const f of e.wersja.pliki || []) fs.rmSync(wSrodku(dir, f.nazwa), { force: true });   // tylko pliki ze spisu
    const puste = d => { for (const x of fs.readdirSync(d, { withFileTypes: true })) if (x.isDirectory()) puste(path.join(d, x.name)); if (!fs.readdirSync(d).length) fs.rmdirSync(d); };
    puste(dir);
    if (fs.existsSync(dir)) throw new Error("w folderze kosza są pliki spoza spisu – nie ruszam ich");
  }
  ST.kopia.kosz.splice(ST.kopia.kosz.indexOf(e), 1); zapiszKopie();
  log(`🗑 Usunięto na stałe z kosza: ${opisWersji(e)} (${rozm(rozmWersji(e.wersja))}).`);
}
function przywrocZKosza(id) {
  if (ST.przeskan || ST.kopiowanie) throw new Error("poczekaj, aż skończy się skan albo kopiowanie");
  const e = (ST.kopia.kosz || []).find(x => x.id === id); if (!e) throw new Error("nie ma tego w koszu");
  const src = prawdziwyFolder(folderKosza(e.id)); let wzgl = e.folder, n = 2;
  folderWersji(e); while (fs.existsSync(path.join(folderKopii(), wzgl))) wzgl = `${e.folder} (${n++})`;
  const cel = folderWersji({ folder: wzgl }), v = { ...e.wersja, folder: wzgl, zostaw: true };   // zostaw = nie wraca sama do kosza
  fs.mkdirSync(path.dirname(cel), { recursive: true }); fs.renameSync(src, cel);
  ST.kopia.kosz.splice(ST.kopia.kosz.indexOf(e), 1); wstawWersje(e, v); zapiszKopie();
  log(`↩ Przywrócono z kosza: ${opisWersji(e)}. Ta wersja nie trafi już sama do kosza.`, "ok");
}
// program zamknięty w trakcie przenoszenia: w spisie „w koszu”, a folder dalej w kopii → wraca do spisu kopii
function naprawKosz() {
  let n = 0;
  for (const e of ST.kopia.kosz.slice()) try {
    if (!fs.existsSync(folderKosza(e.id)) && plikiSa(e.wersja)) { ST.kopia.kosz.splice(ST.kopia.kosz.indexOf(e), 1); wstawWersje(e, e.wersja); n++; }
  } catch { /* zostaje w spisie */ }
  if (n) zapiszKopie();
}
const koszUwagi = new Set(), koszUwaga = t => { if (!koszUwagi.has(t)) { koszUwagi.add(t); log(t, "uw"); } };   // ta sama uwaga raz na uruchomienie programu
function porzadkiKosza() {
  if (koszZajety()) return false;
  try {
    for (const e of ST.kopia.kosz.slice()) if (Date.now() - Date.parse(e.kiedy) > KOSZ_MS) { try { usunZKosza(e); } catch (b) { koszUwaga(`Kosz: nie usunięto ${opisWersji(e)} – ${b.message || b}`); } }
    // wybór tylko ze świeżej listy (najwyżej 6 h); źródła z błędem pomija S.planKosza
    if (ST.lista.length && Date.now() - ST.listaKiedy < 6 * 3600e3)
      for (const x of S.planKosza(ST.kopia, ST.lista, { blad: ST.zrBlad, maPliki: plikiSa }).kosz) { try { doKosza(x); } catch (b) { koszUwaga(`Kosz: zostawiam ${x.gra} ${x.v.wersja} – ${b.message || b}`); } }
  } catch (b) { log("Kosz: " + (b.message || b), "uw"); }
  return true;
}
setInterval(() => {                                          // raz na dobę, gdy program nic innego nie robi
  if (UST.auto === false || ST.recznyStop || Date.now() - (Date.parse(UST.koszKiedy || "") || 0) < KOSZ_DOBA || !ST.lista.length || !porzadkiKosza()) return;
  UST.koszKiedy = teraz(); zapiszUst(); wyslijArchiwum().catch(() => {});
}, +process.env.GP_KOSZ_CO || 10 * 60000);
function koszOkno() {
  const l = (ST.kopia.kosz || []).slice().reverse();
  return { ile: l.length, bajty: l.reduce((a, e) => a + rozmWersji(e.wersja), 0), wpisy: l.slice(0, 200).map(e => ({ id: e.id, gra: e.gra, autor: e.autor || "", wersja: e.wersja.wersja || "", rozmiar: rozmWersji(e.wersja), znika: new Date((Date.parse(e.kiedy) || 0) + KOSZ_MS).toISOString() })) };
}
function wolneMiejsce() { try { const s = fs.statfsSync(folderKopii()); return s.bavail * s.bsize; } catch { return 0; } }

// ---------- (2.12) „Przeskanuj kopię”: pliki z dysku jeszcze raz (świeże bazy ClamAV i Defendera), bez pobierania ----------
// Bierze każde spolszczenie, które ma wynik na stronie i swoje pliki w kopii (ta sama wersja i link), skanuje je od nowa
// i wysyła świeże wyniki (nowa data „Sprawdzono”). Plików nie rusza – tylko czyta. Raz w miesiącu okno przypomina.
function doPrzeskanu() {
  const l = [];
  for (const [k, w] of Object.entries(ST.pc.pliki)) {
    if (!w || !w.werdykt || w.werdykt === "✗") continue;
    const v = (ST.kopia.wpisy[k]?.wersje || []).slice().reverse().find(x => tenSamUrl(x.url, w.url) && x.wersja === w.wersja && !x.brakPlikow);
    if (v && (v.pliki || []).length) l.push({ k, w, v });
  }
  return l;
}
function listaPrzeskanu() {
  if (ST.dziala) throw new Error("najpierw zatrzymaj pobieranie (⏸ Zatrzymaj) – skan kopii i pobieranie nie mogą iść naraz");
  if (!folderKopii()) throw new Error("nie wybrano folderu kopii");
  if (ST.clam.stan !== "ok" && ST.defender.stan !== "ok") throw new Error("poczekaj, aż ClamAV albo Defender będzie gotowy");
  const lista = doPrzeskanu(); if (!lista.length) throw new Error("w kopii nie ma jeszcze nic do sprawdzenia");
  return lista;
}
// (1.3.25) nazwa, rozmiar i odcisk w wyniku zawsze z plików, które naprawdę były sprawdzane (wcześniej po podmianie pliku u autora albo
// dołożeniu pliku zostawała stara nazwa i stary odcisk – Evoland 29.12)
function opisPlikow(v) {
  const l = v.pliki || []; if (!l.length || !l.every(f => f.sha256)) return {};
  const n = l.map(f => f.nazwa.split(/[\\/]/).pop());
  return { plik: l.length === 1 ? n[0] : `${l.length} plików (${n.slice(0, 3).join(", ")}${l.length > 3 ? "…" : ""})`, rozmiar: l.reduce((a, f) => a + (f.rozmiar || 0), 0),
    sha256: l.length === 1 ? l[0].sha256 : "", pliki: l.length > 1 ? l.map(({ nazwa, rozmiar, sha256 }) => ({ nazwa, rozmiar, sha256 })) : undefined };
}
// (1.3.25) „➕ Dołóż plik”: spolszczenie z kilku plików, a do kopii trafił tylko jeden. Nowe pliki idą do tego samego folderu i tej samej wersji,
// potem skaner sprawdza wszystkie razem – wynik dotyczy całości.
async function dolozPliki(p, zrodla) {
  const v = wersjaWKopii(p); if (!v || v.brakPlikow) throw new Error("nie ma tej wersji w kopii – użyj „Otwórz i pobierz”");
  const dir = path.join(folderKopii(), v.folder); let nowe = 0;
  ST.praca = { klucz: p.klucz, gra: p.gra, autor: p.autor, etap: "Dokładam pliki do kopii…", bajty: 0, start: Date.now() };
  try {
    for (const src of zrodla) {
      const sha256 = await odciskAsync(src), rozmiar = fs.statSync(src).size;
      if (v.pliki.some(f => f.sha256 === sha256)) { log(`${p.gra}: ${path.basename(src)} już jest w kopii – pomijam.`); try { fs.rmSync(src, { force: true }); } catch { /* zostaje w Pobranych */ } continue; }
      const x = path.parse(bezKropki(path.basename(src)) || "plik"); let nazwa = x.base, n = 2;
      while (fs.existsSync(path.join(dir, nazwa))) nazwa = `${x.name} (${n++})${x.ext}`;
      const cel = path.join(dir, nazwa);
      try { await fsp.copyFile(src, cel + ".kopiuje"); await fsp.rename(cel + ".kopiuje", cel); }
      catch (e) { fs.rmSync(cel + ".kopiuje", { force: true }); throw e; }
      v.pliki.push({ nazwa, rozmiar, sha256 }); v.doSkanu = 1; if (v.werdykt !== "🔴") v.werdykt = "✗"; nowe++; zapiszKopie();
      try { fs.rmSync(src, { force: true }); } catch { /* zostaje w Pobranych */ }
    }
  } finally { ST.praca = null; }
  if (!nowe) return;
  log(`➕ ${p.gra}: ${nowe === 1 ? "dołożony 1 plik" : "dołożone pliki: " + nowe}, razem w kopii: ${v.pliki.length}.`, "ok");
  const w = ST.pc.pliki[p.klucz];
  await przeskanujKopie([{ k: p.klucz, v, w: w && tenSamUrl(w.url, p.link) && w.wersja === p.wersja ? w : { gra: p.gra, autor: p.autor || undefined, wersja: p.wersja, url: p.link, skaner: "pc-1", zrodlo: "pobrane ręcznie" } }], true);
}
async function przeskanujKopie(lista, jeden) {   // jeden = skan pojedynczego spolszczenia (przycisk „🔄 Skanuj” przy wierszu) – nie liczy się jako skan całej kopii
  ST.dziala = true; ST.stop = false;
  // (1.3.7) skan całej kopii przeżywa restart / zanik prądu: początek zapisany w ustawieniach, po starcie programu wznawiamy
  // od miejsca przerwania (pliki sprawdzone po tej chwili są pomijane). Kończy go tylko koniec listy albo „⏸ Zatrzymaj”.
  if (!jeden && !UST.przeskanTrwa) { UST.przeskanTrwa = teraz(); zapiszUst(); }
  ST.przeskan = { razem: lista.length, zrobione: 0, zmiany: 0, brak: 0, start: Date.now() };
  log(`Skan kopii: ${lista.length} spolszczeń z dysku – ClamAV${ST.defender.stan === "ok" ? " + Microsoft Defender" : ""} + skrypty (świeże bazy wirusów).`);
  let calosc = false;
  try {
    for (const { k, w, v } of lista) {
      // (1.3.8) nowość z katalogu (albo „Pobierz teraz”) w trakcie skanu kopii – skan czeka na chwilę, nowość idzie od razu (pobranie + ClamAV + Defender)
      while (!jeden && !ST.stop && ST.pilne.length) {
        const p = nastepny(); if (!p) break;
        log(`Skan kopii czeka chwilę – najpierw nowość: ${p.gra}.`);
        ST.praca = null;
        try { await zrobJeden(p); } catch (e) { log(`Nowość ${p.gra}: ${e.message || e}`, "zl"); }
        if (ST.nowe.has(p.klucz)) { ST.nowe.delete(p.klucz); await wyslijWyniki(); nowosciGotowe(); }
      }
      if (ST.stop) break;
      const dir = path.join(folderKopii(), v.folder), pliki = v.pliki.map(f => ({ ...f, sciezka: path.join(dir, f.nazwa) }));
      ST.praca = { klucz: k, gra: w.gra, autor: w.autor, etap: `Skan kopii ${ST.przeskan.zrobione + 1} / ${ST.przeskan.razem}: ClamAV…`, bajty: 0, start: Date.now() };
      if (!pliki.every(f => fs.existsSync(f.sciezka))) { v.brakPlikow = true; ST.przeskan.brak++; ST.przeskan.zrobione++; log(`✗ ${w.gra}: brak plików w kopii – pobiorę jeszcze raz przy „Start”.`, "uw"); continue; }
      const n = { ...w, ...opisPlikow(v), sprawdzono: teraz() }; if (!n.pliki) delete n.pliki;
      const clamy = [];
      for (const f of pliki) clamy.push(ST.clam.stan === "ok" ? await clamSkanujGleboko(f.sciezka) : { wynik: "brak" });
      n.clam = clamy.find(c => c.wynik === "ZAGROŻENIE") || clamy.find(c => c.wynik !== "czysty") || clamy[0];
      if (n.clam?.wynik === "brak") delete n.clam;
      ST.praca.etap = `Skan kopii ${ST.przeskan.zrobione + 1} / ${ST.przeskan.razem}: Microsoft Defender…`;
      const d = await defender(dir); if (d.wynik !== "brak") n.defender = d; else delete n.defender;
      const cz = { znalezione: [], opis: [] };
      for (const f of pliki) {
        try { const c = S.czujnik(f.sciezka, path.basename(f.nazwa)); for (const z of c.znalezione) if (!cz.znalezione.some(y => y.opis === z.opis)) cz.znalezione.push(z); cz.opis.push(...c.opis); if (c.haslo) cz.haslo = true; }
        catch { cz.znalezione.push({ poziom: "yel", opis: `nie udało się zajrzeć do ${path.basename(f.nazwa)}` }); }
      }
      cz.opis = [...new Set(cz.opis)]; n.czujnik = cz;
      delete n.blad; n.werdykt = werdyktPc(n);
      // (1.3.15) ClamAV przerwany: zostaje poprzedni wynik, plik wraca do ponownego skanu (dokonczClam). Po 3 nieudanych razach –
      // poprzedni wynik ClamAV dla tych samych plików + świeży Defender (żeby plik, przy którym ClamAV pada, nie kręcił się w kółko).
      if (clamy.some(clamNiepelny) && n.clam?.wynik !== "ZAGROŻENIE" && n.werdykt !== "🔴") {
        v.doSkanu = (+v.doSkanu || 0) + 1;
        if (v.doSkanu <= 3) {
          ST.przeskan.zrobione++;
          log(`⏳ ${w.gra}: ClamAV nie dokończył sprawdzania – zostaje poprzedni wynik${w.werdykt && w.werdykt !== "✗" ? " (" + w.werdykt + ")" : ""}, sprawdzę ponownie za kilka minut.`, "uw");
          continue;
        }
        // (1.3.25) poprzedni wynik wolno zostawić tylko dla tych samych plików – nowy albo dołożony czeka na skan (próba co 6 h)
        const odc = x => (Array.isArray(x.pliki) && x.pliki.length ? x.pliki.map(f => f.sha256) : [x.sha256]).filter(Boolean).sort().join(",");
        if (odc(w) !== odc(v)) { v.skanKiedy = teraz(); ST.przeskan.zrobione++; log(`⏳ ${w.gra}: ClamAV znowu nie dokończył – nowy plik zostaje bez wyniku, następna próba za 6 godzin.`, "uw"); continue; }
        delete v.doSkanu;
        if (w.clam && !clamNiepelny(w.clam) && w.clam.wynik !== "błąd") n.clam = w.clam; else delete n.clam;
        n.werdykt = werdyktPc(n);
        log(`${w.gra}: ClamAV 3 razy nie dokończył – zostaje jego poprzedni wynik, Defender sprawdził od nowa.`, "uw");
      } else { delete v.doSkanu; delete v.skanKiedy; }
      if (n.werdykt === "✗") { ST.przeskan.zrobione++; log(`✗ ${w.gra}: antywirusy nie zadziałały – zostaje poprzedni wynik.`, "uw"); continue; }
      if (n.werdykt !== w.werdykt) {
        ST.przeskan.zmiany++;
        const zn = [n.clam?.nazwa, n.defender?.nazwa].filter(Boolean).join(", ");
        log(`${w.werdykt || "nowy"} → ${n.werdykt} ${w.gra}: ${n.plik}${zn ? " – wykryto: " + zn : ""}`, n.werdykt === "🔴" ? "zl" : n.werdykt === "🟡" ? "uw" : "ok");
      }
      ST.pc.pliki[k] = n; v.werdykt = n.werdykt; ST.doWyslania++; ST.przeskan.zrobione++;
      if (ST.przeskan.zrobione % 20 === 0) { zapiszJson(PLIK_PC, ST.pc); zapiszKopie(); }
      if (ST.doWyslania >= 100) await wyslijWyniki();
    }
    calosc = !ST.stop;
  } finally {
    ST.praca = null; zapiszJson(PLIK_PC, ST.pc); zapiszKopie();
    const p = ST.przeskan;
    if (calosc && !jeden) UST.przeskan = teraz();
    if (!jeden && (calosc || ST.recznyStop)) { delete UST.przeskanTrwa; zapiszUst(); }
    log(`${jeden ? "Skan pliku" : calosc ? "Skan kopii gotowy" : "Skan kopii zatrzymany"}: sprawdzono ${p.zrobione} z ${p.razem}` + (p.zmiany ? `, zmiana wyniku: ${p.zmiany}` : ", bez zmian w wynikach") + (p.brak ? `, brak plików: ${p.brak}` : "") + ".", calosc ? "ok" : "");
    ST.przeskan = null; ST.dziala = false;
    await wyslijWyniki();
    // (1.3.10) po skanie kopii od razu kolejka „Czeka” (wcześniej czekała do następnej rundy co 3 h – 17.12 System Shock 2 Na100procent)
    if (!jeden && calosc) setTimeout(() => autoPraca(false), 3000);
  }
}

// (1.3.15) co 10 min: pliki, których ClamAV nie dokończył (zerwane połączenie, wyłączenie komputera, ClamAV się zamknął), sprawdzamy jeszcze raz.
// Zamknięty ClamAV uruchamiamy ponownie – wcześniej czekał do restartu programu, a w tym czasie wszystko dostawało wynik tylko z Defendera.
async function dokonczClam() {
  if (UST.auto === false || ST.recznyStop || ST.dziala || ST.praca || ST.przeskan || ST.kopiowanie || ST.reczne || !folderKopii()) return;
  if (ST.clam.stan === "blad" && !CLAMD) { log("ClamAV nie działa – uruchamiam go ponownie."); await przygotujClam(); }
  if (ST.clam.stan !== "ok" || ST.dziala || ST.praca) return;
  const l = [];
  for (const [k, wp] of Object.entries(ST.kopia.wpisy)) {
    const v = (wp.wersje || [])[(wp.wersje || []).length - 1];
    if (!v || !v.doSkanu || v.brakPlikow || !(v.pliki || []).length) continue;
    if (v.doSkanu > 3 && Date.now() - (Date.parse(v.skanKiedy || 0) || 0) < 6 * 3600e3) continue;
    let w = ST.pc.pliki[k];
    if (!w || w.url !== v.url || w.wersja !== v.wersja) w = { gra: wp.gra, autor: wp.autor || undefined, wersja: v.wersja, url: v.url, skaner: "pc-1",
      plik: v.pliki.length === 1 ? v.pliki[0].nazwa : `${v.pliki.length} plików`, rozmiar: v.pliki.reduce((a, f) => a + (f.rozmiar || 0), 0), sha256: v.pliki.length === 1 ? v.pliki[0].sha256 : "" };
    l.push({ k, w, v });
    if (l.length >= 20) break;
  }
  if (!l.length) return;
  log(`ClamAV: sprawdzam ponownie ${l.length} ${l.length === 1 ? "plik, którego" : "pliki, których"} wcześniej nie dokończył.`);
  await przeskanujKopie(l, true);
}
setInterval(() => { dokonczClam().catch(e => log("ClamAV – ponowny skan: " + (e.message || e), "zl")); }, +process.env.GP_DOKONCZ_CO || 10 * 60000);

// ---------- (1.3.0, 11.12) VirusTotal – TYLKO dla właściciela: wyniki zostają na tym komputerze (virustotal.json), NIE idą na stronę ----------
// Darmowy klucz: 4 zapytania na minutę, 500 na dobę (doba od północy UTC = 1:00 w Polsce). Program sam, w tle, w tym limicie:
//  1) pyta VirusTotal o odcisk (sha256) każdego pliku z kopii – sam plik przy tym nie wychodzi z komputera,
//  2) plik, którego VirusTotal nie zna, wysyła do sprawdzenia (do 650 MB; większe pomija) i potem odbiera wynik,
//  3) gdy wynik ma ponad 30 dni – prosi o ponowne sprawdzenie (nowe bazy antywirusów).
// Plik, w którym choć jeden antywirus coś znalazł → zakładka „🧪 Podejrzane (VirusTotal)” do ręcznego sprawdzenia („✔ Sprawdziłem” chowa go z licznika).
const PLIK_VT = path.join(KAT, "virustotal.json");
const VT_API = process.env.GP_VT_API || "https://www.virustotal.com/api/v3";
const VT_ODSTEP = +process.env.GP_VT_ODSTEP || 15500;          // 4 zapytania na minutę (z zapasem)
const VT_DZIENNIE = +process.env.GP_VT_DZIENNIE || 490;          // 500 na dobę – 10 zostaje w zapasie (np. na sprawdzenie klucza)
const VT_CZEKAJ = +process.env.GP_VT_CZEKAJ || 120000;         // odbiór wyniku po wysłaniu: pierwsza próba po 2 min, potem coraz rzadziej
const VT_PROG = +process.env.GP_VT_PROG || 3;               // (1.3.1) „Podejrzane” dopiero od 3 antywirusów – 1–2 wykrycia przy łatkach to prawie zawsze fałszywy alarm (decyzja właściciela 11.12)
const VT_MALY = 32 * MB, VT_MAX = 650 * MB, VT_ODNOW = 30 * 864e5;
const VT = czytajJson(PLIK_VT, { pliki: {}, przejrzane: {} }); VT.pliki ||= {}; VT.przejrzane ||= {};
let VT_KLUCZ = ""; try { if (UST.vtKlucz) VT_KLUCZ = dpapi("odkryj", UST.vtKlucz); } catch { VT_KLUCZ = ""; }
ST.vt = VT_KLUCZ ? { stan: "praca", opis: "uruchamiam…" } : { stan: "brak", opis: "brak klucza – wpisz go niżej (wyniki tylko dla Ciebie)" };
const zapiszVT = () => zapiszJson(PLIK_VT, VT);
const dzisUTC = () => new Date().toISOString().slice(0, 10);
function vtLicznik() { if (!UST.vtDzien || UST.vtDzien.data !== dzisUTC()) UST.vtDzien = { data: dzisUTC(), ile: 0 }; return UST.vtDzien; }
const vtOdnowa = () => { const d = new Date(); return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)).toLocaleTimeString("pl-PL", { hour: "2-digit", minute: "2-digit" }); };
async function vtZapytanie(metoda, adres, body, czas = 120000) {
  const l = vtLicznik(); l.ile++; zapiszUst();
  const r = await fetch(/^https?:/.test(adres) ? adres : VT_API + adres, { method: metoda, headers: { "x-apikey": VT_KLUCZ, accept: "application/json", "user-agent": UA }, body, signal: AbortSignal.timeout(czas) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(`VirusTotal ${r.status}${d.error?.code ? " " + d.error.code : ""}${d.error?.message ? ": " + d.error.message : ""}`); e.status = r.status; throw e; }
  return d;
}
// wszystkie pliki najnowszych wersji w kopii
function vtPliki() {
  const l = []; if (!folderKopii()) return l;
  for (const [k, wpis] of Object.entries(ST.kopia.wpisy)) {
    const v = (wpis.wersje || []).filter(x => !x.brakPlikow).slice(-1)[0]; if (!v) continue;
    for (const f of v.pliki || []) if (f.sha256) l.push({ sha: f.sha256, sciezka: path.join(folderKopii(), v.folder, f.nazwa), nazwa: path.basename(f.nazwa), rozmiar: f.rozmiar || 0, klucz: k, gra: wpis.gra });
  }
  // (1.3.17, 20.12) najpierw pliki z 🔴 / 🟡 na mini PC – to przy nich wynik VirusTotal jest potrzebny od razu (GTA 1 DRE 2.03 czekało na miejscu 398 z 401)
  const pil = f => /🔴|🟡/.test(ST.pc.pliki[f.klucz]?.werdykt || "") ? 1 : 0;
  return l.sort((a, b) => pil(b) - pil(a));
}
const vtCzeka = x => !x || x.stan === "nieznany" || x.stan === "analiza";
function vtNastepne() {
  const t = Date.now(), pl = vtPliki(), X = f => VT.pliki[f.sha], dawno = (d, ms) => t - Date.parse(d || 0) > ms;
  const kolejnosc = [   // najpierw odbiór czekających wyników, potem nowe pliki, wysyłka nieznanych, ponowienie błędów (po dobie), odświeżenie starych wyników (30 dni)
    ["analiza", f => X(f)?.stan === "analiza" && t >= Date.parse(X(f).nastepna || 0)],
    ["sprawdz", f => !X(f) || !X(f).stan],   // (1.3.17) także plik, przy którym pierwsze pytanie przerwał brak połączenia
    ["wyslij", f => X(f).stan === "nieznany"],
    ["sprawdz", f => X(f).stan === "blad" && dawno(X(f).kiedy, 864e5)],
    ["odnow", f => X(f).stan === "gotowy" && dawno(X(f).sprawdzono, VT_ODNOW) && dawno(X(f).kiedy, 864e5)],
  ];
  for (const [co, war] of kolejnosc) { const f = pl.find(war); if (f) return { f, co }; }
  return null;
}
function vtZapiszWynik(f, x, stats, wyniki, kiedy) {
  const s = stats || {}, bylo = (x.wykrycia || 0) + (x.podejrz || 0);
  const nazwy = Object.entries(wyniki || {}).filter(([, r]) => r && (r.category === "malicious" || r.category === "suspicious")).map(([sil, r]) => `${sil}: ${r.result || r.category}`);
  Object.assign(x, { stan: "gotowy", wykrycia: s.malicious || 0, podejrz: s.suspicious || 0, silniki: (s.malicious || 0) + (s.suspicious || 0) + (s.undetected || 0) + (s.harmless || 0),
    nazwy: nazwy.slice(0, 10), sprawdzono: kiedy || teraz(), kiedy: teraz() });
  for (const p of ["analiza", "nastepna", "proby", "opis"]) delete x[p];
  const n = x.wykrycia + x.podejrz;
  if (n >= VT_PROG && n !== bylo) log(`🧪 VirusTotal: ${f.gra} (${f.nazwa}) – ${n}/${x.silniki} antywirusów coś wykryło${nazwy.length ? ": " + nazwy.slice(0, 3).join("; ") : ""}. Sprawdź w zakładce „🧪 Podejrzane (VirusTotal)”.`, "uw");
}
function vtRaport(f, x, a) {   // odpowiedź GET /files/{sha}
  if (a && a.last_analysis_date) return vtZapiszWynik(f, x, a.last_analysis_stats, a.last_analysis_results, new Date(a.last_analysis_date * 1000).toISOString());
  Object.assign(x, { stan: "analiza", analiza: "", proby: (x.proby || 0), nastepna: new Date(Date.now() + VT_CZEKAJ * 2.5).toISOString(), kiedy: teraz() });   // ktoś go właśnie wysłał – wynik jeszcze się liczy
}
async function vtKrok({ f, co }) {
  const x = VT.pliki[f.sha] ||= {};
  ST.vt.teraz = `${f.gra}: ${co === "wyslij" ? `wysyłam plik do sprawdzenia (${rozm(f.rozmiar)})` : co === "analiza" ? "odbieram wynik" : co === "odnow" ? "proszę o ponowne sprawdzenie" : "sprawdzam odcisk pliku"}`;
  try {
    if (co === "sprawdz") {
      try { vtRaport(f, x, (await vtZapytanie("GET", "/files/" + f.sha)).data?.attributes); }
      catch (e) { if (e.status !== 404) throw e; Object.assign(x, { stan: f.rozmiar > VT_MAX ? "za_duzy" : "nieznany", kiedy: teraz() }); delete x.opis; }
    } else if (co === "wyslij") {
      if (!fs.existsSync(f.sciezka)) { Object.assign(x, { stan: "blad", opis: "brak pliku w kopii", kiedy: teraz() }); return; }
      let adres = "/files";
      if (f.rozmiar > VT_MALY) { adres = (await vtZapytanie("GET", "/files/upload_url")).data; if (!/^https:\/\//.test(adres || "") && !process.env.GP_VT_API) throw new Error("VirusTotal nie dał adresu do wysłania"); await spij(VT_ODSTEP); }
      const blob = fs.openAsBlob ? await fs.openAsBlob(f.sciezka) : new Blob([await fsp.readFile(f.sciezka)]);
      const fd = new FormData(); fd.append("file", blob, f.nazwa);
      const d = await vtZapytanie("POST", adres, fd, 3 * 3600e3);
      Object.assign(x, { stan: "analiza", analiza: d.data?.id || "", proby: 0, nastepna: new Date(Date.now() + VT_CZEKAJ).toISOString(), wyslano: teraz(), kiedy: teraz() });
      log(`🧪 VirusTotal: wysłano do sprawdzenia ${f.gra} (${f.nazwa}, ${rozm(f.rozmiar)}) – wynik za kilka minut.`);
    } else if (co === "odnow") {
      const d = await vtZapytanie("POST", `/files/${f.sha}/analyse`);
      Object.assign(x, { stan: "analiza", analiza: d.data?.id || "", proby: 0, nastepna: new Date(Date.now() + VT_CZEKAJ).toISOString(), kiedy: teraz() });
    } else if (co === "analiza") {
      if (!x.analiza) { const d = await vtZapytanie("GET", "/files/" + f.sha).catch(e => { if (e.status === 404) return null; throw e; }); if (d) vtRaport(f, x, d.data?.attributes); else x.stan = "nieznany"; }
      else {
        const a = (await vtZapytanie("GET", "/analyses/" + encodeURIComponent(x.analiza))).data?.attributes || {};
        if (a.status === "completed") vtZapiszWynik(f, x, a.stats, a.results, a.date ? new Date(a.date * 1000).toISOString() : teraz());
        else x.nastepna = new Date(Date.now() + VT_CZEKAJ * Math.min((x.proby || 0) + 1, 5)).toISOString();
      }
      if (x.stan === "analiza" && ++x.proby >= 15) Object.assign(x, { stan: "blad", opis: "VirusTotal długo nie kończy sprawdzania – spróbuję jutro", kiedy: teraz() });
    }
    delete x.siec;
  } catch (e) {
    if (e.status === 401 || e.status === 403) { ST.vtZlyKlucz = true; log("🧪 VirusTotal: klucz nie działa (" + e.message + ") – wpisz go jeszcze raz w ustawieniach.", "uw"); return; }
    if (e.status === 429) { const l = vtLicznik(); if (l.ile > VT_DZIENNIE * 0.8) l.ile = VT_DZIENNIE; ST.vtPauza = Date.now() + 5 * 60000; zapiszUst(); return; }   // limit VirusTotal – czekamy
    if (!e.status) {   // brak internetu itp. – próba za 5 min
      ST.vtPauza = Date.now() + 5 * 60000; ST.vtBlad = String(e.message || e).slice(0, 120);
      // (1.3.17, 20.12) ten sam plik 3 razy z rzędu bez połączenia (np. wysyłka 435 MB zrywa się) – odkładamy go na jutro, żeby nie blokował całej kolejki
      x.siec = (x.siec || 0) + 1;
      if (x.siec >= 3) { delete x.siec; Object.assign(x, { stan: "blad", opis: "3 razy nie udało się połączyć przy tym pliku (" + ST.vtBlad.slice(0, 60) + ") – spróbuję jutro", kiedy: teraz() }); log(`🧪 VirusTotal: ${f.gra} (${f.nazwa}) – 3 razy bez połączenia, odkładam na jutro i biorę następne pliki.`, "uw"); }
      return;
    }
    Object.assign(x, { stan: "blad", opis: String(e.message || e).slice(0, 140), kiedy: teraz() });
  } finally { ST.vt.teraz = ""; }
}
function vtOpis(l = vtLicznik()) {
  const pl = vtPliki(), czeka = new Set(pl.filter(f => vtCzeka(VT.pliki[f.sha])).map(f => f.sha)).size;
  return `dziś ${l.ile}/${VT_DZIENNIE + 10} zapytań · ${czeka ? "do sprawdzenia: " + czeka + " plików" : "wszystko sprawdzone"}`;
}
async function vtPetla() {
  for (;;) {
    try {
      if (!VT_KLUCZ) { ST.vt = { stan: "brak", opis: "brak klucza – wpisz go niżej (wyniki tylko dla Ciebie)" }; await spij(3000); continue; }
      if (ST.vtZlyKlucz) { ST.vt = { stan: "blad", opis: "klucz nie działa – wpisz go jeszcze raz" }; await spij(3000); continue; }
      if (!folderKopii()) { ST.vt = { stan: "brak", opis: "najpierw wybierz folder kopii" }; await spij(5000); continue; }
      const l = vtLicznik();
      if (l.ile >= VT_DZIENNIE) { ST.vt = { stan: "ok", opis: `dzienny limit wykorzystany (${l.ile}) – dalej o ${vtOdnowa()}` + " · " + vtOpis(l).split(" · ")[1] }; await spij(30000); continue; }
      if (Date.now() < (ST.vtPauza || 0)) { ST.vt = { stan: "praca", opis: (ST.vtBlad ? "brak połączenia z VirusTotal" : "VirusTotal poprosił o przerwę") + ` – ponowię o ${new Date(ST.vtPauza).toLocaleTimeString("pl-PL", { hour: "2-digit", minute: "2-digit" })}` }; await spij(5000); continue; }
      ST.vtBlad = "";
      const z = vtNastepne();
      if (!z) { ST.vt = { stan: "ok", opis: vtOpis(l) }; await spij(20000); continue; }
      ST.vt = { stan: "praca", opis: vtOpis(l) };
      await vtKrok(z); zapiszVT();
      ST.vt.opis = vtOpis();
      await spij(VT_ODSTEP);
    } catch (e) { log("🧪 VirusTotal: " + (e.message || e), "uw"); await spij(60000); }
  }
}
// podsumowanie dla jednego spolszczenia (wszystkie jego pliki): najgorszy wynik
function vtDlaWpisu(k) {
  if (!VT_KLUCZ && !Object.keys(VT.pliki).length) return null;
  const v = (ST.kopia.wpisy[k]?.wersje || []).filter(x => !x.brakPlikow).slice(-1)[0];
  const pl = (v?.pliki || []).filter(f => f.sha256); if (!pl.length) return null;
  const o = { wykrycia: 0, silniki: 0, nazwy: [], czeka: 0, zaDuzy: 0, blad: 0, sha: pl[0].sha256, plikow: pl.length };
  for (const f of pl) {
    const x = VT.pliki[f.sha256];
    if (vtCzeka(x)) { o.czeka++; continue; }
    if (x.stan === "za_duzy") { o.zaDuzy++; continue; }
    if (x.stan === "blad") { o.blad++; o.opis = x.opis; continue; }
    const n = (x.wykrycia || 0) + (x.podejrz || 0);
    if (n > o.wykrycia) { o.wykrycia = n; o.sha = f.sha256; }
    o.silniki = Math.max(o.silniki, x.silniki || 0);
    o.nazwy.push(...(x.nazwy || []).map(z => pl.length > 1 ? `${path.basename(f.nazwa)} – ${z}` : z));
  }
  o.nazwy = o.nazwy.slice(0, 8);
  o.podejrzany = o.wykrycia >= VT_PROG;
  o.przejrzane = o.podejrzany && VT.przejrzane[k] === pl.map(f => f.sha256).sort().join(",");
  return o;
}
function vtPodejrzane() { let n = 0; for (const k of new Set(ST.lista.map(p => p.klucz))) { const o = vtDlaWpisu(k); if (o && o.podejrzany && !o.przejrzane) n++; } return n; }   // tak samo jak lista w zakładce

// ---------- wyniki na stronę: skan-pc.json w repozytorium spolszczenia-skaner ----------
async function gh(metoda, sciezka, body) {
  const r = await fetch(`https://api.github.com/repos/${REPO}${sciezka ? "/" + sciezka : ""}`, {   // bez „/” na końcu – inaczej GitHub odpowiada 404
    method: metoda, headers: { authorization: `Bearer ${KLUCZ}`, "user-agent": UA, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", ...(body ? { "content-type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(120000) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(`GitHub ${r.status}: ${d.message || ""}`.trim()); e.status = r.status; throw e; }
  return d;
}
async function sprawdzKlucz() {
  if (!KLUCZ) { ST.github = { stan: "brak", opis: "brak klucza – wyniki zostają tylko na tym komputerze" }; return false; }
  try { const d = await gh("GET", ""); ST.github = d.permissions && d.permissions.push === false ? { stan: "blad", opis: "klucz bez prawa zapisu (Contents: Read and write)" } : { stan: "ok", opis: "połączony" }; return ST.github.stan === "ok"; }
  catch (e) { ST.github = { stan: "blad", opis: e.status === 401 ? "klucz nieważny albo wygasł" : e.status === 404 ? "klucz nie ma dostępu do spolszczenia-skaner" : String(e.message).slice(0, 100) }; return false; }
}
// ---------- (1.2.3) lista archiwum na stronę: archiwum-pc.json ----------
// Strona /archiwum/ pokazuje, co jest w kopii – także starsze wersje, które zostają na dysku po aktualizacji spolszczenia.
// Wysyłamy tylko to, co potrzebne do listy: grę, autora, wersję, datę, wynik skanu, nazwy i rozmiary plików (bez ścieżek z dysku i bez adresów).
function archiwumWpisy() {
  const w = {};
  for (const [k, x] of Object.entries(ST.kopia.wpisy || {})) {
    const wersje = (x.wersje || []).filter(v => !v.brakPlikow && (v.pliki || []).length)
      .map(v => ({ wersja: v.wersja || "", data: String(v.data || "").slice(0, 10), werdykt: v.werdykt || "", pliki: v.pliki.map(f => ({ nazwa: f.nazwa, rozmiar: f.rozmiar || 0 })) }));
    if (wersje.length) w[k] = { gra: x.gra || "", autor: x.autor || "", wersje };
  }
  return w;
}
let archWyslane = "", archWysylam = false;
async function wyslijArchiwum() {
  if (!KLUCZ || archWysylam || ST.github.stan === "blad" || !folderKopii()) return;
  const wpisy = JSON.stringify(archiwumWpisy());
  if (wpisy === archWyslane || wpisy === "{}") return;
  archWysylam = true;
  try {
    if (!archWyslane) {                                     // po starcie: porównaj z tym, co już jest w repozytorium – bez zmian nie wysyłamy
      try { const r = await fetch(RAW + "/archiwum-pc.json?" + Date.now(), { signal: AbortSignal.timeout(60000) }); if (r.ok) { const d = await r.json(); if (JSON.stringify(d.wpisy || {}) === wpisy) { archWyslane = wpisy; return; } } } catch { /* wyślemy */ }
    }
    const tresc = JSON.stringify({ zrobiono: teraz(), program: WERSJA, wpisy: JSON.parse(wpisy) }, null, 1) + "\n";
    for (let proba = 0; proba < 3; proba++) {
      let sha; try { sha = (await gh("GET", "contents/archiwum-pc.json")).sha; } catch (e) { if (e.status !== 404) throw e; }
      try {
        await gh("PUT", "contents/archiwum-pc.json", { message: "Lista archiwum z komputera", content: Buffer.from(tresc).toString("base64"), ...(sha ? { sha } : {}) });
        archWyslane = wpisy; log("Wysłano listę archiwum na stronę (strona /archiwum/ odświeży się po najbliższym przebiegu automatu).", "ok"); return;
      } catch (e) { if (e.status !== 409 && e.status !== 422) throw e; await spij(2000); }
    }
  } catch (e) { log("Nie udało się wysłać listy archiwum: " + (e.message || e), "uw"); }
  finally { archWysylam = false; }
}
// (1.3.11) niedziałające linki → linki-pc.json w repo; strona: Pulpit → zakładka „Linki” (sekcja skanera).
// „nie” = pewny błąd (404, 410, plik usunięty, domena nie istnieje); „pod” = podejrzenie (inny błąd pobierania: czas, 5xx, strona bez pliku, obrazek zamiast pliku).
// Captcha / logowanie / 403 / duże pliki / limit Mega / „pobiorę sam” to nie błąd linku – pomijane. Naprawiony albo zmieniony link znika sam z listy.
function linkiWpisy() {
  const o = {};
  for (const p of ST.lista || []) {
    const pr = ST.kopia.proby[p.klucz];
    if (!pr || pr.recznie || pr.url !== p.link || pr.wersja !== p.wersja || (pr.pobierz || "") !== (p.pobierz || "") || wersjaWKopii(p)) continue;
    const b = String(pr.blad || "");
    if (BLAD_DUZE.test(b) || BLAD_LIMIT.test(b) || BLAD_NIEPELNY.test(b) || BLAD_MIEJSCE.test(b) || (samDuzy(p) && /^strona: /.test(b)) || /link do folderu|captcha|logowania|HTTP 403|link Mega bez klucza|Defender/i.test(b) || ST.lnd.has(p.link)) continue;
    const f = okFiltr(p.link, pr.kiedy); if (!f) continue;
    if (f.nadal && okT(p.link) && BLAD_RECZNE.test(b)) continue;   // (1.3.14) admin: „działa”, a skaner nie umie pobrać sam (np. przycisk w skrypcie) – nie wracamy co 14 dni
    o[p.klucz] = { u: p.link, gra: p.gra || "", autor: p.autor || "", b: b.replace(/\s+/g, " ").slice(0, 140), t: pr.kiedy || "", poz: BLAD_MARTWY.test(b) ? "nie" : "pod", ...f };
  }
  // (1.3.11) cotygodniowe sprawdzanie linków: spolszczenia z kopii, których link 2 razy z rzędu (co najmniej 12 h odstępu) nie dał pliku
  for (const p of ST.lista || []) {
    const z = (ST.kopia.sonda || {})[p.klucz];
    if (o[p.klucz] || !z || z.url !== p.link || (z.n || 0) < 2 || ST.lnd.has(p.link)) continue;
    const f = okFiltr(p.link, z.t); if (!f) continue;
    o[p.klucz] = { ...f, u: p.link, gra: p.gra || "", autor: p.autor || "", b: String(z.blad || "").replace(/\s+/g, " ").slice(0, 120) + " (sprawdzanie linków)", t: z.t || "", poz: SONDA_MARTWY.test(z.blad || "") ? "nie" : "pod" };
  }
  return o;
}
// ---------- (1.3.11) sprawdzanie linków: raz w tygodniu w nocy każdy link spolszczenia z kopii – bez pobierania pliku ----------
// (skan.mjs w trybie SONDA: strona → link → hosting jak przy pobieraniu, ale kończy na nagłówkach / liście plików). Błąd liczy się dopiero
// przy 2. próbie (powtórka po ≥12 h, poza tygodniowym rytmem) – chwilowa awaria serwera nie robi alarmu. Wynik: kopia.json → sonda[klucz] = { url, t, n, blad }.
// Captcha / logowanie / 403 / limity to „nie wiadomo” – nie liczą się. Nowości z katalogu w trakcie wchodzą między linki (jak przy skanie kopii).
const SONDA_CO = 7 * 24 * 3600e3, SONDA_PONOW = 12 * 3600e3, SONDA_ODSTEP = +process.env.GP_SONDA_ODSTEP || 4000;
const SONDA_MARTWY = new RegExp(BLAD_MARTWY.source + "|konto autora zablokowane", "i");
const SONDA_NIEWIEM = /captcha|logowania|HTTP 403|HTTP 429|HTTP 5\d\d|limit|over ?quota|chwilowo|serwer zajęty|spróbuj później|za duży|za dużo/i;
ST.sonda = null;
function sondaLista(powtorka) {
  const sd = ST.kopia.sonda || {}, od = UST.sondaTrwa ? Date.parse(UST.sondaTrwa) || 0 : 0;   // uwaga: Date.parse(0) = rok 2000
  return (ST.lista || []).filter(p => {
    if (p.tylkoRecznie || stan(p) !== "kopia" || ST.lnd.has(p.link)) return false;
    const z = sd[p.klucz];
    if (powtorka) return z && tenSamUrl(z.url, p.link) && z.n === 1 && Date.now() - (Date.parse(z.t) || 0) > SONDA_PONOW;
    return !(od && z && tenSamUrl(z.url, p.link) && Date.parse(z.t) >= od);                   // wznowienie przerwanego przebiegu – pomijamy już sprawdzone
  });
}
async function sondaPrzebieg(lista, pelny) {
  ST.dziala = true; ST.stop = false; ST.kopia.sonda ||= {};
  if (pelny && !UST.sondaTrwa) { UST.sondaTrwa = teraz(); zapiszUst(); }
  ST.sonda = { razem: lista.length, zrobione: 0, bledy: 0, nowe: 0, start: Date.now(), pelny };
  log(pelny ? `🔗 Sprawdzam linki: ${lista.length} spolszczeń z kopii (bez pobierania, ok. ${Math.max(1, Math.round(lista.length * (SONDA_ODSTEP + 1500) / 60000))} min).` : `🔗 Sprawdzam ponownie ${lista.length} ${lista.length === 1 ? "link, który" : "linki, które"} wcześniej nie ${lista.length === 1 ? "działał" : "działały"}.`);
  const tmp = path.join(folderKopii(), "_pobieranie", "_sonda"), wlacz = () => S.ustaw({ maks: GB, czas: 90000, megaNode: true, sonda: true });
  let calosc = false; wlacz();
  try {
    for (const p of lista) {
      while (!ST.stop && ST.pilne.length) {                    // nowość z katalogu – najpierw ona (z pobraniem i skanem)
        const q = nastepny(); if (!q) break;
        log(`Sprawdzanie linków czeka chwilę – najpierw nowość: ${q.gra}.`); ST.praca = null;
        try { await zrobJeden(q); } catch (e) { log(`Nowość ${q.gra}: ${e.message || e}`, "zl"); }
        if (ST.nowe.has(q.klucz)) { ST.nowe.delete(q.klucz); await wyslijWyniki(); nowosciGotowe(); }
        wlacz();
      }
      if (ST.stop) break;
      if (stan(p) !== "kopia") { ST.sonda.zrobione++; continue; }
      ST.praca = { klucz: p.klucz, gra: p.gra, autor: p.autor, etap: `Sprawdzam link ${ST.sonda.zrobione + 1} / ${ST.sonda.razem} (bez pobierania)…`, bajty: 0, start: Date.now() };
      let blad = "";
      try { await S.pobierzPliki(p.pobierz || p.link, tmp); } catch (e) { blad = String(e.message || e).replace(/\s+/g, " ").slice(0, 160); }
      const z = ST.kopia.sonda[p.klucz], bylo = z && tenSamUrl(z.url, p.link) ? z.n || 0 : 0;
      if (!blad) ST.kopia.sonda[p.klucz] = { url: p.link, t: teraz(), n: 0 };
      else if (SONDA_NIEWIEM.test(blad)) ST.kopia.sonda[p.klucz] = { ...(z && tenSamUrl(z.url, p.link) ? z : { n: 0 }), url: p.link, t: teraz() };
      else {
        ST.kopia.sonda[p.klucz] = { url: p.link, t: teraz(), n: bylo + 1, blad }; ST.sonda.bledy++;
        if (bylo + 1 === 2) { ST.sonda.nowe++; log(`🔗 Link nie działa (sprawdzone 2 razy): ${p.gra} – ${blad}`, "uw"); }
      }
      ST.sonda.zrobione++;
      if (ST.sonda.zrobione % 25 === 0) zapiszKopie();
      await spij(SONDA_ODSTEP);
    }
    calosc = !ST.stop;
  } finally {
    S.ustaw({ sonda: false }); ST.praca = null; fs.rmSync(tmp, { recursive: true, force: true }); zapiszKopie();
    if (pelny && (calosc || ST.recznyStop)) { delete UST.sondaTrwa; if (calosc) UST.sondaKiedy = teraz(); zapiszUst(); }
    const q = ST.sonda;
    log(`🔗 Sprawdzanie linków ${calosc ? "gotowe" : "zatrzymane"}: ${q.zrobione} z ${q.razem}` + (q.bledy ? `, nie odpowiada: ${q.bledy} (zgłoszę te, które nie zadziałają też przy 2. próbie za ≥12 h)` : ", wszystkie działają") + (q.nowe ? `, nowe niedziałające: ${q.nowe} → Pulpit → Linki` : "") + ".", q.nowe ? "uw" : "ok");
    ST.sonda = null; ST.dziala = false;
    await wyslijWyniki();
    if (UST.auto !== false && !ST.recznyStop) setTimeout(() => autoPraca(false), 3000);
  }
}
// co 10 min: pełny przebieg raz w tygodniu w nocy (1:00–6:00), powtórki błędnych linków po 12 h o każdej porze; tylko gdy program nic innego nie robi
function sondaPlanuj() {
  if (UST.auto === false || ST.recznyStop || ST.dziala || ST.praca || ST.przeskan || ST.kopiowanie || ST.reczne || !folderKopii() || !(ST.lista || []).length) return;
  if (!S.ustaw || ST.listaBlad) return;                          // niepełna lista (źródło nie działa) – nie teraz
  const h = new Date().getHours();
  if (UST.sondaTrwa || (Date.now() - (UST.sondaKiedy ? Date.parse(UST.sondaKiedy) || 0 : 0) > SONDA_CO && h >= 1 && h < 6)) {
    const l = sondaLista(false);
    if (l.length) return void sondaPrzebieg(l, true).catch(e => log("Sprawdzanie linków: " + (e.message || e), "zl"));
    delete UST.sondaTrwa; UST.sondaKiedy = teraz(); zapiszUst(); return;
  }
  const pw = sondaLista(true);
  if (pw.length) sondaPrzebieg(pw, false).catch(e => log("Sprawdzanie linków: " + (e.message || e), "zl"));
}
setInterval(sondaPlanuj, +process.env.GP_SONDA_CO || 10 * 60000);
let linkiWyslane = "", linkiWysylam = false;
// (1.3.12) linki, przy których chmura ma błąd, a mini PC ma plik w kopii (np. pobrany ręcznie) – strona chowa wtedy wiersz „chmura”
function linkiDzialaja() {
  const o = {};
  for (const p of ST.lista || []) {
    const c = ST.chmura[p.klucz]; if (!c || !c.blad || c.url !== p.link || stan(p) !== "kopia") continue;
    const v = wersjaWKopii(p); if (v) o[p.link] = v.data || teraz();
  }
  return o;
}
async function wyslijLinki() {
  if (!KLUCZ || linkiWysylam || ST.github.stan === "blad" || !(ST.lista || []).length) return;
  await okLaduj();
  const lw = linkiWpisy(), dz = linkiDzialaja(), wpisy = JSON.stringify({ wpisy: lw, dziala: dz });
  if (wpisy === linkiWyslane) return;
  linkiWysylam = true;
  try {
    if (!linkiWyslane) {
      try { const r = await fetch(RAW + "/linki-pc.json?" + Date.now(), { signal: AbortSignal.timeout(60000) }); if (r.ok) { const d = await r.json(); if (JSON.stringify({ wpisy: d.wpisy || {}, dziala: d.dziala || {} }) === wpisy) { linkiWyslane = wpisy; return; } } } catch { /* wyślemy */ }
    }
    const tresc = JSON.stringify({ zrobiono: teraz(), program: WERSJA, wpisy: lw, dziala: dz }, null, 1) + "\n";
    for (let proba = 0; proba < 3; proba++) {
      let sha; try { sha = (await gh("GET", "contents/linki-pc.json")).sha; } catch (e) { if (e.status !== 404) throw e; }
      try {
        await gh("PUT", "contents/linki-pc.json", { message: "Niedziałające linki z komputera", content: Buffer.from(tresc).toString("base64"), ...(sha ? { sha } : {}) });
        const n = Object.keys(lw).length;
        linkiWyslane = wpisy; log(`Wysłano listę niedziałających linków na stronę (${n}) – Pulpit → Linki.`, "ok"); return;
      } catch (e) { if (e.status !== 409 && e.status !== 422) throw e; await spij(2000); }
    }
  } catch (e) { log("Nie udało się wysłać listy linków: " + (e.message || e), "uw"); }
  finally { linkiWysylam = false; }
}
let wysylam = false;
async function wyslijWyniki() {
  wyslijArchiwum().catch(() => {});                         // lista archiwum i (1.3.11) niedziałające linki idą przy każdej okazji wysyłania wyników (tylko gdy się zmieniły)
  wyslijLinki().catch(() => {});
  if (!ST.doWyslania || !KLUCZ || wysylam || ST.github.stan === "blad") return;
  wysylam = true; const ile = ST.doWyslania;
  try {
    for (let proba = 0; proba < 3; proba++) {
      let sha; try { sha = (await gh("GET", "contents/skan-pc.json")).sha; } catch (e) { if (e.status !== 404) throw e; }
      const tresc = JSON.stringify(ST.pc, null, 1) + "\n";
      try {
        await gh("PUT", "contents/skan-pc.json", { message: `Skan z komputera: ${ile} ${ile === 1 ? "plik" : "plików"}`, content: Buffer.from(tresc).toString("base64"), ...(sha ? { sha } : {}) });
        ST.doWyslania = Math.max(0, ST.doWyslania - ile); ST.wyslano += ile; ST.ostatnieWyslanie = Date.now(); ST.github = { stan: "ok", opis: "połączony" };
        log(`Wysłano wyniki na stronę (${ile}). Plakietki zmienią się po najbliższym przebiegu automatu strony.`, "ok");
        return;
      } catch (e) { if (e.status !== 409 && e.status !== 422) throw e; await spij(2000); }
    }
  } catch (e) { log("Nie udało się wysłać wyników: " + (e.message || e), "uw"); if (e.status === 401 || e.status === 403 || e.status === 404) await sprawdzKlucz(); }
  finally { wysylam = false; }
}
// pierwszy raz na nowym komputerze: wyniki z repozytorium jako punkt startu
async function wczytajWynikiZRepo() {
  if (Object.keys(ST.pc.pliki).length) return;
  try { const r = await fetch(RAW + "/skan-pc.json", { signal: AbortSignal.timeout(60000) }); if (r.ok) { const d = await r.json(); if (d && d.pliki) { ST.pc = d; zapiszJson(PLIK_PC, ST.pc); } } } catch { /* brak */ }
}

// ---------- ręczne pobieranie: otwórz stronę, wyłap nowy plik w folderze Pobrane ----------
const TYMCZASOWE = /\.(crdownload|part|partial|tmp|opdownload|download)$|^desktop\.ini$|^~/i;
// (2.12, 1.0.4) adres otwieramy przez „url.dll” – „explorer.exe <adres>” potrafi zamiast strony otworzyć folder Dokumenty
function otworzAdres(url) { spawn("rundll32.exe", ["url.dll,FileProtocolHandler", url], { detached: true, stdio: "ignore", windowsHide: true }).unref(); }
function otworzWPrzegladarce(url) {
  if (!/^https?:\/\//i.test(url)) throw new Error("zły adres");
  if (WIN) otworzAdres(url);
  else log("Otwórz w przeglądarce: " + url);
}
// (1.3.20) czekanie na plik wstrzymuje automatyczną kolejkę (25–27.12 stała 2 dni po porzuconym „Otwórz i pobierz”) – po godzinie bez zmian
// w Pobranych program sam przestaje czekać. Rosnący plik (także .crdownload) liczy się jako zmiana, więc trwającego pobierania nie przerywa.
const RECZNE_MAKS = +process.env.GP_RECZNE_MAKS || 60 * 60000;
setInterval(() => {
  const r = ST.reczne; if (!r) return;
  if (Date.now() - (r.ruch || r.od) > RECZNE_MAKS) {
    ST.reczne = null;
    log(`„${(ST.lista.find(p => p.klucz === r.klucz) || {}).gra || "Ręczne pobieranie"}” – od godziny nic nowego w folderze Pobrane, przestaję czekać i wracam do kolejki. Żeby dodać plik, kliknij „Otwórz i pobierz” jeszcze raz.`, "uw");
    autoPraca(false); return;
  }
  let wsz; try { wsz = fs.readdirSync(POBRANE, { withFileTypes: true }).filter(d => d.isFile()); } catch { return; }
  const pliki = wsz.filter(d => !TYMCZASOWE.test(d.name)), slad = [];
  for (const d of wsz) {
    let st; try { st = fs.statSync(path.join(POBRANE, d.name)); } catch { continue; }
    if (Math.max(st.mtimeMs, st.birthtimeMs || 0) < r.od - 2000) continue;
    slad.push(d.name + ":" + st.size);
    if (TYMCZASOWE.test(d.name)) continue;
    const x = r.pliki[d.name];
    if (!x) r.pliki[d.name] = { rozmiar: st.size, stabilny: false, wybrany: true };
    else { x.stabilny = x.rozmiar === st.size && st.size > 0; x.rozmiar = st.size; }
  }
  for (const n of Object.keys(r.pliki)) if (!pliki.some(d => d.name === n)) delete r.pliki[n];
  r.trwa = slad.filter(x => TYMCZASOWE.test(x.replace(/:\d+$/, "")) && !/^desktop\.ini:/i.test(x)).length;   // (1.3.25) ile plików przeglądarka jeszcze pobiera
  if (slad.join("|") !== (r.slad || "")) { r.slad = slad.join("|"); r.ruch = Date.now(); }
}, 2000);

// ---------- kopia kopii: na inny dysk (np. zewnętrzny, offline) ----------
async function kopiujNaDysk(cel) {
  const zrod = folderKopii(); if (!zrod) throw new Error("brak folderu kopii");
  cel = path.resolve(cel);
  if (cel.toLowerCase().startsWith(path.resolve(zrod).toLowerCase())) throw new Error("folder docelowy nie może być w środku kopii");
  fs.mkdirSync(cel, { recursive: true });
  const lista = [];
  const przejdz = d => { for (const x of fs.readdirSync(d, { withFileTypes: true })) { if (x.name === "_pobieranie" || x.name === "_rozpakowane" || (x.name === KOSZ && d === zrod)) continue; const p = path.join(d, x.name); if (x.isDirectory()) przejdz(p); else lista.push(p); } };
  przejdz(zrod);
  const razem = lista.reduce((a, p) => a + fs.statSync(p).size, 0);
  ST.kopiowanie = { cel, pliki: lista.length, zrobione: 0, bajty: 0, razem, pominiete: 0 };
  log(`Kopiuję kopię na ${cel} (${lista.length} plików, ${rozm(razem)})…`);
  try {
    for (const p of lista) {
      const rel = path.relative(zrod, p), d = path.join(cel, rel), st = fs.statSync(p);
      let jest = false; try { const s2 = fs.statSync(d); jest = s2.size === st.size && s2.mtimeMs >= st.mtimeMs - 2000; } catch { /* brak */ }
      if (jest) ST.kopiowanie.pominiete++;
      else { fs.mkdirSync(path.dirname(d), { recursive: true }); await fsp.copyFile(p, d + ".kopiuje"); await fsp.rename(d + ".kopiuje", d); await fsp.utimes(d, st.atime, st.mtime); }
      ST.kopiowanie.zrobione++; ST.kopiowanie.bajty += st.size;
    }
    log(`Kopia na ${cel} gotowa (${ST.kopiowanie.zrobione - ST.kopiowanie.pominiete} nowych plików, ${ST.kopiowanie.pominiete} już było).`, "ok");
  } finally { ST.kopiowanie = null; }
}

// ---------- okno (strona na 127.0.0.1) ----------
const TOKEN = crypto.randomBytes(18).toString("hex");
const KATEGORIE = { czeka: "Czeka na pobranie", praca: "W trakcie", kopia: "W kopii", reczne: "Do pobrania ręcznie", duze: "Duże pliki", nie_dziala: "Link nie działa", blad: "Błąd (spróbuje przy następnym starcie)" };
// (1.3.23) zakładka „Nexus”: pliki z nexusmods.com, których jeszcze nie ma w kopii (Nexus nie pozwala na automaty – pobiera właściciel)
const zNexusa = p => /^https?:\/\/([\w-]+\.)*nexusmods\.com\//i.test(p.pobierz || p.link || "");
const doNexusa = (p, s) => (s === "reczne" || s === "blad") && zNexusa(p);
// (1.3.24) „Pomiń” w zakładce Nexus: właściciel nie chce tej wersji. Pozycja znika z list do pobrania i wraca sama, gdy zmieni się wersja albo link.
const pominiety = (p, s) => { const x = (UST.pominNexus || {})[p.klucz]; return !!x && doNexusa(p, s) && x.wersja === p.wersja && tenSamUrl(x.url, p.link); };
function wpisDoOkna(p) {
  const s = stan(p), v = wersjaWKopii(p), pr = ST.kopia.proby[p.klucz], w = ST.pc.pliki[p.klucz], c = ST.chmura[p.klucz];
  const wynik = w && tenSamUrl(w.url, p.link) && w.wersja === p.wersja ? w : null;
  const czekaNaSkan = !!v?.doSkanu && wynik?.werdykt !== "🔴", oV = v && !v.brakPlikow ? opisPlikow(v) : {};   // (1.3.25) nowy plik bez wyniku – nie pokazujemy 🟢 poprzedniego
  return { klucz: p.klucz, gra: p.gra, autor: p.autor, wersja: p.wersja, link: p.pobierz || p.link, strona: pr?.strona || "", stan: s, nexus: doNexusa(p, s), pominiete: pominiety(p, s),
    blad: (czekaNaSkan ? "czeka na sprawdzenie ClamAV-em – jeszcze nie uruchamiaj" : "") || (s === "czeka" && v && !v.brakPlikow ? "🔄 plik u źródła się zmienił (wykryła chmura) – pobiorę ponownie, poprzedni zostaje w archiwum" : "") || (s === "nie_dziala" && ST.lnd.has(p.link) ? "oznaczony na stronie „Link nie działa” – czekam na nowy link" : "") || pr?.blad || (s === "reczne" && c?.blad) || (p.tylkoRecznie && s !== "kopia" ? "wymaga logowania (Nexus Mods / CurseForge)" : ""),
    werdykt: czekaNaSkan ? "⏳" : wynik?.werdykt || v?.werdykt || "", doloz: s === "kopia" && (zNexusa(p) || w?.zrodlo === "pobrane ręcznie"), wykryto: [wynik?.clam?.nazwa && "ClamAV: " + wynik.clam.nazwa, wynik?.defender?.nazwa && "Defender: " + wynik.defender.nazwa, ...(wynik?.czujnik?.znalezione || []).map(z => z.opis)].filter(Boolean).join("; "),
    plik: oV.plik || wynik?.plik || "", rozmiar: oV.rozmiar || wynik?.rozmiar || (v ? (v.pliki || []).reduce((a, f) => a + (f.rozmiar || 0), 0) : 0), folder: v?.folder || "",
    vt: s === "kopia" || s === "czeka" ? vtDlaWpisu(p.klucz) : null };
}
function podsumowanie() {
  const ile = {}; let wKopii = 0, zagrozenia = 0, uwagi = 0;
  for (const p of ST.lista) { const s = stan(p); if (pominiety(p, s)) ile.pominiete = (ile.pominiete || 0) + 1; else { ile[s] = (ile[s] || 0) + 1; if (doNexusa(p, s)) ile.nexus = (ile.nexus || 0) + 1; } const w = ST.pc.pliki[p.klucz]; if (w && tenSamUrl(w.url, p.link)) { if (w.werdykt === "🔴") zagrozenia++; else if (w.werdykt === "🟡") uwagi++; } }
  for (const k of Object.values(ST.kopia.wpisy)) for (const v of k.wersje || []) wKopii += (v.pliki || []).reduce((a, f) => a + (f.rozmiar || 0), 0);
  return { ile, razem: ST.lista.length, wKopiiBajty: wKopii, zagrozenia, uwagi, vtPodejrzane: vtPodejrzane(), vtWykrycia: new Set(ST.lista.filter(p => vtDlaWpisu(p.klucz)?.podejrzany).map(p => p.klucz)).size };
}
function stanOkna() {
  return { wersja: WERSJA, pilne: ST.pilne.slice(), kopia: folderKopii(), wolne: folderKopii() ? wolneMiejsce() : 0, pobrane: POBRANE, dziala: ST.dziala, stop: ST.stop, praca: ST.praca,
    reczne: ST.reczne ? { ...ST.reczne, gra: (ST.lista.find(p => p.klucz === ST.reczne.klucz) || {}).gra } : null,
    clam: ST.clam, defender: ST.defender, github: ST.github, vt: ST.vt, vtKlucz: !!VT_KLUCZ, auto: UST.auto !== false, katalog: ST.katT, katalogSprawdzony: ST.katGotowe, kopiowanie: ST.kopiowanie, doWyslania: ST.doWyslania, wyslano: ST.wyslano, przeskan: ST.przeskan || null, ostatniPrzeskan: UST.przeskan || "", sonda: ST.sonda || null, ostatniaSonda: UST.sondaKiedy || "", doPrzeskanu: ST.dziala ? 0 : doPrzeskanu().length,
    lista: { ile: ST.lista.length, blad: ST.listaBlad, kiedy: ST.listaKiedy }, podsumowanie: podsumowanie(), kosz: koszOkno(), log: ST.log.slice(0, 80), dyski: dyski() };
}
function dyski() {
  const w = [];
  if (WIN) for (const l of "CDEFGHIJKLMNOPQRSTUVWXYZ") { const r = l + ":\\"; try { const s = fs.statfsSync(r); w.push({ dysk: r, wolne: s.bavail * s.bsize, razem: s.blocks * s.bsize }); } catch { /* brak */ } }
  else { try { const s = fs.statfsSync(os.homedir()); w.push({ dysk: os.homedir(), wolne: s.bavail * s.bsize, razem: s.blocks * s.bsize }); } catch { /* brak */ } }
  return w;
}
const czytajBody = q => new Promise((res, rej) => { let b = ""; q.on("data", d => { b += d; if (b.length > 1e6) q.destroy(); }); q.on("end", () => { try { res(b ? JSON.parse(b) : {}); } catch (e) { rej(e); } }); q.on("error", rej); });
const odp = (r, kod, o) => { r.writeHead(kod, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }); r.end(JSON.stringify(o)); };
const serwer = http.createServer(async (q, r) => {
  try {
    const u = new URL(q.url, "http://127.0.0.1");
    // tylko ten komputer i tylko nasze okno (losowy klucz w adresie) – inne strony w przeglądarce nie mogą tu nic kliknąć
    if (!/^(127\.0\.0\.1|localhost):\d+$/.test(q.headers.host || "")) return odp(r, 403, { blad: "zły adres" });
    if (u.pathname === "/" || u.pathname === "/index.html") {
      // (2.12) okno pod stałym adresem http://127.0.0.1:47123 (do zakładek). Klucz okna jest w środku strony – inne strony w przeglądarce
      // nie mogą jej odczytać (brak CORS), a adres musi być 127.0.0.1/localhost (sprawdzone wyżej), więc polecenia dalej wysyła tylko to okno.
      const html = fs.readFileSync(path.join(KAT, "okno.html"), "utf8").replace("__TOKEN__", TOKEN);
      r.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'" });
      return r.end(html);
    }
    if (!u.pathname.startsWith("/api/")) return odp(r, 404, { blad: "brak" });
    if (q.headers["x-gp"] !== TOKEN) return odp(r, 403, { blad: "brak klucza okna" });
    const a = u.pathname.slice(5), B = q.method === "POST" ? await czytajBody(q) : {};
    const znajdz = k => ST.lista.find(p => p.klucz === k);
    switch (a) {
      case "stan": return odp(r, 200, stanOkna());
      case "lista": {
        const kat = u.searchParams.get("kat") || "", fraza = (u.searchParams.get("q") || "").toLowerCase();
        let l = ST.lista.map(wpisDoOkna);
        if (kat === "uwagi") l = l.filter(x => x.werdykt === "🔴" || x.werdykt === "🟡");
        else if (kat === "vt") l = l.filter(x => x.vt && x.vt.podejrzany);
        else if (kat === "nexus") l = l.filter(x => x.nexus && !x.pominiete);
        else if (kat === "pominiete") l = l.filter(x => x.pominiete);
        else if (kat) l = l.filter(x => x.stan === kat && !x.pominiete);
        if (fraza) l = l.filter(x => (x.gra + " " + x.autor).toLowerCase().includes(fraza));
        if (kat === "vt") l.sort((x, y) => (x.vt.przejrzane ? 1 : 0) - (y.vt.przejrzane ? 1 : 0) || y.vt.wykrycia - x.vt.wykrycia || x.gra.localeCompare(y.gra, "pl"));   // nieprzejrzane i najwięcej wykryć na górze
        else l.sort((x, y) => (x.werdykt === "🔴" ? -1 : 0) - (y.werdykt === "🔴" ? -1 : 0) || x.gra.localeCompare(y.gra, "pl"));
        return odp(r, 200, { ile: l.length, wpisy: l.slice(0, 400) });
      }
      case "start": ST.recznyStop = false; praca(); return odp(r, 200, { ok: true });
      case "stop": ST.stop = true; ST.recznyStop = true; log("Zatrzymuję po bieżącym pliku…"); return odp(r, 200, { ok: true });
      case "auto": { UST.auto = !!B.wl; zapiszUst(); log(UST.auto ? "Praca całą dobę włączona – program sam rusza po uruchomieniu i co 3 godziny sprawdza nowe spolszczenia." : "Praca całą dobę wyłączona – pobieranie rusza tylko po kliknięciu „Start”.", "ok"); if (UST.auto) autoPraca(); return odp(r, 200, { ok: true }); }
      case "skanuj1": {   // (1.2.6) jeden plik z kopii jeszcze raz – te same antywirusy co „Przeskanuj kopię”, bez pobierania
        if (ST.dziala) throw new Error("program właśnie coś pobiera albo skanuje – poczekaj albo kliknij ⏸ Zatrzymaj");
        if (!folderKopii()) throw new Error("nie wybrano folderu kopii");
        if (ST.clam.stan !== "ok" && ST.defender.stan !== "ok") throw new Error("poczekaj, aż ClamAV albo Defender będzie gotowy");
        const l = doPrzeskanu().filter(x => x.k === B.klucz);
        if (!l.length) throw new Error("ten plik nie ma jeszcze pierwszego wyniku albo nie ma go w kopii – użyj „Pobierz teraz”");
        przeskanujKopie(l, true).catch(e => log("Skan pliku: " + (e.message || e), "zl")); return odp(r, 200, { ok: true });
      }
      case "sprawdz-linki": {                            // (1.3.11) sprawdzenie linków od razu (bez czekania na noc)
        if (ST.dziala || ST.praca || ST.przeskan) throw new Error("poczekaj, aż skończy się bieżąca praca (albo ją zatrzymaj)");
        const l = sondaLista(false); if (!l.length) throw new Error("brak spolszczeń w kopii do sprawdzenia");
        ST.recznyStop = false; delete UST.sondaTrwa; sondaPrzebieg(l, true).catch(e => log("Sprawdzanie linków: " + (e.message || e), "zl"));
        return odp(r, 200, { ok: true, ile: l.length });
      }
      case "przeskanuj": { const l = listaPrzeskanu(); ST.recznyStop = false; delete UST.przeskanTrwa; przeskanujKopie(l).catch(e => log("Skan kopii: " + (e.message || e), "zl")); return odp(r, 200, { ok: true, ile: l.length }); }
      case "folder": {
        const f = path.resolve(String(B.sciezka || "").trim()); if (!B.sciezka) throw new Error("podaj folder");
        if (ST.dziala) throw new Error("najpierw zatrzymaj pobieranie");
        fs.mkdirSync(f, { recursive: true }); const t = path.join(f, ".test-zapisu"); fs.writeFileSync(t, "ok"); fs.rmSync(t);
        UST.kopia = f; zapiszUst(); wczytajKopie(); sprawdzPliki(); log("Folder kopii: " + f, "ok");
        return odp(r, 200, { ok: true });
      }
      case "klucz": {
        const k = String(B.klucz || "").trim();
        if (!/^(github_pat_|ghp_)[\w]{20,}$/.test(k)) throw new Error("to nie wygląda na klucz GitHub (zaczyna się od github_pat_)");
        KLUCZ = k; if (!(await sprawdzKlucz())) { const o = ST.github.opis; KLUCZ = ""; throw new Error(o); }
        UST.klucz = dpapi("chron", k); zapiszUst(); log("Klucz GitHub zapisany (zaszyfrowany kontem Windows).", "ok"); wyslijWyniki();
        return odp(r, 200, { ok: true });
      }
      case "vtklucz": {                                  // (1.3.0) klucz VirusTotal – sprawdzony jednym zapytaniem, zapisany zaszyfrowany kontem Windows
        const k = String(B.klucz || "").trim();
        if (!/^[a-f0-9]{64}$/i.test(k)) throw new Error("to nie wygląda na klucz VirusTotal (64 znaki: cyfry i litery a–f)");
        const stary = VT_KLUCZ; VT_KLUCZ = k;
        try { await vtZapytanie("GET", "/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"); }   // plik testowy EICAR – VirusTotal zawsze go zna
        catch (e) { if (e.status !== 404) { VT_KLUCZ = stary; throw new Error(e.status === 401 || e.status === 403 ? "VirusTotal nie przyjął klucza – skopiuj go jeszcze raz" : e.message); } }
        UST.vtKlucz = dpapi("chron", k); zapiszUst(); ST.vtZlyKlucz = false; ST.vtPauza = 0;
        log("🧪 Klucz VirusTotal zapisany (zaszyfrowany kontem Windows). Sprawdzanie kopii rusza w tle – wyniki tylko na tym komputerze.", "ok");
        return odp(r, 200, { ok: true });
      }
      case "vt-ok": case "vt-cofnij": {                  // „✔ Sprawdziłem” – plik z wykryciem przejrzany ręcznie (wraca, gdy autor podmieni plik)
        const v = (ST.kopia.wpisy[B.klucz]?.wersje || []).filter(x => !x.brakPlikow).slice(-1)[0]; if (!v) throw new Error("brak w kopii");
        if (a === "vt-ok") VT.przejrzane[B.klucz] = (v.pliki || []).map(f => f.sha256).filter(Boolean).sort().join(","); else delete VT.przejrzane[B.klucz];
        zapiszVT(); return odp(r, 200, { ok: true });
      }
      case "otworz": case "doloz": {
        const p = znajdz(B.klucz); if (!p) throw new Error("nie ma takiego spolszczenia");
        if (a === "doloz" && stan(p) !== "kopia") throw new Error("tego spolszczenia nie ma jeszcze w kopii – użyj „Otwórz i pobierz”");
        const pr = ST.kopia.proby[p.klucz];
        let adres = B.strona && pr?.strona ? pr.strona : (p.pobierz || p.link);
        if (zNexusa(p) && /\/mods\/\d+\/?$/.test(adres)) adres = adres.replace(/\/$/, "") + "?tab=files";   // (1.3.23) od razu zakładka z plikami
        otworzWPrzegladarce(adres);
        ST.reczne = { klucz: p.klucz, od: Date.now(), pliki: {}, doloz: a === "doloz" };
        return odp(r, 200, { ok: true });
      }
      case "pomin": case "pomin-cofnij": {               // (1.3.24) „Pomiń” / „Przywróć” przy pliku z Nexusa
        const p = znajdz(B.klucz); if (!p) throw new Error("nie ma takiego spolszczenia");
        UST.pominNexus = UST.pominNexus || {};
        if (a === "pomin") {
          if (!doNexusa(p, stan(p))) throw new Error("pominąć można tylko plik z Nexusa, którego nie ma w kopii");
          UST.pominNexus[p.klucz] = { url: p.link, wersja: p.wersja, kiedy: teraz() };
        } else delete UST.pominNexus[p.klucz];
        zapiszUst();
        if (a === "pomin" && ST.reczne?.klucz === p.klucz) { ST.reczne = null; autoPraca(false); }   // nie czekamy już na ten plik
        return odp(r, 200, { ok: true });
      }
      case "reczne-anuluj": ST.reczne = null; autoPraca(false); return odp(r, 200, { ok: true });
      case "reczne-dodaj": {
        const rr = ST.reczne; if (!rr) throw new Error("nic nie czeka");
        const p = znajdz(rr.klucz), nazwy = (B.pliki || []).filter(n => rr.pliki[n]);
        if (!p || !nazwy.length) throw new Error("zaznacz pliki");
        if (ST.praca || ST.dziala) throw new Error("poczekaj, aż skończy się bieżący plik (albo zatrzymaj pobieranie)");
        ST.reczne = null;
        const sciezki = nazwy.map(n => path.join(POBRANE, n));
        (rr.doloz ? dolozPliki(p, sciezki) : zrobJeden(p, { recznePliki: sciezki })).catch(e => log(`${p.gra}: ${e.message || e}`, "zl")).then(() => wyslijWyniki()).then(() => autoPraca(false));   // (1.3.20) potem dalej kolejka
        return odp(r, 200, { ok: true });
      }
      case "duzy": case "ponow": {
        const p = znajdz(B.klucz); if (!p) throw new Error("nie ma takiego spolszczenia");
        if (ST.praca || ST.dziala) throw new Error("poczekaj, aż skończy się bieżący plik (albo zatrzymaj pobieranie)");   // (1.2.5) także gdy działa kolejka – między plikami ST.praca jest na chwilę puste
        if (a === "ponow") { delete ST.kopia.proby[p.klucz]; ST.sesja.delete(p.klucz); zapiszKopie(); }
        zrobJeden(p, { duzy: a === "duzy" }).then(() => wyslijWyniki());
        return odp(r, 200, { ok: true });
      }
      case "teraz": {                                    // (2.12) „Pobierz teraz” – na początek kolejki, także w trakcie pracy
        const p = znajdz(B.klucz); if (!p) throw new Error("nie ma takiego spolszczenia");
        delete ST.kopia.proby[p.klucz]; ST.sesja.delete(p.klucz); zapiszKopie();
        ST.pilne = [p.klucz, ...ST.pilne.filter(k => k !== p.klucz)];
        log(ST.dziala ? `„${p.gra}” – pobiorę jako następne.` : `Pobieram „${p.gra}”…`);
        if (!ST.dziala) praca();
        return odp(r, 200, { ok: true, kolejka: ST.pilne.length });
      }
      case "recznie": {                                  // „pobiorę sam” – przenieś na listę ręcznych
        const p = znajdz(B.klucz); if (!p) throw new Error("nie ma takiego spolszczenia");
        ST.kopia.proby[p.klucz] = { ...(ST.kopia.proby[p.klucz] || {}), url: p.link, wersja: p.wersja, ...(p.pobierz ? { pobierz: p.pobierz } : {}), blad: ST.kopia.proby[p.klucz]?.blad || "pobiorę sam", recznie: true, kiedy: teraz() }; zapiszKopie();
        return odp(r, 200, { ok: true });
      }
      case "pokaz": {
        const p = znajdz(B.klucz), v = p && wersjaWKopii(p); if (!v) throw new Error("brak w kopii");
        const d = path.join(folderKopii(), v.folder); if (WIN) spawn("explorer.exe", [d], { detached: true, stdio: "ignore" }).unref();
        return odp(r, 200, { ok: true });
      }
      case "kosz-przywroc": przywrocZKosza(String(B.klucz || "")); wyslijArchiwum().catch(() => {}); return odp(r, 200, { ok: true });   // (1.3.22)
      case "kopiuj": {
        if (ST.kopiowanie) throw new Error("kopiowanie już trwa");
        const cel = String(B.cel || "").trim(); if (!cel) throw new Error("podaj folder na drugim dysku");
        kopiujNaDysk(cel).catch(e => log("Kopiowanie przerwane: " + (e.message || e), "zl"));
        return odp(r, 200, { ok: true });
      }
      case "wyslij": await wyslijWyniki(); return odp(r, 200, { ok: true });
      case "odswiez": await wczytajListe(); if (folderKopii()) { sprawdzPliki(); zapiszKopie(); } return odp(r, 200, { ok: true });   // (1.3.2) „Odśwież listę” widzi też pliki usunięte ręcznie z kopii
      case "koniec": odp(r, 200, { ok: true }); koniec(); return;
      default: return odp(r, 404, { blad: "nieznane polecenie" });
    }
  } catch (e) { odp(r, 400, { blad: String(e.message || e) }); }
});
function sprawdzPliki() {          // czy pliki z kopii są na miejscu (np. po przeniesieniu na inny dysk albo usunięciu ręcznie – 1.3.2: też przy „Odśwież listę”)
  let brak = 0, stare = 0, naprawione = 0;
  const naLiscie = new Set(ST.lista.map(p => p.klucz));   // (1.3.8) spolszczenia, których nie ma już w katalogu (np. stare GTA DRE), to archiwum, nie „brak”
  // (1.3.5) folder/plik zapisany w spisie z kropką lub spacją na końcu (Windows ją obciął) – szukamy też bez niej i poprawiamy spis
  const popraw = w => w.split(/[\\/]/).map(bezKropki).join(path.sep);
  // (1.3.6) plik zapisany dosłownie z kropką na końcu (zwykła ścieżka Windowsa go nie widzi) – dostęp przez \\?\ i zmiana nazwy na bez kropki
  const dlugi = x => WIN ? "\\\\?\\" + path.resolve(x) : x;
  const przemianuj = (folder, nazwa) => {
    const stara = path.join(folderKopii(), folder, nazwa), nowa = path.join(folderKopii(), popraw(folder), popraw(nazwa));
    if (fs.existsSync(nowa)) return true;
    if (!WIN || !fs.existsSync(dlugi(stara))) return false;
    try { fs.mkdirSync(path.dirname(nowa), { recursive: true }); fs.renameSync(dlugi(stara), nowa); return true; } catch { return false; }
  };
  for (const [klucz, k] of Object.entries(ST.kopia.wpisy)) (k.wersje || []).forEach((v, i, wsz) => {
    let jest = (v.pliki || []).every(f => fs.existsSync(path.join(folderKopii(), v.folder, f.nazwa)));
    if (!jest && v.folder && (v.pliki || []).every(f => przemianuj(v.folder, f.nazwa))) {
      v.folder = popraw(v.folder); for (const f of v.pliki || []) f.nazwa = popraw(f.nazwa); jest = true; naprawione++;
    }
    if (jest) { delete v.brakPlikow; return; }
    if (!v.brakPlikow) ST.sesja.delete(klucz); v.brakPlikow = true;
    if (i === wsz.length - 1 && naLiscie.has(klucz)) brak++; else stare++;     // (1.3.5) starsze wersje (archiwum) bez plików nie wracają do pobrania – nie straszymy nimi
  });
  if (naprawione) { log(`Poprawiono ${naprawione} ${naprawione === 1 ? "nazwę" : "nazw"} w kopii (kropka na końcu nazwy pliku lub folderu) – pliki są na miejscu.`, "ok"); zapiszKopie(); }
  if (!ST.lista.length) return;                         // (1.3.9) przy starcie programu lista jeszcze się wczytuje – liczymy dopiero z listą (inaczej stare wpisy spoza katalogu = „brak”)
  if (brak) log(`W folderze kopii brakuje plików ${brak} spolszczeń – zostaną pobrane jeszcze raz.`, "uw");
  if (stare) log(`Starsze wersje bez plików w folderze kopii: ${stare} (archiwum – nie da się ich już pobrać, to nie błąd).`);
}
async function koniec() {
  ST.stop = true; log("Zamykam program…");
  await wyslijWyniki().catch(() => {});
  ST.clam.stan = "koniec"; if (CLAMD) CLAMD.kill();
  setTimeout(() => process.exit(0), 500);
}
process.on("SIGINT", koniec);

// ---------- start ----------
serwer.listen(PORT, "127.0.0.1", async () => {
  const adres = `http://127.0.0.1:${PORT}/`;
  console.log(`\n  GryPoPolsku – Kopia i skaner spolszczeń ${WERSJA}\n  Okno programu: ${adres}\n  (nie zamykaj tego czarnego okna – to silnik programu)\n`);
  if (WIN && !process.env.GP_BEZ_OKNA) otworzAdres(adres);
  wczytajKopie(); if (folderKopii()) sprawdzPliki();
  fs.rmSync(path.join(folderKopii() || os.tmpdir(), "_pobieranie"), { recursive: true, force: true });
  fs.rmSync(path.join(folderKopii() || os.tmpdir(), "_rozpakowane"), { recursive: true, force: true });   // (1.2.7) resztki po przerwanym skanie dużego archiwum
  await wczytajWynikiZRepo();
  // (1.2.4) fałszywe alarmy ze starszych wersji: „zablokowany przy pobieraniu” bez nazwy zagrożenia od Defendera – usuwamy wynik i próbę (pobierze się ponownie)
  { let n = 0; for (const [k, v] of Object.entries(ST.pc.pliki || {})) if (v && v.defender && v.defender.nazwa === "zablokowany przy pobieraniu") { delete ST.pc.pliki[k]; delete ST.kopia.proby[k]; n++; }
    for (const [k, pr] of Object.entries(ST.kopia.proby || {})) if (pr && pr.blad === "zablokowany przez Defendera" && !(ST.pc.pliki[k] && ST.pc.pliki[k].defender)) { delete ST.kopia.proby[k]; n++; }
    if (n) { zapiszJson(PLIK_PC, ST.pc); zapiszKopie(); ST.doWyslania += n; log(`Usunięto ${n} fałszywy alarm („zablokowany przy pobieraniu” bez wykrycia Defendera) – plik zostanie pobrany ponownie.`, "uw"); } }
  // (1.3.18) Defender wyłączony: pliki, przy których Defender coś zgłaszał (🔴 / 🟡), sprawdzamy jeszcze raz samym ClamAV-em (dokonczClam, po 20 co 10 min)
  if (!DEFENDER_W_PROGRAMIE && !UST.bezDefendera) {
    let n = 0; for (const { w, v } of doPrzeskanu()) if (w.defender && w.defender.wynik !== "czysty") { v.doSkanu = 1; n++; }
    UST.bezDefendera = teraz(); zapiszUst(); if (n) { zapiszKopie(); log(`Microsoft Defender wyłączony w programie – ${n} ${n === 1 ? "plik, przy którym" : "pliki, przy których"} coś zgłaszał, sprawdzę jeszcze raz samym ClamAV-em.`); }
  }
  await Promise.all([
    wczytajListe().catch(e => { ST.listaBlad = String(e.message || e); log("Nie udało się pobrać listy: " + ST.listaBlad, "zl"); }),
    sprawdzKlucz(), sprawdzDefendera().catch(() => {}),
    przygotujClam().catch(e => { ST.clam = { stan: "blad", opis: String(e.message || e).slice(0, 120) }; }),
  ]);
  if (folderKopii() && ST.lista.length) sprawdzPliki();       // (1.3.9) policz braki dopiero z listą katalogu
  log("Program gotowy." + (!folderKopii() ? " Wybierz folder kopii." : UST.auto !== false ? " Praca całą dobę – zaczynam pobieranie sam." : " Kliknij „Start”, żeby pobierać."), "ok");
  if (UST.przeskanTrwa && folderKopii()) {                    // (1.3.7) wznowienie przerwanego skanu kopii
    const od = Date.parse(UST.przeskanTrwa), l = doPrzeskanu().filter(x => !(Date.parse(x.w.sprawdzono || 0) >= od));
    if (l.length && (ST.clam.stan === "ok" || ST.defender.stan === "ok")) {
      log(`Wznawiam przerwany skan kopii (zaczęty ${new Date(od).toLocaleString("pl-PL")}) – zostało ${l.length} spolszczeń.`, "ok");
      przeskanujKopie(l).catch(e => log("Skan kopii: " + (e.message || e), "zl"));
    } else if (!l.length) { delete UST.przeskanTrwa; UST.przeskan = teraz(); zapiszUst(); }
  }
  if (UST.auto !== false) setTimeout(() => autoPraca(!ST.lista.length), ST.lista.length ? 5000 : 5 * 60000);   // po restarcie komputera sieć bywa jeszcze niegotowa – wtedy lista od nowa za 5 min
  vtPetla();                                                   // (1.3.0) VirusTotal w tle – tylko gdy jest klucz
  zyje(); setTimeout(() => sprawdzKatalog().catch(() => {}), Math.min(KAT_CO, 60000));   // (1.3.4) znak „działam” + pierwszy rzut oka na katalog
  wyslijArchiwum().catch(() => {}); wyslijLinki().catch(() => {});
});
serwer.on("error", e => {
  if (e.code === "EADDRINUSE") {                            // (2.12) program już działa – zamiast błędu otwórz jego okno
    console.log(`\n  Program już działa – otwieram jego okno: http://127.0.0.1:${PORT}/\n  (to okienko możesz zamknąć)\n`);
    if (WIN && !process.env.GP_BEZ_OKNA) otworzAdres(`http://127.0.0.1:${PORT}/`);
    setTimeout(() => process.exit(0), 1500); return;
  }
  console.error(e); process.exit(1);
});
