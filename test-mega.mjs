// jednorazowy test (2.12): Mega bez megatools – porównanie odcisków z wynikami chmury (megatools)
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { sciagnijMegaNode, ustaw } from "./skan.mjs";
ustaw({ megaNode: true });
const W = JSON.parse(fs.readFileSync("skan-wyniki.json", "utf8")).pliki;
const wybrane = [];
for (const [k, v] of Object.entries(W)) {
  const link = v.pobierz || v.url; if (!/mega\.(nz|co\.nz)/.test(link) || v.blad || !v.pliki || v.rozmiar > 40e6) continue;
  if (v.zrodlo === "Mega" && wybrane.filter(x => x.typ === "plik").length < 3) wybrane.push({ typ: "plik", k, v, link });
  if (v.zrodlo === "Mega (folder)" && wybrane.filter(x => x.typ === "folder").length < 3) wybrane.push({ typ: "folder", k, v, link });
}
const kao = Object.values(W).find(v => /Kao Challengers/.test(v.gra || "") && v.pobierz); if (kao) wybrane.push({ typ: "plik", k: "kao", v: kao, link: kao.pobierz });
let ok = 0, zle = 0;
for (const x of wybrane) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "m-"));
  const t0 = Date.now();
  try {
    const p = await sciagnijMegaNode(x.link, dir);
    const moje = p.map(f => f.sha256).sort().join(","), chmura = x.v.pliki.map(f => f.sha256).sort().join(",");
    const zg = moje === chmura; zg ? ok++ : zle++;
    console.log(`${zg ? "OK " : "RÓŻNE"} ${x.typ} ${x.v.gra}: ${p.length} plików, ${p.reduce((a, f) => a + f.rozmiar, 0)} B, ${Math.round((Date.now() - t0) / 1000)} s | ${p.map(f => f.nazwa).slice(0, 4).join(", ")}`);
    if (!zg) console.log("   chmura:", x.v.pliki.map(f => f.nazwa + " " + f.rozmiar).join(", "));
  } catch (e) { zle++; console.log(`BŁĄD ${x.typ} ${x.v.gra}: ${e.message}`); }
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`zgodne: ${ok}, różne/błędy: ${zle}`);
