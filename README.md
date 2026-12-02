# Skaner plików spolszczeń – GryPoPolsku.pl

Sprawdza pliki spolszczeń podlinkowanych w katalogu [GryPoPolsku.pl](https://grypopolsku.pl) (na razie: VetSpolszczenia).

- **ClamAV** – darmowy antywirus.
- **Nasz czujnik** – zagląda do archiwum (7-Zip), czyta skrypty (.bat, .ps1, .py, .vbs…) i szuka groźnych działań:
  ukryty/zakodowany kod, autostart, wyłączanie antywirusa, zaplanowane zadania, ściąganie z nieznanych stron,
  pliki udające dokumenty (`instrukcja.pdf.exe`). Do tego opis zwykłym językiem, co robi instalator.

Pliki **nigdy nie są uruchamiane** – tylko ściągane, czytane i od razu usuwane. Repozytorium nie ma żadnych kluczy do strony.

Wyniki: [`skan-wyniki.json`](skan-wyniki.json) – 🟢 czysto · 🟡 do sprawdzenia · 🔴 zagrożenie · ✗ nie dało się sprawdzić
(np. Mega – pliki szyfrowane).

Gdy w katalogu musi zostać strona albo film (np. YouTube), a plik leży gdzie indziej – wpisz parę „link z katalogu → link do pliku” w [`pliki-zamiast.json`](pliki-zamiast.json).

Chcesz sprawdzić plik sam? Wrzuć go na [virustotal.com](https://www.virustotal.com) od razu po pobraniu (przed rozpakowaniem).

Uruchomienie: Actions → „Skan plików (antywirus)” → Run workflow.
