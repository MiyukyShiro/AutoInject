# AutoInject

A payload for jailbroken PS5 consoles. It loads your payloads into each game when the
game starts, sets up in-game mod menus in one click, and loads your chosen payloads at
console start (BootManager). It shows a web page in German or English.

[![Watch the demo video](docs/demo.png)](https://github.com/MiyukyShiro/AutoInject/releases/latest/download/AutoInject-demo.mp4)

**[Download AutoInject 3.4](https://github.com/MiyukyShiro/AutoInject/releases/latest)** · *Deutsch weiter unten.*

![The AutoInject web page](docs/screenshot.png)

![The BootManager page](docs/bootmanager.png)

## What it does

- **A folder per game** in `/data/autoinject/<game>/`. Payloads (`.elf`/`.bin`) that
  you put there are loaded once the game has finished loading.
  - `01_name.elf`: order by number.
  - `name@744.elf`: wait for port 744.
  - `name+30s.elf`: wait 30 more seconds.
- **Mod menus.** Every game with a known menu gets a card on the page. **Download and
  use** downloads the menu from its author through the Payload Manager and checks its
  SHA-256 against the value built into AutoInject. A changed file is refused. The menu
  is then put into the game's folder, with its extra files, like the BO2 menu script.
  - An **ON/OFF** switch per game turns menus on and off.
  - An optional switch turns the only menu of a newly installed game on automatically.
    It is off by default.
- **BootManager** (`/boot`) loads the payloads listed in `boot.txt` at console start:
  - the newest installed version of each
  - in a safe order
  - skipping what already runs
  - checking that each one came up

  Its **Setup** section lists every known payload with what it is for. One click
  switches a payload on or off, and a missing one is installed through the Payload
  Manager first. No need to edit `boot.txt` by hand.

  **Install basic set** sets up in one click what the jailbreak guides recommend:
  ShadowMountPlus, etaHEN, PKG-Manager and a web file manager. AutoInject detects the
  console's firmware and only offers what fits it. On 11.00-13.60 the official etaHEN
  is not confirmed, so AutoInject links the community build there instead of installing it.
- **Auto-update** of payloads from the Payload Manager repository. It only installs
  higher versions and never touches local payloads.
- **Language:** German or English, with buttons at the top right.

## Built-in mod menus

| Game | Menu | Author / source | License |
|---|---|---|---|
| GTA VI (PPSA38500, 01.002.001) | Vice Mod Menu | [Kuroosh/vice-mod-menu-ps5](https://github.com/Kuroosh/vice-mod-menu-ps5) | none given (downloaded straight from the author) |
| Black Ops II Zombies (PPSA34502, 01.010.000) | BO2 Zombies Mod Menu | [TheRealRetro/BO2-PS5-Mod-Menu](https://github.com/TheRealRetro/BO2-PS5-Mod-Menu) | GPL-3.0 |
| GTA VI (PPSA38500, 01.002.001) | Leonida Menu | AlexZero, [ko-fi.com/alex0sh](https://ko-fi.com/alex0sh) | closed source, get it from the author |

AutoInject does **not** ship these menus. The open-source ones are downloaded from their
author's GitHub release on the console. AutoInject installs them only if the SHA-256
matches the version that was reviewed.

**Leonida** is not open source and is never downloaded or shared by AutoInject. Get it
from its author on Ko-fi and copy the zip you got (`LeonidaMenu_*.zip`) as it is to
`/data/autoinject/menus/`. AutoInject does the rest by itself:
  - it unpacks the menu and puts `language.json` into `/data/leonida/` (only if it is missing)
  - when you turn Leonida on, it installs **ps5debug-NG** through the Payload Manager if
    it is missing, switches it on in `boot.txt` and loads it right away

You can add your own menus with `/data/autoinject/menus.tsv` and the folder
`/data/autoinject/menus/`. Each line of `menus.tsv` has these tab-separated fields:

`id`, `title id`, `name`, `version`, `file`, `pictures`, `controls`, `needs`,
`description`, `extra files`, `description (en)`, `controls (en)`

Cheats and game patches belong in [CheatRunner](https://github.com/notmaj0r/CheatRunner).

## Install

1. You need a jailbroken PS5 with **Payload Manager**. It loads kstuff and elfldr, and
   it downloads the menus.
2. Add `autoinject.elf` to the Payload Manager's autoload.
3. Open `http://<PS5-IP>:8095` on the PS5 browser or on your PC.

## Build

You need the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk). Then run `make`.

`builtin_menus.h` is the list of built-in menus. It holds each menu's texts, download
link and SHA-256. When a menu author publishes a new version, the pinned SHA-256 no
longer matches and AutoInject refuses the new file. This is on purpose: only reviewed
versions are installed. A new AutoInject release with the new pin brings the update.

## License

AutoInject is free software under the **GNU General Public License v3.0 or later**
(see `LICENSE`). You may use, change and share it. If you share a changed version, its
source must be open under the same license.

The mod menus are separate works by their authors, under their own licenses. AutoInject
does not include them.

---

## Deutsch

AutoInject lädt beim Start eines Spiels die Payloads aus dessen Ordner und richtet
Ingame-Mod-Menüs mit einem Klick ein. Beim Konsolenstart lädt der BootManager die
Payloads aus `boot.txt`. Im Bereich **Einrichtung** schaltest du jeden Payload mit einem
Klick ein oder aus, fehlende installiert AutoInject vorher über den Payload Manager.
**Grundausstattung installieren** richtet mit einem Klick ein, was die Jailbreak-Anleitungen
empfehlen (ShadowMountPlus, etaHEN, PKG-Manager, Web-Dateimanager), passend zur erkannten
Firmware. Die Seite unter `http://<PS5-IP>:8095` gibt es auf Deutsch und
Englisch.

Die Mod-Menüs sind **nicht** im Paket enthalten. Ein Klick auf **Herunterladen und
verwenden** lädt das Menü über den Payload Manager direkt beim Autor herunter. Danach
prüft AutoInject die SHA-256-Prüfsumme und richtet das Menü ein. Ein veränderter
Download wird abgelehnt.

**Leonida** (GTA VI) ist nicht quelloffen und wird nie von AutoInject geladen oder
weitergegeben. Hol es beim Autor auf Ko-fi (ko-fi.com/alex0sh) und kopiere die Zip so, wie
sie ist, nach `/data/autoinject/menus/`. AutoInject packt sie selbst aus, legt `language.json`
an und installiert beim Einschalten **ps5debug-NG** (Payload Manager, boot.txt, sofort starten).

Mit dem Schalter **AN/AUS** legst du pro Spiel fest, ob ein Menü geladen wird.

Lizenz: **GPL-3.0 oder neuer** (siehe `LICENSE`). Die Mod-Menüs sind eigenständige Werke
ihrer Autoren mit eigenen Lizenzen und nicht im Paket enthalten.
