# USB Fortress

Outil natif **Windows & Linux** écrit en Rust conçu pour isoler par défaut les supports de stockage externes (clés USB, cartes SD, SSD externes USB), empêcher toute exécution de code depuis ces supports, inspecter les fichiers en profondeur et assainir ou remplacer les exécutables corrompus.

[![Release](https://img.shields.io/github/v/release/kfasakin/usb-fortress?color=0284c7)](https://github.com/kfasakin/usb-fortress/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2021-f97316.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20x64%20%7C%20Linux%20x86__64-0ea5e9.svg)](SECURITY.md)

---

## Contexte

Lorsqu'un disque externe ou une clé USB a côtoyé une machine infectée par un ver ou un infecteur de fichiers (`Win32/Floxif`, `Neshta`, `Virut`, vers de raccourcis `.lnk`, scripts shell ou binaires ELF piégés), les installateurs et exécutables stockés sur le support peuvent être modifiés silencieusement. À la reconnexion sur un PC sain :

- Le lancement d'un ancien installateur — ou même d'un utilitaire constructeur préinstallé sur le SSD externe — suffit à propager l'infection.
- Il est souvent difficile de distinguer une alerte liée à un outil/activateur (`HackTool`) d'un binaire légitime réellement infecté, de garder une trace claire des fichiers supprimés (et de leur rôle), ou de récupérer proprement un fichier sain.

**USB Fortress** répond à ce besoin via une application bureau native (`eframe` / `egui`, compatible **Windows**, **Linux X11** et **Linux Wayland**) couplée à une interface en ligne de commande.

---

## Fonctionnement

```mermaid
flowchart LR
    USB["Support Externe<br/>(USB / SD / SSD USB)"] --> BUS["Detection Bus Materiel<br/>Windows: IOCTL_STORAGE_QUERY_PROPERTY<br/>Linux: /sys/block & /proc/mounts"]
    BUS --> ISO["Isolation Active<br/>- Windows: SRP Safer / Linux: remount noexec<br/>- Sentinelle Processus & Scripts 35ms<br/>- Neutralisation autorun.inf / autorun.sh"]
    ISO --> SCAN["Analyse Statique<br/>- Authenticode & CatRoot (Win)<br/>- PE & ELF (goblin)<br/>- Entropie, Scripts, .LNK, .desktop, .ZIP"]
    SCAN --> SAN["Assainissement<br/>(.ZIP, .LNK, .sh/.desktop/.reg, ADS, Overlay)"]
    SCAN --> REP["Remplacement Sain<br/>(Binaire local verifie ou WinGet)"]
    SCAN --> VLT["Coffre AEAD & Inventaire<br/>(ChaCha20-Poly1305 & remplacement)"]
```

### 1. Isolation par défaut et blocage d'exécution
- **Détection matérielle du bus USB** :
  - **Windows** : `IOCTL_STORAGE_QUERY_PROPERTY` (`BusTypeUsb`).
  - **Linux** : lecture de `/proc/mounts`, `/sys/block/<disk>/removable`, symlink `/sys/block/<disk>/device` (`/usb`, `/mmc`, `/nvme`, `/ata`) et `statvfs`.
  - Reconnaît ainsi les SSD NVMe externes branchés en USB (ex. *Samsung T7*) sans toucher aux volumes système/internes.
- **Blocage des exécutables et des interpréteurs** :
  - Tout processus dont l'image binaire réside sur un volume isolé est immédiatement suspendu puis arrêté (`NtSuspendProcess` + `TerminateProcess` sous Windows, `SIGSTOP` + `SIGKILL` sous Linux) — y compris les logiciels embarqués du fabricant du support.
  - Tout interpréteur ou chargeur système ciblant un volume isolé est surveillé par une boucle périodique ~35 ms (*best-effort* en espace utilisateur, en complément du verrouillage OS — ne garantit pas à elle seule l'interception de binaires ultra-brefs) :
    - Windows : `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `msiexec.exe`, `regedit.exe`, `python.exe`, etc.
    - Linux : `sh`, `bash`, `dash`, `zsh`, `fish`, `python`, `python3`, `perl`, `ruby`, `php`, `node`, `deno`, `bun`, `pwsh`, `wine`, `wine64`, `java`, `env`, `ld-linux-x86-64.so.2`, `flatpak`.
  - **Windows** : règle temporaire `Safer` (SRP) nettoyée automatiquement à l'arrêt.
  - **Linux** : remontage noyau `mount -o remount,noexec,nosuid,nodev` réversible lorsque le programme tourne en `root`.
  - Si le verrouillage OS (règle SRP ou remontage `noexec`) échoue, le volume est explicitement affiché en **mode dégradé (sentinelle seule)** avec la raison de l'échec.
  - Neutralisation préventive de `autorun.inf`, `autorun.sh` et `.autorun`.

### 2. Inspection forensique multi-couches
Chaque fichier est lu passivement sans exécution :

| Niveau | Vérification | Objectif |
| :--- | :--- | :--- |
| **En-têtes & Flux NTFS** | Comparaison *magic bytes* (`MZ`, `ELF`, `PK`, `LNK`...) vs extension, doubles extensions (`.pdf.exe`), flux alternatifs NTFS (`:stream`) | Repérer les exécutables Windows ou Linux maquillés en documents ou médias |
| **Signatures numériques** | `WinVerifyTrust` + `CatRoot` (Windows), détection de table de certificat PE (Linux) | Détecter `TRUST_E_BAD_DIGEST` : signature brisée prouvant qu'un binaire signé a été altéré après compilation (cas typique de `Floxif`) |
| **Structure PE & ELF (`goblin`)** | PE : EntryPoint anormal, sections `W+X`, entropie, imports d'injection, `AppInit_DLLs`. ELF : usurpation d'extension, segments `PT_LOAD` `W+X`, `LD_PRELOAD`, `memfd_create`, `/dev/shm/` | Identifier les infecteurs de fichiers, rootkits, backdoors et charges chiffrées |
| **Raccourcis `.LNK` & `.desktop`** | Cibles binaires `.lnk` + dossiers homonymes masqués (`Hidden + System`), lanceurs Linux `Exec=sh/bash -c` | Détecter les vers USB remplaçant les dossiers par des raccourcis piégés |
| **Scripts & `.REG`** | Analyse statique UTF-8 / UTF-16LE (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.reg`, `.sh`, `.bash`, `.zsh`) | Repérer les commandes Base64, `curl/wget | sh`, `LD_PRELOAD=`, coupures Defender et clés de persistance |
| **Archives `.ZIP` en RAM** | Lecture des entrées d'archives `.zip` directement en mémoire sans extraction disque | Trouver des cracks ou binaires suspects au sein d'une archive |
| **Moteur AV CLI (option)** | `MpCmdRun.exe -DisableRemediation` (Windows) ou `clamscan` (Linux) | Différencier précisément `HackTool` et `Trojan` / `Worm` |

### 3. Assainissement chirurgical (« Assainir »)
Une copie chiffrée authentifiée en **ChaCha20-Poly1305** par blocs (clé CSPRNG 256 bits) est sauvegardée et le registre `quarantine_ledger.json` est persisté de façon atomique (`tmp + sync + MoveFileExW/rename` + `.bak`) avant toute modification ou suppression de l'original :
- **Archives `.zip`** : mode **fail-closed** — reconstruit une archive propre dans un fichier temporaire validé, et laisse l'archive d'origine intacte dès la moindre erreur de lecture, chiffrement ou compression.
- **Vers de raccourcis `.lnk`** : met le `.lnk` en coffre et retire les attributs `Hidden + System` du véritable dossier utilisateur pour le rendre à nouveau visible.
- **Scripts (`.sh`, `.bash`, `.zsh`, `.ps1`, `.bat`, `.vbs`), `.desktop` et `.reg`** : commente les lignes et sections dangereuses sans écraser le reste du fichier.
- **Flux NTFS ADS & Overlays PE** : supprime les flux alternatifs suspects et tronque les exécutables parasites concaténés en fin de binaire non signé.

### 4. Inventaire des fichiers supprimés et remplacement sain
- **Suivi historique** : même lorsqu'un fichier en quarantaine est purgé définitivement, sa fiche reste consultable avec son utilité d'origine (extraite des ressources `VS_VERSION_INFO`, y compris sous Linux grâce à l'extracteur pur-Rust, et d'un catalogue logiciel intégré) et une indication sur sa facilité de remplacement.
- **Remplacement vérifié** :
  1. Recherche un binaire identique de confiance dans `C:\Program Files` / `C:\Program Files (x86)` (signature Authenticode valide sous Windows) ou `/usr/bin`, `/bin`, `/usr/local/bin`, `/usr/lib` (appartenant à `root`, non-inscriptible par tous sous Linux).
  2. Sous Windows, récupère à défaut l'installateur officiel via `winget download`.

---

## Installation et utilisation

### Windows (`x64`)
1. Téléchargez `USB-Fortress-v1.1.0-windows-x64.zip` depuis la page **[Releases](https://github.com/kfasakin/usb-fortress/releases)**.
2. (Optionnel) Vérifiez l'empreinte SHA-256 à l'aide de `SHA256SUMS.txt`.
3. Lancez `usb_fortress.exe` (ou `LANCER_USB_FORTRESS.bat`).

### Linux (`x86_64` — X11 & Wayland)
1. Téléchargez `USB-Fortress-v1.1.0-linux-x86_64.tar.gz` depuis la page **[Releases](https://github.com/kfasakin/usb-fortress/releases)**.
2. Extrayez l'archive et lancez le binaire :
```bash
tar -xzf USB-Fortress-v1.1.0-linux-x86_64.tar.gz
chmod +x usb_fortress lancer_usb_fortress.sh
./usb_fortress
```
*(Pour activer également le remontage noyau `noexec` en plus de la sentinelle `/proc`, lancez avec `sudo ./usb_fortress`. Vous pouvez copier `assets/usb-fortress.desktop` dans `~/.local/share/applications/` pour l'intégrer au menu d'applications.)*

### Ligne de commande (CLI — Windows & Linux)
```bash
# Ouvrir l'interface bureau native (comportement par défaut sans argument)
usb_fortress

# Afficher les volumes montés et leur bus matériel
usb_fortress drives

# Activer uniquement la sentinelle d'isolation en console
usb_fortress guard --isolate E                  # Windows
usb_fortress guard --isolate /media/user/USB    # Linux

# Scanner un volume ou un dossier (l'isole pendant l'opération)
usb_fortress scan "E:\\"
usb_fortress scan "/media/user/USB"

# Assainir un fichier (.zip, .lnk, .reg, .sh, .desktop, ADS, overlay...)
usb_fortress sanitize "/media/user/USB/script.sh"

# Remplacer un fichier corrompu (ou un ID du registre) par une version saine
usb_fortress replace "E:\\Utilitaires\\rufus.exe"

# Afficher l'inventaire ou générer les rapports Markdown / HTML
usb_fortress ledger
usb_fortress report
```

### Compilation depuis les sources

**Windows :**
```powershell
git clone https://github.com/kfasakin/usb-fortress.git
cd usb-fortress
cargo test
cargo build --release
```

**Linux (Debian / Ubuntu) :**
```bash
sudo apt-get update && sudo apt-get install -y \
  pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev \
  libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev \
  libgl1-mesa-dev libegl1-mesa-dev libfontconfig1-dev

git clone https://github.com/kfasakin/usb-fortress.git
cd usb-fortress
cargo test
cargo build --release
```

---

## Licence et suivi des versions

- Distribué sous **[Licence MIT](LICENSE)**.
- Historique des versions et notes de mise à jour : **[CHANGELOG.md](CHANGELOG.md)**.
- Détails techniques et politique de sécurité : **[SECURITY.md](SECURITY.md)**.
