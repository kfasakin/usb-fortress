# USB Fortress

Outil Windows natif écrit en Rust conçu pour isoler par défaut les supports de stockage externes (clés USB, cartes SD, SSD externes USB), empêcher toute exécution de code depuis ces supports, inspecter les fichiers en profondeur et assainir ou remplacer les exécutables corrompus.

[![Release](https://img.shields.io/github/v/release/kfasakin/usb-fortress?color=0284c7)](https://github.com/kfasakin/usb-fortress/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-10b981.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2021-f97316.svg)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0ea5e9.svg)](SECURITY.md)

---

## Contexte

Lorsqu'un disque externe ou une clé USB a côtoyé une machine infectée par un ver ou un infecteur de fichiers (`Win32/Floxif`, `Neshta`, `Virut`, vers de raccourcis `.lnk`), les installateurs `.exe` et bibliothèques `.dll` stockés sur le support peuvent être modifiés silencieusement. À la reconnexion sur un PC sain :

- Le lancement d'un ancien installateur — ou même d'un utilitaire constructeur préinstallé sur le SSD externe — suffit à propager l'infection.
- Il est souvent difficile de distinguer une alerte liée à un outil/activateur (`HackTool`) d'un binaire légitime réellement infecté, de garder une trace claire des fichiers supprimés (et de leur rôle), ou de récupérer proprement un fichier sain.

**USB Fortress** répond à ce besoin via une application bureau native (`eframe` / `egui`) couplée à une interface en ligne de commande.

---

## Fonctionnement

```mermaid
flowchart LR
    USB["Support Externe<br/>(USB / SD / SSD USB)"] --> BUS["Detection Bus<br/>IOCTL_STORAGE_QUERY_PROPERTY"]
    BUS --> ISO["Isolation Active<br/>- Politique SRP Safer<br/>- Sentinelle Processus 35ms<br/>- Neutralisation autorun.inf"]
    ISO --> SCAN["Analyse Statique<br/>- Authenticode & CatRoot<br/>- Structure PE (goblin)<br/>- Entropie, Scripts, .LNK, .ZIP"]
    SCAN --> SAN["Assainissement<br/>(.ZIP, .LNK, Scripts/.REG, ADS, Overlay)"]
    SCAN --> REP["Remplacement Sain<br/>(Binaire local signe ou WinGet)"]
    SCAN --> VLT["Coffre XOR & Inventaire<br/>(Role du fichier & remplacement)"]
```

### 1. Isolation par défaut et blocage d'exécution
- **Détection matérielle du bus USB** : interroge `IOCTL_STORAGE_QUERY_PROPERTY` (`BusTypeUsb`) sur les volumes montés. Reconnaît ainsi les SSD NVMe externes branchés en USB (ex. *Samsung T7*) que Windows déclare habituellement comme disques fixes, sans toucher aux disques système/internes.
- **Blocage des exécutables et des interpréteurs** :
  - Tout processus dont l'image binaire réside sur un lecteur isolé est immédiatement suspendu (`NtSuspendProcess`) et terminé — y compris les logiciels embarqués du fabricant du support.
  - Tout interpréteur système (`powershell`, `pwsh`, `cmd`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `msiexec`, `regedit`, `python`, etc.) dont la ligne de commande cible le lecteur isolé est intercepté (< 35 ms).
  - Application d'une règle temporaire Windows `Safer` (nettoyée automatiquement au déverrouillage ou à la fermeture) et renommage préventif des `autorun.inf`.

### 2. Inspection forensique multi-couches
Chaque fichier est lu passivement sans exécution :

| Niveau | Vérification | Objectif |
| :--- | :--- | :--- |
| **En-têtes & Flux NTFS** | Comparaison *magic bytes* (`MZ`, `PK`, `LNK`...) vs extension, doubles extensions (`.pdf.exe`), flux alternatifs NTFS (`:stream`) | Repérer les exécutables maquillés en documents ou médias |
| **Signatures numériques** | `WinVerifyTrust` (Authenticode embarqué) + `CryptCATAdmin` (`CatRoot`) | Détecter `TRUST_E_BAD_DIGEST` : signature brisée prouvant qu'un binaire signé a été altéré après compilation (cas typique de `Floxif`) |
| **Structure PE (`goblin`)** | `AddressOfEntryPoint` hors `.text` ou en dernière section, sections `Write+Execute`, entropie de Shannon, imports d'injection, chaînes `AppInit_DLLs` / `symsrv.dll` | Identifier les stubs d'infecteurs de fichiers, backdoors et charges chiffrées |
| **Raccourcis `.LNK`** | Analyse de la cible binaire du raccourci et recherche d'un dossier homonyme masqué (`Hidden + System`) | Détecter les vers USB remplaçant les dossiers par des raccourcis piégés |
| **Scripts & `.REG`** | Analyse statique UTF-8 / UTF-16LE (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, `.reg`) | Repérer les commandes encodées Base64, coupures Defender et clés de persistance |
| **Archives `.ZIP` en RAM** | Lecture des entrées d'archives `.zip` directement en mémoire sans extraction disque | Trouver des cracks ou binaires suspects au sein d'une archive |
| **Moteur Defender (option)** | Scan diagnostique `MpCmdRun.exe -DisableRemediation` | Différencier précisément `HackTool` et `Trojan` / `Worm` |

### 3. Assainissement chirurgical (« Assainir »)
Une copie chiffrée en XOR est systématiquement sauvegardée dans `fortress_data/vault/` avant modification :
- **Archives `.zip`** : reconstruit une archive propre en conservant tous les fichiers sains et en écartant uniquement les exécutables/scripts malveillants.
- **Vers de raccourcis `.lnk`** : met le `.lnk` en coffre et retire les attributs `Hidden + System` du véritable dossier utilisateur pour le rendre à nouveau visible.
- **Scripts et fichiers `.reg`** : commente les lignes et sections dangereuses (`AppInit_DLLs`, désactivation Defender, clés `Run`) sans écraser le reste du fichier.
- **Flux NTFS ADS & Overlays PE** : supprime les flux alternatifs suspects et tronque les exécutables parasites concaténés en fin de binaire non signé.

### 4. Inventaire des fichiers supprimés et remplacement sain
- **Suivi historique** : même lorsqu'un fichier en quarantaine est purgé définitivement, sa fiche reste consultable avec son utilité d'origine (extraite des ressources `VS_VERSION_INFO` et d'un catalogue logiciel intégré) et une indication sur sa facilité de remplacement.
- **Remplacement vérifié** :
  1. Recherche dans `C:\Program Files` et `C:\Program Files (x86)` un fichier correspondant doté d'une signature Authenticode valide et intègre pour remplacer le binaire corrompu.
  2. À défaut, récupère l'installateur officiel via `winget download` lorsque l'identifiant WinGet du logiciel est connu.

---

## Installation et utilisation

### Binaire précompilé (Windows x64)
1. Téléchargez `USB-Fortress-v1.0.0-windows-x64.zip` depuis la page **[Releases](https://github.com/kfasakin/usb-fortress/releases)**.
2. (Optionnel) Vérifiez l'empreinte SHA-256 à l'aide de `SHA256SUMS.txt`.
3. Lancez `usb_fortress.exe` pour ouvrir l'interface graphique et activer la surveillance USB.

### Ligne de commande (CLI)
```powershell
# Ouvrir l'interface bureau native (comportement par défaut sans argument)
.\usb_fortress.exe

# Afficher les lecteurs montés et leur bus matériel
.\usb_fortress.exe drives

# Activer uniquement la sentinelle d'isolation en console
.\usb_fortress.exe guard --isolate E

# Scanner un lecteur ou un dossier (isole le lecteur cible pendant l'opération)
.\usb_fortress.exe scan "E:\"

# Assainir un fichier (.zip, .lnk, .reg, script, ADS, overlay...)
.\usb_fortress.exe sanitize "E:\archive.zip"

# Remplacer un fichier corrompu (ou un ID du registre) par une version saine
.\usb_fortress.exe replace "E:\Utilitaires\rufus.exe"

# Afficher l'inventaire ou générer les rapports Markdown / HTML
.\usb_fortress.exe ledger
.\usb_fortress.exe report
```

### Compilation depuis les sources
Prérequis : Windows 10/11 (x64) et toolchain Rust (`stable-x86_64-pc-windows-msvc`).

```powershell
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
