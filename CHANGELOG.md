# Changelog

Toutes les modifications notables de **USB Fortress** sont documentées dans ce fichier.
Format basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et [SemVer](https://semver.org/lang/fr/).

## [Non publié]

---

## [1.1.0] - 2026-12-29

### Ajouté
- **Support natif Linux (`x86_64`)** en complément de Windows (`x64`), avec interface graphique `eframe` / `egui` compatible X11 et Wayland.
- **Couche système Linux dédiée (`src/linux_os.rs`) et façade multi-OS (`src/platform.rs`)** :
  - Détection des volumes montés via `/proc/mounts` (avec décodage des échappements octaux `\040` pour les espaces) et lecture des capacités via `libc::statvfs`.
  - Identification matérielle du bus USB/SD/NVMe/SATA via `/sys/block/<disk>/device` et `/sys/block/<disk>/removable` (prend en charge les clés USB, cartes SD et SSD externes en USB).
  - Isolation active des volumes externes : sentinelle `/proc/<pid>` (`SIGSTOP` + `SIGKILL` < 35 ms) et remontage noyau `mount -o remount,noexec,nosuid,nodev` réversible lorsque le programme est exécuté en `root`.
  - Blocage des interpréteurs et chargeurs Linux (`sh`, `bash`, `dash`, `zsh`, `fish`, `python`, `python3`, `perl`, `ruby`, `php`, `node`, `deno`, `bun`, `pwsh`, `wine`, `wine64`, `java`, `env`, `ld-linux-x86-64.so.2`, `flatpak`).
  - Extracteur pur-Rust des métadonnées `VS_VERSION_INFO` UTF-16LE pour identifier les exécutables Windows (`.exe`/`.dll`) directement depuis Linux.
  - Intégration diagnostique optionnelle avec **ClamAV** (`clamscan --no-summary --infected`) sous Linux.
  - Recherche de binaires locaux sains dans `/usr/bin`, `/bin`, `/usr/local/bin` et `/usr/lib` avec contrôle d'appartenance `root` et permissions non-inscriptibles par tous.
- **Analyse et assainissement ELF / Shell / `.desktop`** :
  - Détection d'usurpation d'extension sur binaires `\x7FELF` (`ELF_MASQUERADE_EXTENSION`), segments `PT_LOAD` `Write+Execute` (`ELF_WX_SEGMENT`) et indicateurs comportementaux (`LD_PRELOAD`, `/etc/ld.so.preload`, `memfd_create`, `/dev/shm/`, `authorized_keys`, `/etc/cron`).
  - Détection et assainissement chirurgical des scripts `.sh`, `.bash`, `.zsh` et lanceurs `.desktop` (`curl/wget | sh`, `base64 -d`, `LD_PRELOAD=`, `/dev/shm/`, `Exec=sh/bash -c`).
- **Distribution Linux** :
  - Script de lancement `lancer_usb_fortress.sh` et raccourci bureau XDG `assets/usb-fortress.desktop`.
  - Pipeline GitHub Actions multi-OS (`build-windows`, `build-linux`, `publish-release`) générant les binaires Windows et Linux ainsi que `SHA256SUMS.txt`.
- **Tests multi-plateformes** : `test_linux_mount_isolation_and_boundary_safety` et `test_elf_masquerade_and_shell_script_surgical_sanitization`.

### Modifié
- `DriveInfo` et `IsolationManager` utilisent désormais un identifiant universel de point de montage (`mount_id`) supportant à la fois les lettres Windows (`E:\`) et les chemins POSIX (`/media/user/T7_Touch`).
- Les options CLI `--isolate` acceptent désormais n'importe quelle lettre Windows ou chemin de montage Linux.

---

## [1.0.0] - 2026-12-29

### Ajouté
- Application bureau Windows native (`eframe` / `egui`) avec mode ligne de commande intégré dans le même exécutable.
- Détection matérielle du bus USB via `IOCTL_STORAGE_QUERY_PROPERTY` (compatible clés USB, cartes SD et SSD NVMe externes en USB).
- Isolation automatique par défaut des supports externes :
  - Suspension (`NtSuspendProcess`) et arrêt des binaires lancés depuis un support isolé (y compris les utilitaires constructeurs embarqués).
  - Interception (< 35 ms) des interpréteurs système (`powershell`, `pwsh`, `cmd`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `msiexec`, `regedit`, `python`, etc.) ciblant un volume isolé via `NtQueryInformationProcess`.
  - Application réversible de règles `Safer` (SRP) et neutralisation des fichiers `autorun.inf`.
- Moteur d'analyse statique multi-couches :
  - Vérification des signatures Authenticode (`WinVerifyTrust`) et catalogues système (`CatRoot`), avec détection des signatures brisées (`TRUST_E_BAD_DIGEST`) typiques des infecteurs de fichiers (`Win32/Floxif`).
  - Analyse structurelle PE (`goblin`) : point d'entrée anormal, sections `Write+Execute`, entropie de Shannon, imports d'injection, indicateurs `AppInit_DLLs` et overlays exécutables.
  - Inspection des raccourcis `.lnk`, scripts (`.ps1`, `.bat`, `.vbs`, `.reg`), doubles extensions, flux cachés NTFS ADS et parcours des archives `.zip` en mémoire vive.
  - Diagnostic complémentaire optionnel via `MpCmdRun.exe -DisableRemediation`.
- Coffre de quarantaine chiffré en XOR (`fortress_data/vault/`) et registre persistant décrivant le rôle de chaque fichier (`VS_VERSION_INFO` + catalogue intégré) ainsi que ses options de remplacement.
- Module d'assainissement chirurgical (`.zip`, vers `.lnk` avec restauration des dossiers cachés, scripts / `.reg`, flux ADS et overlays PE).
- Remplacement automatique d'un fichier corrompu par une copie locale signée Authenticode ou via téléchargement officiel `winget download`.
- Exportation de rapports d'audit en Markdown et HTML.
- Licence MIT, documentation de sécurité et workflow CI/Release GitHub Actions.
