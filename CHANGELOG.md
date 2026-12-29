# Changelog

Toutes les modifications notables de **USB Fortress** sont documentées dans ce fichier.
Format basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et [SemVer](https://semver.org/lang/fr/).

## [Non publié]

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
  - Vérification des signatures Authenticode (`WinVerifyTrust`) et des catalogues système (`CatRoot`), avec détection de signature brisée (`TRUST_E_BAD_DIGEST`) caractéristique des infecteurs de fichiers (`Win32/Floxif`).
  - Analyse structurelle PE (`goblin`) : point d'entrée anormal, sections `Write+Execute`, entropie de Shannon, imports d'injection, indicateurs `AppInit_DLLs` et overlays exécutables.
  - Inspection des raccourcis `.lnk`, scripts (`.ps1`, `.bat`, `.vbs`, `.reg`), doubles extensions, flux cachés NTFS ADS et parcours des archives `.zip` en mémoire vive.
  - Diagnostic complémentaire via `MpCmdRun.exe -DisableRemediation`.
- Coffre de quarantaine chiffré en XOR (`fortress_data/vault/`) et registre persistant décrivant le rôle de chaque fichier (`VS_VERSION_INFO` + catalogue intégré) ainsi que ses options de remplacement.
- Module d'assainissement chirurgical (`.zip`, vers `.lnk` avec restauration des dossiers cachés, scripts / `.reg`, flux ADS, overlays PE).
- Remplacement automatique d'un fichier corrompu par une copie locale signée Authenticode ou via téléchargement officiel `winget download`.
- Exportation de rapports d'audit en Markdown et HTML.
- Licence MIT, documentation de sécurité et workflow CI/Release GitHub Actions.
