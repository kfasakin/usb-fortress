# Politique de sécurité (SECURITY.md)

## Fonctionnement technique

**USB Fortress** est distribué sous licence MIT et fonctionne localement sous **Windows (`x64`)** et **Linux (`x86_64`)** :

- **Réseau** : l'application n'ouvre aucun port d'écoute et n'envoie aucune donnée ni télémétrie. Le seul appel réseau éventuel est l'exécution explicite de `winget download` sous Windows lorsque l'utilisateur demande le téléchargement d'un installateur officiel de remplacement.
- **Primitives OS utilisées** :
  - **Windows** :
    - `DeviceIoControl` (`IOCTL_STORAGE_QUERY_PROPERTY`) pour identifier le bus physique des volumes.
    - `WinVerifyTrust` et `CryptCATAdmin*` (`wintrust.dll`) pour contrôler l'intégrité des signatures numériques.
    - `GetFileVersionInfoW` / `VerQueryValueW` (`version.dll`) pour extraire les métadonnées des exécutables.
    - `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `NtQueryInformationProcess(ProcessCommandLineInformation)`, `NtSuspendProcess` et `TerminateProcess` pour bloquer l'exécution depuis les supports isolés.
    - Règles de chemin `Safer` temporaires, nettoyées automatiquement au déverrouillage et à l'arrêt du programme.
  - **Linux** :
    - Lecture de `/proc/mounts`, `/sys/block/*/device`, `/sys/block/*/removable` et `statvfs` pour identifier les supports externes USB/SD.
    - Lecture de `/proc/<pid>/{comm,stat,exe,cmdline}` et signaux `SIGSTOP` / `SIGKILL` pour bloquer les processus non autorisés.
    - Optionnellement en `root`, remontage `mount -o remount,noexec,nosuid,nodev` réversible au déverrouillage et à l'arrêt.
    - Intégration diagnostique optionnelle avec `clamscan` (ClamAV).
- **Quarantaine** : toute action d'assainissement ou de remplacement conserve au préalable l'original chiffré par XOR 256 bits (`.quar`) dans `fortress_data/vault/`.

## Versions supportées

| Version | Statut |
| :--- | :--- |
| `1.1.x` | Supportée (Windows & Linux) |
| `1.0.x` | Remplacée par `1.1.x` |

## Signalement d'une vulnérabilité

Pour signaler un bug de sécurité ou un contournement d'isolation, utilisez de préférence l'onglet **Security > Advisories** du dépôt GitHub afin d'éviter la divulgation publique d'un contournement avant publication d'un correctif.
