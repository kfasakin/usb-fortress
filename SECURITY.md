# Politique de sécurité (SECURITY.md)

## Fonctionnement technique

**USB Fortress** est distribué sous licence MIT et fonctionne localement sous **Windows (`x64`)** et **Linux (`x86_64`)** :

- **Réseau** : l'application n'ouvre aucun port d'écoute et n'envoie aucune donnée ni télémétrie. Le seul appel réseau éventuel est l'exécution explicite de `winget download` sous Windows lorsque l'utilisateur demande le téléchargement d'un installateur officiel de remplacement.
- **Primitives OS utilisées** :
  - **Windows** :
    - `DeviceIoControl` (`IOCTL_STORAGE_QUERY_PROPERTY`) pour identifier le bus physique des volumes.
    - `WinVerifyTrust` et `CryptCATAdmin*` (`wintrust.dll`) pour contrôler l'intégrité des signatures numériques.
    - `GetFileVersionInfoW` / `VerQueryValueW` (`version.dll`) pour extraire les métadonnées des exécutables.
    - `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `NtQueryInformationProcess(ProcessCommandLineInformation)`, `NtSuspendProcess` et `TerminateProcess` pour surveiller et arrêter les processus issus de supports isolés (boucle périodique ~35 ms *best-effort* en espace utilisateur, en complément des règles OS).
    - Règles de chemin `Safer` temporaires (chaque appel `reg add` est vérifié, nettoyage automatique en cas d'échec partiel, au déverrouillage et à l'arrêt). Un échec bascule explicitement le volume en **mode dégradé (sentinelle seule)**.
  - **Linux** :
    - Lecture de `/proc/mounts`, `/sys/block/*/device`, `/sys/block/*/removable` et `statvfs` pour identifier les supports externes USB/SD.
    - Lecture de `/proc/<pid>/{comm,stat,exe,cmdline}` et signaux `SIGSTOP` / `SIGKILL` pour surveiller les processus non autorisés (boucle périodique ~35 ms *best-effort* en espace utilisateur, en complément de `noexec`).
    - Optionnellement en `root`, remontage `mount -o remount,noexec,nosuid,nodev` vérifié dans `/proc/mounts` et réversible uniquement si posé par USB Fortress (un `noexec` préexistant n'est jamais retiré). Sans `root` ou en cas d'échec, le volume passe explicitement en **mode dégradé (sentinelle seule)**.
    - Intégration diagnostique optionnelle avec `clamscan` (ClamAV).
- **Quarantaine** : toute action d'assainissement, de suppression ou de remplacement chiffre d'abord l'original en flux par blocs **ChaCha20-Poly1305** (format `USBFV2`, clé CSPRNG 256 bits, nonce unique par bloc, AAD liée à l'index/drapeau final/longueur, rejet des troncatures et octets superflus), le synchronise (`sync_all`), puis persiste en deux phases : l'entrée est d'abord écrite atomiquement en état `BackedUpOriginalStillPresent` dans `quarantine_ledger.json` et son miroir synchronisé `quarantine_ledger.json.bak` (`MoveFileExW` avec `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` sous Windows, `rename(2)` + fsync du répertoire parent sous Linux), et ne passe en `QuarantinedInVault` ou `SanitizedInPlace` qu'après confirmation effective de la suppression ou du remplacement de l'original. Si la synchronisation `.bak` et le retour arrière échouent tous deux, le fichier `.quar` est conservé et l'état reste `BackedUpOriginalStillPresent`. Au démarrage, un registre principal absent est intégralement récupéré depuis le miroir `.bak`, un miroir `.bak` absent ou en retard est resynchronisé depuis le registre principal, et un démarrage sans registre alors que des `.quar` existent est refusé. Les anciens coffres `xor-v1` restent lisibles pour compatibilité. Les archives `.zip` sont assainies en mode *fail-closed* et l'intégrité SHA-256 est contrôlée avant toute restauration.

## Versions supportées

| Version | Statut |
| :--- | :--- |
| `1.1.x` | Supportée (Windows & Linux) |
| `1.0.x` | Remplacée par `1.1.x` |

## Signalement d'une vulnérabilité

Pour signaler un bug de sécurité ou un contournement d'isolation, utilisez de préférence l'onglet **Security > Advisories** du dépôt GitHub afin d'éviter la divulgation publique d'un contournement avant publication d'un correctif.
