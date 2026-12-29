# Politique de sécurité (SECURITY.md)

## Fonctionnement technique

**USB Fortress** est distribué sous licence MIT et fonctionne localement sous Windows :

- **Réseau** : l'application n'ouvre aucun port d'écoute et n'envoie aucune donnée ni télémétrie. Le seul appel réseau éventuel est l'exécution explicite de `winget download` lorsque l'utilisateur demande le téléchargement d'un installateur officiel de remplacement.
- **API Windows utilisées** :
  - `DeviceIoControl` (`IOCTL_STORAGE_QUERY_PROPERTY`) pour identifier le bus physique des volumes.
  - `WinVerifyTrust` et `CryptCATAdmin*` (`wintrust.dll`) pour contrôler l'intégrité des signatures numériques.
  - `GetFileVersionInfoW` / `VerQueryValueW` (`version.dll`) pour extraire les métadonnées des exécutables.
  - `CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `NtQueryInformationProcess(ProcessCommandLineInformation)`, `NtSuspendProcess` et `TerminateProcess` pour bloquer l'exécution depuis les supports isolés.
  - Règles de chemin `Safer` temporaires, nettoyées automatiquement au déverrouillage et à l'arrêt du programme (`SetConsoleCtrlHandler` / fermeture de la fenêtre).
- **Quarantaine** : toute action d'assainissement ou de remplacement conserve au préalable l'original chiffré par XOR 256 bits (`.quar`) dans `fortress_data/vault/`.

## Versions supportées

| Version | Statut |
| :--- | :--- |
| `1.0.x` | Supportée |

## Signalement d'une vulnérabilité

Pour signaler un bug de sécurité ou un contournement d'isolation, utilisez de préférence l'onglet **Security > Advisories** du dépôt GitHub afin d'éviter la divulgation publique d'un contournement avant publication d'un correctif (`v1.0.x`).
