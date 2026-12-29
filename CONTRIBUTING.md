# Contribuer

Ce projet est distribué sous licence MIT.

## Conventions

1. **Qualité du code** :
   - Le projet doit compiler sans avertissement (`cargo build --release`) et passer tous les tests (`cargo test`).
   - Utiliser uniquement des API Windows officielles et s'assurer que toute modification de politique temporaire est nettoyée à la fermeture.
2. **Suivi des versions (`CHANGELOG.md`)** :
   - Chaque modification significative (ajout, correctif, amélioration) doit être documentée dans la section `## [Non publié]` de [CHANGELOG.md](CHANGELOG.md).
   - À chaque nouvelle version (`v1.0.1`, `v1.1.0`...), cette section devient la note de mise à jour associée à la release GitHub correspondante.

## Compilation locale

```powershell
cargo test
cargo build --release
```
