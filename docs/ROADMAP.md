# Roadmap de développement

Un plan par jalons pour avancer sereinement sans jamais risquer de casser sa machine.

## Jalon 1 — Audit en lecture seule (Semaine 1)
- [x] Architecture Tauri v2 + React + TypeScript + Rust multiplateforme
- [x] Catalogue initial de règles déclaratives `rules/windows/*.toml` et `rules/linux/*.toml`
- [x] Moteur de parsing TOML + structure Snapshot/Rollback + tests unitaires
- [ ] Installer Rust (`winget install Rustlang.Rustup`) et lancer `pnpm tauri dev`
- [ ] Vérifier la détection réelle de l'état des règles en lecture seule sur ton PC Windows (puis sur une VM Linux / WSL)

## Jalon 2 — Exécution réelle sécurisée & Rollback (Semaine 2)
- [ ] Finaliser l'implémentation native des APIs Windows (`windows-rs` : Service Control Manager + `winreg`)
- [ ] Finaliser l'élévation de privilèges propre (manifest UAC sous Windows, `pkexec` / Polkit sous Linux)
- [ ] Tester le cycle complet sur une VM Windows 11 et une VM Ubuntu : **Snapshot → Dry-Run → Apply → Rollback**

## Jalon 3 — Profils dynamiques & Tray Icon (Semaine 3)
- [ ] Export / Import d'un profil personnel (`mon-pc.toml`)
- [ ] Icône dans la barre système (*System Tray*) pour basculer entre **Mode Normal**, **Mode Batterie / Cours** et **Mode Performance / Gaming**
- [ ] Mesure réelle avant/après (RAM libérée, nombre de processus actifs, applications au démarrage)

## Jalon 4 — Finition Open Source GitHub (Semaine 4)
- [ ] Ajouter un GIF de démo de 10 secondes en haut du `README.md`
- [ ] Pousser un tag `v0.1.0` pour déclencher la GitHub Action qui compile automatiquement le `.exe` Windows et le `.AppImage`/`.deb` Linux
- [ ] Partager sur `r/Windows11`, `r/linux` et `r/rust` pour récolter des retours et des PR de règles !
