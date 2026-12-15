# SysTrim

> **Optimiseur système déclaratif, transparent et réversible pour Windows & Linux.**  
> Fini les scripts opaques et les « nettoyeurs » magiques qui cassent votre OS.

![OS](https://img.shields.io/badge/OS-Windows%2011%20%7C%20Linux-0ea5e9)
![Stack](https://img.shields.io/badge/Stack-Rust%20%2B%20Tauri%20v2%20%2B%20React-10b981)
![License](https://img.shields.io/badge/License-MIT-slate)

## Pourquoi SysTrim ?

La plupart des utilitaires d'optimisation OS souffrent de trois défauts :
1. **Boîte noire** : on ne sait pas exactement quels services ou clés système sont modifiés.
2. **Irréversibles** : un réglage casse l'imprimante, le Bluetooth ou les mises à jour trois semaines plus tard sans moyen propre de revenir en arrière.
3. **Mono-plateforme** : réservés uniquement à Windows ou uniquement à Linux.

**SysTrim** applique les principes d'ingénierie logicielle à l'optimisation de votre poste :
- **Catalogue déclaratif (`.toml`)** : chaque règle (Windows ou Linux) est lisible, auditée et documente explicitement *ce qu'elle peut casser*.
- **Docteur Système — Diagnostic Logs & IA** : collecte en lecture seule de 7 à 90 jours de logs système (Observateur d'événements Windows / `journalctl` Linux) + détection des entrées de démarrage fantômes, déduplication & anonymisation PII en Rust, et diagnostic optionnel par IA **100 % locale (Ollama)** ou API OpenAI-compatible.
- **Audit Sécurité, Pilotes & Mises à jour** : contrôle des protections OS natives (Defender, Pare-feu, UAC, Secure Boot, SMBv1 / UFW, SSH), logiciels obsolètes (`winget` / `apt`) avec mise à jour en 1 clic, ancienneté des pilotes matériels (GPU, Wi-Fi, Audio) et ports réseau exposés.
- **Bilan de Santé & Températures + IA** : relevé des températures CPU/GPU/SSD, charge GPU/VRAM (`nvidia-smi`), état SMART des disques, batterie, export Markdown et analyse matérielle par IA locale (Ollama) ou API.
- **Scanner Disque multi-threadé (Rust / `jwalk`)** : détection rapide des caches système, shaders GPU, caches dev et dossiers `node_modules`/`target` inactifs avec nettoyage protégé par liste blanche.
- **Dry-Run Diff avant exécution** : visualisez l'état exact *avant / après* de chaque service ou paramètre avant de valider.
- **Snapshot & Rollback atomique** : chaque application crée un snapshot JSON horodaté pour revenir à l'état antérieur en un clic.
- **Ultra-léger** : binaire natif compilé en Rust + Tauri v2 (~5–10 Mo, sans Electron).
- **Profils exportables** : sauvegardez votre profil pour reconfigurer un PC neuf en quelques secondes.

---

## Architecture

```text
SysTrim/
├── rules/
│   ├── windows/          # Règles déclaratives Windows (télémétrie, AppX, services, perf)
│   └── linux/            # Règles déclaratives Linux (systemd, sysctl, nettoyage caches)
├── src/                  # Interface React + TypeScript + Tailwind CSS v4
└── src-tauri/            # Moteur Rust cross-platform
    └── src/
        ├── rules_loader.rs   # Parseur TOML & validation des règles
        ├── snapshot.rs       # Sauvegarde JSON & rollback atomique
        └── platform/
            ├── mod.rs        # Trait commun `SystemBackend`
            ├── windows.rs    # Implémentation Windows (Services, Registre, AppX)
            └── linux.rs      # Implémentation Linux (systemd, sysctl, journald)
```

Voir [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) et [docs/ROADMAP.md](docs/ROADMAP.md) pour le détail technique.

---

## Démarrage rapide (développement)

### Prérequis
- **Node.js 20+** & **pnpm** (`npm i -g pnpm`)
- **Rust (stable)** :
  - Windows : `winget install Rustlang.Rustup` (+ *Desktop development with C++* via Visual Studio Build Tools si absent)
  - Linux (Debian/Ubuntu) : `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` et :
    ```bash
    sudo apt install libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
    ```

### Lancer le projet

```bash
# 1. Installer les dépendances front-end
pnpm install

# 2a. Prévisualiser l'interface immédiatement dans le navigateur (mode simulation)
pnpm dev

# 2b. Lancer l'application desktop native (Rust + Tauri)
pnpm tauri dev
```

### Lancer les vérifications & tests

```bash
pnpm run typecheck
pnpm run build
cd src-tauri && cargo test
```

---

## Sécurité & Avertissement

- SysTrim commence par défaut en **lecture seule** (audit de l'état de votre système).
- Chaque règle affiche son niveau de risque (`safe`, `moderate`, `breaking`) et ses effets de bord connus.
- Les opérations nécessitant des privilèges élevés (modification de services système ou `sysctl`) demandent une élévation explicite (UAC sous Windows / `pkexec` sous Linux).

## Contribuer

Vous souhaitez ajouter une règle Windows ou Linux ? Consultez [CONTRIBUTING.md](CONTRIBUTING.md) : il suffit généralement d'éditer un fichier `.toml` dans `rules/` !
