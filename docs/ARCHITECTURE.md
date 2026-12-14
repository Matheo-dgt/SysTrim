# Architecture de SysTrim

## Vue d'ensemble

SysTrim sépare strictement **trois responsabilités** afin de rester portable entre Windows et Linux, testable unitairement et auditable :

```mermaid
flowchart LR
    UI["Frontend React + TS<br/>(Dry-Run, Filtres, Snapshots)"]
    IPC["Tauri v2 IPC Commands<br/>(src-tauri/src/lib.rs)"]
    CORE["Moteur déclaratif<br/>(rules_loader + snapshot)"]
    TRAIT["Trait SystemBackend<br/>(platform/mod.rs)"]
    WIN["Backend Windows<br/>(SCM, Registry, AppX)"]
    LIN["Backend Linux<br/>(systemd, sysctl, journald)"]
    TOML["Catalogue rules/*.toml"]

    UI <--> IPC
    IPC --> CORE
    TOML --> CORE
    CORE --> TRAIT
    TRAIT -->|"#[cfg(target_os = windows)]"| WIN
    TRAIT -->|"#[cfg(target_os = linux)]"| LIN
```

## Principes clés

1. **Trait `SystemBackend`** (`src-tauri/src/platform/mod.rs`) :
   - `read_state(&self, action)` : lit l'état courant du système **sans rien modifier** (utilisé pour l'audit initial et le Dry-Run).
   - `apply_action(&self, action)` : applique l'état souhaité de manière idempotente.
   - `revert_entry(&self, entry)` : restaure exactement l'état capturé dans le snapshot.
2. **Compilation conditionnelle propre** :
   - Le binaire Windows ne compile que `platform/windows.rs`.
   - Le binaire Linux ne compile que `platform/linux.rs`.
3. **Snapshots atomiques** (`src-tauri/src/snapshot.rs`) :
   - Avant d'appliquer un lot de règles, chaque état initial est sérialisé dans un fichier JSON daté dans le dossier de données locales de l'application.
   - En cas d'échec partiel, les actions déjà appliquées restent tracées pour permettre un rollback propre.
4. **Mode navigateur découplé** (`src/lib/tauri.ts`) :
   - Quand le front-end tourne hors Tauri (`pnpm dev`), un adaptateur de simulation permet de travailler sur l'UI et de tester les flux Windows & Linux sans modifier son propre OS.
