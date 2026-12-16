# Architecture de SysTrim (Clean Architecture)

SysTrim suit les principes de la **Clean Architecture** et du **Domain-Driven Design (DDD)** avec une séparation stricte en **4 couches concentriques** (la règle de dépendance est respectée : les couches externes dépendent des couches internes, jamais l'inverse).

```mermaid
flowchart LR
    subgraph PRES["4. Presentation (Driving Adapters)"]
        UI["Frontend React + TS"]
        CMD["src-tauri/src/presentation/<br/>tauri_commands.rs"]
    end

    subgraph APP["2. Application (Use Cases)"]
        UC["src-tauri/src/application/<br/>optimization_use_cases.rs"]
    end

    subgraph DOM["1. Domain (Cœur métier pur — 0 dépendance OS/HTTP)"]
        ENT["optimization.rs · diagnostics.rs<br/>security.rs · disk.rs · health.rs"]
        PORTS["ports.rs<br/>(SystemBackendPort, RuleCatalogPort,<br/>SnapshotRepositoryPort)"]
    end

    subgraph INFRA["3. Infrastructure (Driven Adapters)"]
        SYS["system/ : windows.rs · linux.rs<br/>log_collector · security_scanner<br/>disk_walker · hardware_probe"]
        PERS["persistence/ : toml_rule_catalog<br/>json_snapshot_repository<br/>memory_telemetry_buffer"]
        AI["ai/ : http_ai_advisor.rs<br/>(Ollama local & OpenAI)"]
    end

    UI <--> CMD
    CMD --> UC
    UC --> DOM
    INFRA -.->|"implémente"| PORTS
    CMD --> INFRA
```

## Les 4 couches du backend Rust (`src-tauri/src/`)

1. **`domain/` (Cœur métier pur)** :
   - Contient les entités (`Rule`, `Snapshot`, `LogCluster`, `SecurityCheck`, `DiskTarget`, `HealthReport`), les règles métier pures (`redact_pii`, `build_digest`, `compute_security_score`, `is_safe_cleanup_path`, `classify_temperature`) et les **Ports** (`SystemBackendPort`, `RuleCatalogPort`, `SnapshotRepositoryPort`).
   - **Zéro dépendance** envers Tauri, `reqwest`, le système de fichiers ou les commandes OS. Testable unitairement en millisecondes.
2. **`application/` (Cas d'usage)** :
   - Orchestre le domaine et les ports sans connaître les détails techniques de Windows, Linux ou du stockage JSON (`optimization_use_cases.rs`).
3. **`infrastructure/` (Adaptateurs techniques)** :
   - **`system/`** : implémentations Windows (`windows.rs`) et Linux (`linux.rs`) sélectionnées par `#[cfg(target_os)]`, collecteurs de logs, scanner sécurité/pilotes, parcours disque parallèle `jwalk` et sondes thermiques.
   - **`persistence/`** : catalogue TOML embarqué (`toml_rule_catalog.rs`), persistance atomique des snapshots (`json_snapshot_repository.rs`) et buffer circulaire mémoire (`memory_telemetry_buffer.rs`).
   - **`ai/`** : client HTTP unifié (`http_ai_advisor.rs`) pour Ollama local et APIs compatibles OpenAI.
4. **`presentation/` (Adaptateurs entrants)** :
   - Contrôleurs Tauri fins (`tauri_commands.rs`) qui délèguent l'exécution aux cas d'usage et exécutent les tâches bloquantes via `spawn_blocking`.
   - `lib.rs` joue uniquement le rôle de **Composition Root**.
