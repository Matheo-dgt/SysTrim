# Contribuer à SysTrim

Toutes les contributions sont les bienvenues — en particulier l'ajout et la vérification de règles déclaratives pour Windows et Linux.

## Ajouter une règle dans `rules/`

Chaque règle est définie dans un fichier TOML (`rules/windows/*.toml` ou `rules/linux/*.toml`) :

```toml
[[rules]]
id = "win.telemetry.diagtrack"
name = "Désactiver la télémétrie diagnostique (DiagTrack)"
category = "telemetry"          # telemetry | bloatware | services | performance | cleanup
risk = "safe"                   # safe | moderate | breaking
description = "Stoppe le service d'expériences des utilisateurs connectés et de télémétrie."
breaks_what = "Empêche l'envoi de rapports de diagnostic à Microsoft et le programme Windows Insider."
estimated_ram_mb = 25
requires_admin = true

[rules.action]
type = "service"                # service | registry | appx | sysctl | command_cleanup
target = "DiagTrack"
desired_state = "disabled"
```

### Règles d'or pour les PR
1. **Toujours réversible** (sauf nettoyage pur de caches temporaires clairement tagué `cleanup`).
2. **Transparence totale sur `breaks_what`** : n'omettez jamais un effet de bord connu.
3. **Zéro « snake oil »** : pas de nettoyage aléatoire de registre sans gain prouvé.
4. Vérifiez que `cargo test` et `pnpm run build` passent avant d'ouvrir la PR.
