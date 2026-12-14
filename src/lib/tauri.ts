import { invoke } from "@tauri-apps/api/core";
import type {
  ActionSpec,
  ApplyReport,
  DiffItem,
  RuleStatus,
  Snapshot,
  SystemInfo,
} from "../types/systrim";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

// --- Browser Preview Simulation Layer (allows running `pnpm dev` before Rust is installed) ---

let mockOs: "windows" | "linux" = "windows";

const MOCK_RULES_BY_OS: Record<"windows" | "linux", RuleStatus[]> = {
  windows: [
    {
      id: "win.telemetry.diagtrack",
      name: "Désactiver la télémétrie diagnostique (DiagTrack)",
      category: "telemetry",
      risk: "safe",
      description:
        "Désactive le service « Expériences des utilisateurs connectés et télémétrie » qui collecte des données d'usage.",
      breaks_what:
        "Empêche la participation au programme Windows Insider et l'envoi automatique de rapports d'erreurs.",
      estimated_ram_mb: 30,
      requires_admin: true,
      action: { type: "service", target: "DiagTrack", desired_state: "disabled" },
      current_state: "auto",
      already_applied: false,
    },
    {
      id: "win.telemetry.bing_start",
      name: "Supprimer la recherche Web Bing dans le menu Démarrer",
      category: "telemetry",
      risk: "safe",
      description:
        "Rend la recherche du menu Démarrer 100 % locale (plus rapide et sans requêtes envoyées à Bing).",
      breaks_what: "Les résultats web n'apparaissent plus directement dans le menu Démarrer.",
      estimated_ram_mb: 45,
      requires_admin: false,
      action: {
        type: "registry",
        hive: "HKCU",
        path: "Software\\Policies\\Microsoft\\Windows\\Explorer",
        value_name: "DisableSearchBoxSuggestions",
        value_type: "dword",
        desired_value: "1",
      },
      current_state: "unset",
      already_applied: false,
    },
    {
      id: "win.bloatware.widgets",
      name: "Désactiver le panneau Widgets Windows 11",
      category: "bloatware",
      risk: "safe",
      description:
        "Empêche le chargement permanent en arrière-plan du moteur WebView2 dédié aux Widgets.",
      breaks_what: "Masque l'icône météo/actualités en bas à gauche de la barre des tâches.",
      estimated_ram_mb: 120,
      requires_admin: false,
      action: {
        type: "registry",
        hive: "HKCU",
        path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
        value_name: "TaskbarDa",
        value_type: "dword",
        desired_value: "0",
      },
      current_state: "1",
      already_applied: false,
    },
    {
      id: "win.bloatware.clipchamp",
      name: "Supprimer Clipchamp",
      category: "bloatware",
      risk: "safe",
      description: "Désinstalle l'éditeur vidéo web préinstallé Clipchamp.",
      breaks_what: "Supprime Clipchamp (réinstallable gratuitement sur le Microsoft Store).",
      estimated_ram_mb: 20,
      requires_admin: false,
      action: { type: "appx", target: "Clipchamp.Clipchamp", desired_state: "absent" },
      current_state: "installed",
      already_applied: false,
    },
    {
      id: "win.services.sysmain",
      name: "Désactiver SysMain (Superfetch) sur SSD rapide",
      category: "services",
      risk: "moderate",
      description:
        "Arrête le préchargement prédictif d'applications en RAM, source d'activité disque inutile sur certains setups.",
      breaks_what:
        "Le lancement à froid de certains gros logiciels peut être légèrement moins rapide sur HDD.",
      estimated_ram_mb: 180,
      requires_admin: true,
      action: { type: "service", target: "SysMain", desired_state: "disabled" },
      current_state: "auto",
      already_applied: false,
    },
    {
      id: "win.services.spooler",
      name: "Désactiver le Spouleur d'impression (sans imprimante)",
      category: "services",
      risk: "breaking",
      description: "Coupe le service de gestion des files d'impression si ce poste n'imprime jamais.",
      breaks_what:
        "BLOQUE toutes les imprimantes physiques ET l'imprimante virtuelle « Microsoft Print to PDF ».",
      estimated_ram_mb: 25,
      requires_admin: true,
      action: { type: "service", target: "Spooler", desired_state: "disabled" },
      current_state: "auto",
      already_applied: false,
    },
  ],
  linux: [
    {
      id: "linux.services.modemmanager",
      name: "Désactiver ModemManager",
      category: "services",
      risk: "safe",
      description: "Désactive le démon de gestion des modems 4G/5G/WWAN sur les PC sans carte SIM.",
      breaks_what:
        "Empêche l'utilisation d'une carte SIM intégrée ou clé USB 4G (sans impact sur Wi-Fi/tethering).",
      estimated_ram_mb: 20,
      requires_admin: true,
      action: {
        type: "service",
        target: "ModemManager.service",
        desired_state: "disabled",
      },
      current_state: "enabled",
      already_applied: false,
    },
    {
      id: "linux.perf.swappiness",
      name: "Réduire vm.swappiness à 10 (privilégier la RAM)",
      category: "performance",
      risk: "safe",
      description: "Utilise en priorité la RAM physique avant d'écrire sur le swap disque.",
      breaks_what: "Aucun risque connu sur un poste disposant de 8 Go de RAM ou plus.",
      estimated_ram_mb: 0,
      requires_admin: true,
      action: { type: "sysctl", target: "vm.swappiness", desired_value: "10" },
      current_state: "60",
      already_applied: false,
    },
    {
      id: "linux.perf.inotify_watches",
      name: "Augmenter fs.inotify.max_user_watches (524288)",
      category: "performance",
      risk: "safe",
      description: "Évite l'erreur ENOSPC sur Vite, VS Code, Rust Analyzer et Docker.",
      breaks_what: "Aucun impact négatif (quelques Ko par watcher actif).",
      estimated_ram_mb: 0,
      requires_admin: true,
      action: {
        type: "sysctl",
        target: "fs.inotify.max_user_watches",
        desired_value: "524288",
      },
      current_state: "65536",
      already_applied: false,
    },
    {
      id: "linux.cleanup.journald",
      name: "Limiter les journaux systemd-journald à 200 Mo",
      category: "cleanup",
      risk: "safe",
      description: "Purge les anciens logs système accumulés dans /var/log/journal au-delà de 200 Mo.",
      breaks_what: "Supprime les anciens historiques de logs système (non réversible).",
      estimated_ram_mb: 0,
      requires_admin: true,
      action: {
        type: "cleanup",
        target: "journald_vacuum_200m",
        desired_state: "clean",
      },
      current_state: "ready",
      already_applied: false,
    },
    {
      id: "linux.services.cups",
      name: "Désactiver CUPS (impression) sur un poste sans imprimante",
      category: "services",
      risk: "breaking",
      description: "Arrête le serveur d'impression local CUPS ainsi que sa détection réseau.",
      breaks_what: "BLOQUE totalement l'impression locale et réseau sur le poste.",
      estimated_ram_mb: 35,
      requires_admin: true,
      action: { type: "service", target: "cups.service", desired_state: "disabled" },
      current_state: "enabled",
      already_applied: false,
    },
  ],
};

let mockSnapshots: Snapshot[] = [];

function desiredOf(action: ActionSpec): string {
  switch (action.type) {
    case "service":
    case "appx":
    case "cleanup":
      return action.desired_state;
    case "registry":
    case "sysctl":
      return action.desired_value;
  }
}

function targetOf(action: ActionSpec): string {
  switch (action.type) {
    case "service":
      return `service:${action.target}`;
    case "registry":
      return `${action.hive}\\${action.path}\\${action.value_name}`;
    case "appx":
      return `appx:${action.target}`;
    case "sysctl":
      return `sysctl:${action.target}`;
    case "cleanup":
      return `cleanup:${action.target}`;
  }
}

export function setMockOs(os: "windows" | "linux"): void {
  mockOs = os;
}

export async function getSystemInfo(): Promise<SystemInfo> {
  if (isTauriRuntime()) {
    return invoke<SystemInfo>("get_system_info");
  }
  const appliedRam = MOCK_RULES_BY_OS[mockOs]
    .filter((r) => r.already_applied)
    .reduce((sum, r) => sum + r.estimated_ram_mb, 0);

  return mockOs === "windows"
    ? {
        os_family: "windows",
        os_name: "Windows 11 Pro (Preview)",
        os_version: "24H2",
        hostname: "DEV-WORKSTATION",
        cpu_brand: "AMD Ryzen 7 / Intel Core",
        cpu_cores: 16,
        total_memory_mb: 16384,
        used_memory_mb: Math.max(4200, 9420 - appliedRam),
        process_count: Math.max(120, 198 - MOCK_RULES_BY_OS.windows.filter((r) => r.already_applied).length * 4),
        is_elevated: true,
      }
    : {
        os_family: "linux",
        os_name: "Ubuntu 24.04 LTS (Preview)",
        os_version: "6.8-generic",
        hostname: "dev-linux",
        cpu_brand: "AMD Ryzen 7 / Intel Core",
        cpu_cores: 16,
        total_memory_mb: 16384,
        used_memory_mb: Math.max(1800, 3650 - appliedRam),
        process_count: Math.max(90, 142 - MOCK_RULES_BY_OS.linux.filter((r) => r.already_applied).length * 2),
        is_elevated: false,
      };
}

export async function listRules(): Promise<RuleStatus[]> {
  if (isTauriRuntime()) {
    return invoke<RuleStatus[]>("list_rules");
  }
  return MOCK_RULES_BY_OS[mockOs].map((r) => ({ ...r }));
}

export async function previewDiff(ruleIds: string[]): Promise<DiffItem[]> {
  if (isTauriRuntime()) {
    return invoke<DiffItem[]>("preview_diff", { ruleIds });
  }
  return MOCK_RULES_BY_OS[mockOs]
    .filter((r) => ruleIds.includes(r.id))
    .map((r) => {
      const after = desiredOf(r.action);
      return {
        rule_id: r.id,
        rule_name: r.name,
        target: targetOf(r.action),
        risk: r.risk,
        requires_admin: r.requires_admin,
        before: r.current_state,
        after,
        will_change: r.current_state.toLowerCase() !== after.toLowerCase(),
        breaks_what: r.breaks_what,
      };
    });
}

export async function applyRules(
  ruleIds: string[],
  label?: string
): Promise<ApplyReport> {
  if (isTauriRuntime()) {
    return invoke<ApplyReport>("apply_rules", { ruleIds, label: label ?? null });
  }
  const rules = MOCK_RULES_BY_OS[mockOs];
  const entries: Snapshot["entries"] = [];
  let skipped = 0;

  for (const rule of rules) {
    if (!ruleIds.includes(rule.id)) continue;
    const desired = desiredOf(rule.action);
    if (rule.current_state.toLowerCase() === desired.toLowerCase()) {
      skipped += 1;
      continue;
    }
    entries.push({
      rule_id: rule.id,
      rule_name: rule.name,
      action: rule.action,
      previous_state: rule.current_state,
      applied_state: desired,
    });
    rule.current_state = desired;
    rule.already_applied = true;
  }

  let snapshotId: string | null = null;
  if (entries.length > 0) {
    snapshotId = `snap-${Date.now().toString(36)}`;
    mockSnapshots = [
      {
        id: snapshotId,
        created_at: new Date().toISOString(),
        os: mockOs,
        label: label || `Optimisation (${entries.length} règles)`,
        entries,
      },
      ...mockSnapshots,
    ];
  }

  return {
    snapshot_id: snapshotId,
    applied_count: entries.length,
    skipped_count: skipped,
    errors: [],
  };
}

export async function listSnapshots(): Promise<Snapshot[]> {
  if (isTauriRuntime()) {
    return invoke<Snapshot[]>("list_snapshots");
  }
  return [...mockSnapshots];
}

export async function rollbackSnapshot(snapshotId: string): Promise<ApplyReport> {
  if (isTauriRuntime()) {
    return invoke<ApplyReport>("rollback_snapshot", { snapshotId });
  }
  const snap = mockSnapshots.find((s) => s.id === snapshotId);
  if (!snap) {
    return {
      snapshot_id: snapshotId,
      applied_count: 0,
      skipped_count: 0,
      errors: ["Snapshot introuvable"],
    };
  }
  const rules = MOCK_RULES_BY_OS[snap.os as "windows" | "linux"] ?? [];
  let count = 0;
  for (const entry of [...snap.entries].reverse()) {
    const target = rules.find((r) => r.id === entry.rule_id);
    if (target) {
      target.current_state = entry.previous_state;
      target.already_applied = false;
      count += 1;
    }
  }
  return {
    snapshot_id: snapshotId,
    applied_count: count,
    skipped_count: 0,
    errors: [],
  };
}
