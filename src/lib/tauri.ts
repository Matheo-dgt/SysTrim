import { invoke } from "@tauri-apps/api/core";
import type {
  ActionSpec,
  AiConfig,
  AiDiagnosisReport,
  ApplyReport,
  BootAction,
  BootActionResult,
  BootProfileReport,
  CleanResult,
  DiagnosticDigest,
  DiffItem,
  DiskScanReport,
  DriverUpdateResult,
  HealthAiReport,
  HealthReport,
  OutdatedPackage,
  PackageDetails,
  PackageVulnerabilityReport,
  PortFirewallResult,
  ProcessKillResult,
  RuleStatus,
  SecurityAuditReport,
  Snapshot,
  SystemInfo,
  TelemetryHistoryResponse,
  UnifiedCorrelationBundle,
  VampireReport,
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

export async function scanDiagnostics(days: number): Promise<DiagnosticDigest> {
  if (isTauriRuntime()) {
    return invoke<DiagnosticDigest>("scan_diagnostics", { days });
  }

  const now = new Date().toISOString();
  if (mockOs === "windows") {
    return {
      generated_at: now,
      os_family: "windows",
      days_analyzed: days,
      raw_event_count: 1482,
      cluster_count: 4,
      ignored_noise_count: 1320,
      pii_redacted: true,
      ghost_entries: [
        {
          location: "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
          name: "OldPrinterUpdater",
          missing_target: "C:\\Program Files\\OldPrinter\\updater.exe",
        },
      ],
      clusters: [
        {
          signature: "nvlddmkm#153:The description for Event ID <N> cannot be found",
          source: "nvlddmkm",
          event_id: 153,
          level: "Error",
          count: 4,
          first_seen: "2026-12-03T18:12:00Z",
          last_seen: "2026-12-14T21:05:00Z",
          sample_message:
            "Le pilote d'affichage nvlddmkm ne répondait plus et a été récupéré avec succès.",
          severity: "warning",
          known_noise: false,
          noise_reason: null,
        },
        {
          signature: "Microsoft-Windows-Diagnostics-Performance#100:Windows a démarré",
          source: "Microsoft-Windows-Diagnostics-Performance",
          event_id: 100,
          level: "Warning",
          count: 12,
          first_seen: "2026-12-01T08:02:00Z",
          last_seen: "2026-12-15T08:40:00Z",
          sample_message:
            "Dégradation du temps de démarrage (+8400 ms) liée à un agent tiers en arrière-plan (C:\\Users\\<USER>\\AppData\\Local\\...).",
          severity: "warning",
          known_noise: false,
          noise_reason: null,
        },
        {
          signature: "Service Control Manager#7031:Le service PrintHelper s'est terminé",
          source: "Service Control Manager",
          event_id: 7031,
          level: "Error",
          count: 146,
          first_seen: "2026-12-02T09:00:00Z",
          last_seen: "2026-12-15T09:00:00Z",
          sample_message:
            "Le service PrintHelper s'est terminé de manière inattendue. Cela s'est produit 146 fois.",
          severity: "warning",
          known_noise: false,
          noise_reason: null,
        },
        {
          signature: "Microsoft-Windows-DistributedCOM#10016:Permission DCOM",
          source: "Microsoft-Windows-DistributedCOM",
          event_id: 10016,
          level: "Warning",
          count: 1320,
          first_seen: "2026-11-16T07:00:00Z",
          last_seen: "2026-12-15T09:15:00Z",
          sample_message:
            "Les paramètres d'autorisation propres à l'application n'accordent pas l'autorisation Activation locale.",
          severity: "noise",
          known_noise: true,
          noise_reason:
            "Événement Windows 10016 bénin et documenté par Microsoft (permissions DCOM).",
        },
      ],
      heuristic_findings: [
        {
          title: "Réinitialisations du pilote graphique (GPU TDR)",
          severity: "warning",
          category: "Pilote GPU",
          root_cause:
            "Le pilote de la carte graphique a cessé de répondre 4 fois sur la période et a été réinitialisé par Windows.",
          evidence: "nvlddmkm (4 occurrences)",
          recommended_steps: [
            "Effectuez une réinstallation propre du pilote GPU.",
            "Désactivez GameDVR en arrière-plan via SysTrim.",
          ],
          suggested_rule_id: "win.perf.gamedvr",
        },
        {
          title: "Erreur répétitive en boucle : Service Control Manager",
          severity: "warning",
          category: "Service en boucle",
          root_cause:
            "Le service PrintHelper plante en boucle en arrière-plan (146 fois), consommant CPU et batterie.",
          evidence: "146 occurrences détectées",
          recommended_steps: [
            "Vérifiez si l'imprimante/logiciel associé est encore utilisé.",
            "Désactivez le service ou désinstallez l'utilitaire fautif.",
          ],
          suggested_rule_id: null,
        },
        {
          title: "1 entrée de démarrage « fantôme » détectée",
          severity: "warning",
          category: "Fichiers & Démarrage",
          root_cause:
            "Un programme désinstallé a laissé une clé de démarrage pointant vers un exécutable absent.",
          evidence: "OldPrinterUpdater -> C:\\Program Files\\OldPrinter\\updater.exe",
          recommended_steps: [
            "Supprimez cette entrée orpheline pour accélérer l'ouverture de session.",
          ],
          suggested_rule_id: null,
        },
      ],
    };
  }

  return {
    generated_at: now,
    os_family: "linux",
    days_analyzed: days,
    raw_event_count: 412,
    cluster_count: 2,
    ignored_noise_count: 0,
    pii_redacted: true,
    ghost_entries: [
      {
        location: "~/.config/autostart",
        name: "old-sync-agent.desktop",
        missing_target: "/usr/bin/old-sync-agent",
      },
    ],
    clusters: [
      {
        signature: "kernel:inotify watch limit reached",
        source: "kernel",
        event_id: null,
        level: "Warning",
        count: 38,
        first_seen: "2026-12-05T10:12:00Z",
        last_seen: "2026-12-15T09:05:00Z",
        sample_message:
          "fs.inotify.max_user_watches limit reached by /home/<USER>/.vscode/...",
        severity: "warning",
        known_noise: false,
        noise_reason: null,
      },
      {
        signature: "ModemManager.service:failed to probe modem",
        source: "ModemManager.service",
        event_id: null,
        level: "Warning",
        count: 374,
        first_seen: "2026-11-20T08:00:00Z",
        last_seen: "2026-12-15T08:30:00Z",
        sample_message: "Couldn't check support for device: not supported by any plugin",
        severity: "info",
        known_noise: false,
        noise_reason: null,
      },
    ],
    heuristic_findings: [
      {
        title: "Erreur répétitive en boucle : kernel (inotify)",
        severity: "warning",
        category: "Performance / Dev",
        root_cause:
          "La limite système fs.inotify.max_user_watches est saturée par vos IDE et outils de build.",
        evidence: "38 occurrences détectées dans journalctl",
        recommended_steps: [
          "Appliquez la règle SysTrim « Augmenter fs.inotify.max_user_watches (524288) ».",
        ],
        suggested_rule_id: "linux.perf.inotify_watches",
      },
    ],
  };
}

export async function analyzeDiagnosticsAi(
  digest: DiagnosticDigest,
  config: AiConfig
): Promise<AiDiagnosisReport> {
  if (isTauriRuntime()) {
    return invoke<AiDiagnosisReport>("analyze_diagnostics_ai", { digest, config });
  }

  // Simulation réaliste en mode preview navigateur
  await new Promise((r) => setTimeout(r, 700));
  return {
    provider_used:
      config.provider === "ollama"
        ? "Ollama (Local — Preview)"
        : "API OpenAI-compatible (Preview)",
    model_used: config.model,
    summary: `Analyse terminée sur ${digest.raw_event_count} événements bruts compressés en ${digest.cluster_count} signatures (${digest.ignored_noise_count} bruits bénins écartés). Aucun risque matériel critique immédiat, mais 2 sources concrètes de ralentissement ont été isolées.`,
    findings: [
      ...digest.heuristic_findings,
      {
        title: "Synthèse IA : priorité d'action recommandée",
        severity: "info",
        category: "Plan d'action",
        root_cause:
          "La combinaison d'un service qui redémarre en boucle et d'une entrée fantôme explique l'essentiel du bruit CPU au démarrage.",
        evidence: `Basé sur le résumé anonymisé (${digest.days_analyzed} derniers jours).`,
        recommended_steps: [
          "1. Nettoyez les entrées fantômes au démarrage.",
          "2. Appliquez les règles sûres recommandées dans l'onglet Règles (avec snapshot automatique).",
          "3. Relancez un scan dans 7 jours pour confirmer la disparition des erreurs.",
        ],
        suggested_rule_id:
          digest.os_family === "windows"
            ? "win.bloatware.widgets"
            : "linux.services.modemmanager",
      },
    ],
    raw_response: null,
  };
}

export async function runSecurityAudit(): Promise<SecurityAuditReport> {
  if (isTauriRuntime()) {
    return invoke<SecurityAuditReport>("run_security_audit");
  }

  await new Promise((r) => setTimeout(r, 450));
  const now = new Date().toISOString();

  if (mockOs === "windows") {
    return {
      generated_at: now,
      os_family: "windows",
      security_score: 78,
      hygiene_checks: [
        {
          id: "win.defender",
          name: "Protection temps réel Windows Defender",
          status: "pass",
          detail: "Active sur ce poste.",
          recommendation: "Aucune action requise.",
        },
        {
          id: "win.firewall",
          name: "Pare-feu Windows (Domaine, Privé, Public)",
          status: "pass",
          detail: "Tous les profils du pare-feu sont actifs.",
          recommendation: "Aucune action requise.",
        },
        {
          id: "win.uac",
          name: "Contrôle de compte utilisateur (UAC)",
          status: "pass",
          detail: "Activé (demande de confirmation avant élévation).",
          recommendation: "Aucune action requise.",
        },
        {
          id: "win.secure_boot",
          name: "Démarrage sécurisé (Secure Boot UEFI)",
          status: "warn",
          detail: "Secure Boot est désactivé dans le BIOS/UEFI.",
          recommendation:
            "Activez Secure Boot si vous n'utilisez pas de noyau non signé.",
        },
        {
          id: "win.smbv1",
          name: "Protocole obsolète SMBv1",
          status: "pass",
          detail: "SMBv1 est désactivé.",
          recommendation: "Aucune action requise.",
        },
      ],
      outdated_packages: [
        {
          name: "7-Zip",
          package_id: "7zip.7zip",
          installed_version: "24.08",
          available_version: "24.09",
          source: "winget",
        },
        {
          name: "Git",
          package_id: "Git.Git",
          installed_version: "2.45.0",
          available_version: "2.47.1",
          source: "winget",
        },
        {
          name: "VLC media player",
          package_id: "VideoLAN.VLC",
          installed_version: "3.0.20",
          available_version: "3.0.21",
          source: "winget",
        },
      ],
      drivers: [
        {
          device_name: "NVIDIA GeForce RTX 4060 Laptop GPU",
          provider: "NVIDIA",
          device_class: "Display",
          version: "31.0.15.5186",
          driver_date: "2024-03-06",
          age_months: 33,
          is_old: true,
          note: "Pilote de plus de 18 mois : vérifiez Windows Update ou le site constructeur.",
        },
        {
          device_name: "Intel(R) Wi-Fi 6E AX211 160MHz",
          provider: "Intel",
          device_class: "Net",
          version: "23.60.1.2",
          driver_date: "2025-11-18",
          age_months: 13,
          is_old: false,
          note: null,
        },
        {
          device_name: "Realtek(R) Audio",
          provider: "Realtek",
          device_class: "MEDIA",
          version: "6.0.9590.1",
          driver_date: "2024-01-12",
          age_months: 35,
          is_old: true,
          note: "Pilote de plus de 18 mois : vérifiez Windows Update ou le site constructeur.",
        },
      ],
      listening_ports: [
        {
          protocol: "TCP",
          address: "0.0.0.0",
          port: 445,
          process_name: "System",
          exposed_externally: true,
          risk_level: "critical_exposed",
          service_hint: "SMB / Partage de fichiers Windows",
          risk_reason:
            "Port 445 exposé sur tout le réseau : cible privilégiée des ransomwares et attaques latérales. Inutile sur un PC sans partage de fichiers.",
          can_block: true,
          blocked_by_systrim: false,
        },
        {
          protocol: "TCP",
          address: "127.0.0.1",
          port: 11434,
          process_name: "ollama",
          exposed_externally: false,
          risk_level: "safe_local",
          service_hint: "Service applicatif",
          risk_reason:
            "Écoute uniquement sur la boucle locale (127.0.0.1 / ::1) : non joignable depuis l'extérieur.",
          can_block: false,
          blocked_by_systrim: false,
        },
        {
          protocol: "TCP",
          address: "127.0.0.1",
          port: 1420,
          process_name: "node",
          exposed_externally: false,
          risk_level: "safe_local",
          service_hint: "Service applicatif",
          risk_reason:
            "Écoute uniquement sur la boucle locale (127.0.0.1 / ::1) : non joignable depuis l'extérieur.",
          can_block: false,
          blocked_by_systrim: false,
        },
      ],
    };
  }

  return {
    generated_at: now,
    os_family: "linux",
    security_score: 88,
    hygiene_checks: [
      {
        id: "linux.firewall",
        name: "Pare-feu local (UFW / firewalld)",
        status: "pass",
        detail: "UFW est actif.",
        recommendation: "Aucune action requise.",
      },
      {
        id: "linux.ssh_root",
        name: "Accès SSH root direct",
        status: "pass",
        detail: "PermitRootLogin est désactivé.",
        recommendation: "Aucune action requise.",
      },
    ],
    outdated_packages: [
      {
        name: "openssl",
        package_id: "openssl",
        installed_version: "3.0.13-0ubuntu3.4",
        available_version: "3.0.13-0ubuntu3.5",
        source: "apt",
      },
      {
        name: "firefox",
        package_id: "firefox",
        installed_version: "132.0",
        available_version: "133.0.3",
        source: "apt",
      },
    ],
    drivers: [
      {
        device_name: "Noyau Linux (Kernel)",
        provider: "Linux",
        device_class: "Kernel",
        version: "6.8.0-49-generic",
        driver_date: "",
        age_months: null,
        is_old: false,
        note: "Vérifiez les mises à jour firmware UEFI/SSD via `fwupdmgr get-updates`.",
      },
    ],
    listening_ports: [
      {
        protocol: "TCP",
        address: "127.0.0.1",
        port: 11434,
        process_name: "ollama",
        exposed_externally: false,
        risk_level: "safe_local",
        service_hint: "Service applicatif",
        risk_reason:
          "Écoute uniquement sur la boucle locale (127.0.0.1 / ::1) : non joignable depuis l'extérieur.",
        can_block: false,
        blocked_by_systrim: false,
      },
    ],
  };
}

export async function upgradePackage(packageId: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("upgrade_package", { packageId });
  }
  await new Promise((r) => setTimeout(r, 600));
  return `Simulation : ${packageId} mis à jour avec succès.`;
}

export async function uninstallPackage(packageId: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("uninstall_package", { packageId });
  }
  await new Promise((r) => setTimeout(r, 600));
  return `Simulation : ${packageId} désinstallé avec succès.`;
}

export async function blockListeningPort(
  protocol: string,
  port: number
): Promise<PortFirewallResult> {
  if (isTauriRuntime()) {
    return invoke<PortFirewallResult>("block_listening_port", {
      protocol,
      port,
    });
  }
  await new Promise((r) => setTimeout(r, 350));
  return {
    protocol: protocol.toUpperCase(),
    port,
    blocked: true,
    message: `Simulation : port ${protocol.toUpperCase()} ${port} bloqué en entrée via le pare-feu (déblocable en 1 clic).`,
  };
}

export async function unblockListeningPort(
  protocol: string,
  port: number
): Promise<PortFirewallResult> {
  if (isTauriRuntime()) {
    return invoke<PortFirewallResult>("unblock_listening_port", {
      protocol,
      port,
    });
  }
  await new Promise((r) => setTimeout(r, 350));
  return {
    protocol: protocol.toUpperCase(),
    port,
    blocked: false,
    message: `Simulation : règle pare-feu supprimée pour le port ${protocol.toUpperCase()} ${port}.`,
  };
}

export async function checkPackagesVulnerabilities(
  packages: OutdatedPackage[],
  aiConfig: AiConfig | null
): Promise<PackageVulnerabilityReport[]> {
  if (isTauriRuntime()) {
    return invoke<PackageVulnerabilityReport[]>(
      "check_packages_vulnerabilities",
      {
        packages,
        aiConfig,
      }
    );
  }
  await new Promise((r) => setTimeout(r, 450));
  return packages.map((pkg, idx) => {
    if (idx === 0) {
      return {
        package_id: pkg.package_id,
        name: pkg.name,
        highest_severity: "high",
        cves: [
          {
            id: "CVE-2024-11477",
            severity: "high",
            cvss_score: 7.8,
            description:
              "Faille de débordement mémoire lors de la décompression d'archives spécialement conçues.",
            reference_url: "https://nvd.nist.gov/vuln/detail/CVE-2024-11477",
          },
        ],
        ai_summary:
          "Mise à jour prioritaire recommandée : cette ancienne version expose à une faille de sécurité élevée sur les fichiers téléchargés.",
        source: aiConfig ? "nvd_and_ai" : "nvd",
      };
    }
    return {
      package_id: pkg.package_id,
      name: pkg.name,
      highest_severity: "medium",
      cves: [],
      ai_summary:
        "Correctifs de sécurité mineurs inclus dans la nouvelle version : mise à jour conseillée.",
      source: aiConfig ? "ai_estimate" : "clean",
    };
  });
}

export async function updateDriver(deviceName: string): Promise<string> {
  if (isTauriRuntime()) {
    return invoke<string>("update_driver", { deviceName });
  }
  return `Aperçu : ouverture de Windows Update (Pilotes facultatifs) pour « ${deviceName} ».`;
}

export async function installDriverUpdate(
  deviceName: string
): Promise<DriverUpdateResult> {
  if (isTauriRuntime()) {
    return invoke<DriverUpdateResult>("install_driver_update", { deviceName });
  }
  await new Promise((r) => setTimeout(r, 1100));
  return {
    device_name: deviceName,
    status: "updated",
    message: "Aperçu : pilote officiel vérifié et mis à jour via Windows Update.",
  };
}

export async function getPackageDetails(
  name: string,
  packageId: string
): Promise<PackageDetails> {
  if (isTauriRuntime()) {
    return invoke<PackageDetails>("get_package_details", { name, packageId });
  }
  await new Promise((r) => setTimeout(r, 250));
  const mockLastUsed =
    packageId === "VideoLAN.VLC" ? "2026-04-12 20:18" : "2026-12-14 16:40";
  return {
    package_id: packageId,
    name,
    publisher: packageId.split(".")[0] ?? "Éditeur",
    install_date: "2025-09-04",
    last_used: mockLastUsed,
    last_used_source:
      mockOs === "windows" ? "Windows Prefetch (Aperçu)" : "Dernier accès binaire (atime)",
    install_location:
      mockOs === "windows"
        ? `C:\\Program Files\\${name.split(" ")[0]}`
        : `/usr/bin/${packageId}`,
    estimated_size_mb: packageId === "VideoLAN.VLC" ? 148.5 : 86.2,
  };
}

let mockDiskTargets: DiskScanReport["targets"] | null = null;

export async function scanDisk(
  includeDevProjects: boolean
): Promise<DiskScanReport> {
  if (isTauriRuntime()) {
    return invoke<DiskScanReport>("scan_disk", { includeDevProjects });
  }
  await new Promise((r) => setTimeout(r, 350));

  const baseTargets: DiskScanReport["targets"] =
    mockOs === "windows"
      ? [
          {
            id: "win.temp",
            name: "Fichiers temporaires Windows (%TEMP%)",
            category: "system_cache",
            path: "C:\\Users\\mathe\\AppData\\Local\\Temp",
            size_bytes: 1_840_000_000,
            file_count: 4218,
            safe_to_clean: true,
            description:
              "Fichiers temporaires créés par les installateurs et applications.",
          },
          {
            id: "win.nvidia_dxcache",
            name: "Cache shaders NVIDIA (DXCache)",
            category: "gpu_shader",
            path: "C:\\Users\\mathe\\AppData\\Local\\NVIDIA\\DXCache",
            size_bytes: 910_000_000,
            file_count: 612,
            safe_to_clean: true,
            description:
              "Cache de shaders NVIDIA régénéré automatiquement au lancement des jeux.",
          },
          {
            id: "dev.cargo_cache",
            name: "Cache crates Rust (.cargo/registry/cache)",
            category: "dev_cache",
            path: "C:\\Users\\mathe\\.cargo\\registry\\cache",
            size_bytes: 640_000_000,
            file_count: 1180,
            safe_to_clean: true,
            description:
              "Archives .crate téléchargées par Cargo (retéléchargées au besoin).",
          },
          ...(includeDevProjects
            ? [
                {
                  id: "stale.oldapp.node_modules",
                  name: "ancien-projet-web / node_modules",
                  category: "stale_project" as const,
                  path: "C:\\Users\\mathe\\Documents\\Projets\\ancien-projet-web\\node_modules",
                  size_bytes: 1_120_000_000,
                  file_count: 28410,
                  safe_to_clean: true,
                  description:
                    "Inactif depuis plus de 30 jours — régénérable via pnpm install.",
                },
              ]
            : []),
        ]
      : [
          {
            id: "linux.thumbnails",
            name: "Cache de miniatures (~/.cache/thumbnails)",
            category: "system_cache",
            path: "/home/user/.cache/thumbnails",
            size_bytes: 420_000_000,
            file_count: 3120,
            safe_to_clean: true,
            description: "Miniatures générées par le gestionnaire de fichiers.",
          },
          {
            id: "linux.mesa_shaders",
            name: "Cache shaders GPU Mesa",
            category: "gpu_shader",
            path: "/home/user/.cache/mesa_shader_cache",
            size_bytes: 580_000_000,
            file_count: 890,
            safe_to_clean: true,
            description: "Shaders OpenGL/Vulkan régénérés automatiquement.",
          },
        ];

  mockDiskTargets = baseTargets;
  return {
    generated_at: new Date().toISOString(),
    scan_duration_ms: 142,
    total_reclaimable_bytes: baseTargets.reduce((s, t) => s + t.size_bytes, 0),
    targets: baseTargets,
  };
}

export async function cleanDiskTarget(path: string): Promise<CleanResult> {
  if (isTauriRuntime()) {
    return invoke<CleanResult>("clean_disk_target", { path });
  }
  await new Promise((r) => setTimeout(r, 400));
  const target = mockDiskTargets?.find((t) => t.path === path);
  const freed = target?.size_bytes ?? 0;
  return {
    path,
    freed_bytes: freed,
    removed_entries: target?.file_count ?? 1,
    warnings: [],
  };
}

export async function getHealthReport(): Promise<HealthReport> {
  if (isTauriRuntime()) {
    return invoke<HealthReport>("get_health_report");
  }
  await new Promise((r) => setTimeout(r, 300));
  return {
    generated_at: new Date().toISOString(),
    os_family: mockOs,
    health_score: 82,
    cpu_brand: "AMD Ryzen 7 7840HS / Intel Core i7",
    cpu_temp_c: 58.5,
    cpu_usage_percent: 18.4,
    ram_used_gb: 9.2,
    ram_total_gb: 16.0,
    uptime_hours: 14,
    sensors: [
      {
        label: "CPU Package",
        temperature_c: 58.5,
        max_c: 74.0,
        critical_c: 95.0,
        status: "normal",
      },
      {
        label: "GPU (NVIDIA GeForce RTX 4060)",
        temperature_c: 74.0,
        max_c: 83.0,
        critical_c: 90.0,
        status: "warm",
      },
      {
        label: "SSD NVMe Principal",
        temperature_c: 44.0,
        max_c: 52.0,
        critical_c: 70.0,
        status: "normal",
      },
    ],
    gpu: {
      name: "NVIDIA GeForce RTX 4060 Laptop GPU",
      temperature_c: 74.0,
      utilization_percent: 32,
      vram_used_mb: 2450,
      vram_total_mb: 8192,
      fan_percent: 48,
    },
    disks: [
      {
        name: "NVMe SSD 1 To",
        mount_point: mockOs === "windows" ? "C:\\" : "/",
        fs_type: mockOs === "windows" ? "NTFS" : "ext4",
        total_gb: 953.0,
        used_gb: 829.0,
        free_percent: 13,
        smart_status: "OK",
      },
    ],
    battery: {
      present: true,
      charge_percent: 84,
      status: "En charge / Secteur",
      wear_percent: 12,
    },
    sensor_note: null,
  };
}

export async function analyzeHealthAi(
  report: HealthReport,
  config: AiConfig
): Promise<HealthAiReport> {
  if (isTauriRuntime()) {
    return invoke<HealthAiReport>("analyze_health_ai", { report, config });
  }
  await new Promise((r) => setTimeout(r, 650));
  return {
    provider_used:
      config.provider === "ollama"
        ? "Ollama (Local — Aperçu)"
        : "API compatible OpenAI (Aperçu)",
    model_used: config.model,
    summary: `Votre machine affiche un score de santé de ${report.health_score}/100. Les températures CPU et SSD sont saines, mais la température GPU (74 °C à faible charge) et l'espace libre sur votre disque principal méritent une action rapide.`,
    advice: [
      {
        component: "GPU",
        status: "À surveiller",
        diagnosis:
          "74 °C pour 32 % d'utilisation suggère un léger encrassement des ventilateurs ou un profil ventilation silencieux.",
        actions: [
          "Dépoussiérez les grilles d'aération et vérifiez que l'arrière du PC est bien dégagé.",
          "Vérifiez si une application en arrière-plan sollicite le GPU dédié au repos.",
        ],
      },
      {
        component: "Stockage",
        status: "À surveiller",
        diagnosis:
          "Un SSD NVMe sous 15 % d'espace libre ralentit en écriture et s'use plus vite (moins de blocs libres pour le wear-leveling).",
        actions: [
          "Ouvrez le Scanner disque de SysTrim pour récupérer facilement plusieurs Go de caches et dossiers node_modules inactifs.",
        ],
      },
      {
        component: "CPU & Mémoire",
        status: "Bon",
        diagnosis:
          "Température CPU maîtrisée (58,5 °C) et utilisation RAM cohérente.",
        actions: ["Aucune intervention urgente nécessaire."],
      },
    ],
    raw_response: null,
  };
}

export async function getTelemetryHistory(
  minutes: number
): Promise<TelemetryHistoryResponse> {
  if (isTauriRuntime()) {
    return invoke<TelemetryHistoryResponse>("get_telemetry_history", {
      minutes,
    });
  }

  // Courbe réaliste en mode aperçu navigateur sur la période T demandée
  const count = Math.min(60, Math.max(20, minutes));
  const now = Date.now();
  const stepMs = (minutes * 60 * 1000) / count;
  const samples = Array.from({ length: count }, (_, i) => {
    const t = new Date(now - (count - 1 - i) * stepMs);
    const wave = Math.sin(i * 0.35) * 6 + Math.cos(i * 0.17) * 3;
    return {
      timestamp: t.toISOString(),
      cpu_temp_c: Number((58 + wave).toFixed(1)),
      cpu_usage_percent: Number(
        Math.max(4, Math.min(96, 24 + wave * 2.4)).toFixed(1)
      ),
      gpu_temp_c: Number((66 + wave * 1.3).toFixed(1)),
      gpu_usage_percent: Math.round(Math.max(2, Math.min(99, 30 + wave * 3))),
      ram_used_percent: Number((56 + Math.sin(i * 0.1) * 4).toFixed(1)),
    };
  });

  return {
    window_minutes: minutes,
    sample_interval_secs: 5,
    samples,
  };
}

export async function runUnifiedCorrelation(): Promise<UnifiedCorrelationBundle> {
  if (isTauriRuntime()) {
    return invoke<UnifiedCorrelationBundle>("run_unified_correlation");
  }
  const [health, security, diagnostics, disk] = await Promise.all([
    getHealthReport(),
    runSecurityAudit(),
    scanDiagnostics(30),
    scanDisk(false),
  ]);
  return {
    report: {
      generated_at: new Date().toISOString(),
      unified_score: 76,
      overall_verdict:
        "2 corrélations multi-modules détectées : la pile graphique et la maintenance logicielle méritent une action.",
      modules_summary: {
        health_score: health.health_score,
        security_score: security.security_score,
        critical_log_clusters: diagnostics.clusters.filter(
          (c) => !c.known_noise && c.severity === "critical"
        ).length,
        reclaimable_mb: Math.round(
          disk.total_reclaimable_bytes / (1024 * 1024)
        ),
        old_drivers_count: security.drivers.filter((d) => d.is_old).length,
        outdated_packages_count: security.outdated_packages.length,
      },
      incidents: [
        {
          id: "corr-gpu-stack",
          title: "Instabilité ou surcharge de la pile graphique (GPU)",
          severity: "critical",
          summary:
            "4 signaux convergents détectés autour de votre carte graphique.",
          root_cause:
            "Un pilote graphique daté combiné à des erreurs vidéo, une chauffe ou un cache de shaders corrompu provoque des micro-freezes ou chutes de FPS.",
          signals: [
            {
              module: "security",
              label: "Pilote graphique obsolète",
              value: "NVIDIA GeForce RTX 4070 (24 mois)",
            },
            {
              module: "diagnostics",
              label: "Erreurs graphiques dans les logs",
              value: "4 événement(s) nvlddmkm",
            },
            {
              module: "health",
              label: "Température GPU élevée",
              value: "86 °C en charge",
            },
            {
              module: "disk",
              label: "Cache shaders volumineux",
              value: "910 Mo accumulés",
            },
          ],
          recommended_actions: [
            "Mettre à jour le pilote graphique depuis l'onglet Sécurité & Pilotes.",
            "Purger le cache de shaders GPU depuis le Scanner disque.",
            "Surveiller la courbe GPU dans Bilan de santé.",
          ],
          target_tab: "security",
        },
      ],
    },
    health,
    security,
    diagnostics,
    disk,
  };
}

export async function getBootProfile(): Promise<BootProfileReport> {
  if (isTauriRuntime()) {
    return invoke<BootProfileReport>("get_boot_profile");
  }
  await new Promise((r) => setTimeout(r, 350));
  return {
    generated_at: new Date().toISOString(),
    os_family: mockOs,
    total_boot_seconds: 24.6,
    firmware_seconds: 6.2,
    os_seconds: 18.4,
    measurement_source:
      mockOs === "windows"
        ? "Journal Windows Diagnostics-Performance (Event ID 100 — Preview)"
        : "systemd-analyze time & blame (Preview)",
    entries: [
      {
        id: "HKCU\\Run::Discord",
        name: "Discord",
        command: "C:\\Users\\demo\\AppData\\Local\\Discord\\Update.exe --processStart Discord.exe",
        location: "HKCU\\Run",
        source_kind: "registry_run",
        impact: "high",
        estimated_ms: 2800,
        enabled: true,
        deferred: false,
        can_rollback: false,
        description: "Lancé automatiquement à l'ouverture de session.",
      },
      {
        id: "HKCU\\Run::Steam",
        name: "Steam",
        command: "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent",
        location: "HKCU\\Run",
        source_kind: "registry_run",
        impact: "high",
        estimated_ms: 2400,
        enabled: true,
        deferred: false,
        can_rollback: false,
        description: "Client jeu lancé en arrière-plan dès le démarrage.",
      },
    ],
  };
}

export async function manageBootEntry(
  entryId: string,
  name: string,
  command: string,
  location: string,
  action: BootAction
): Promise<BootActionResult> {
  if (isTauriRuntime()) {
    return invoke<BootActionResult>("manage_boot_entry", {
      entryId,
      name,
      command,
      location,
      action,
    });
  }
  await new Promise((r) => setTimeout(r, 300));
  return {
    entry_id: entryId,
    action,
    success: true,
    message: `Action « ${action} » simulée sur ${name} (mode aperçu).`,
  };
}

export async function scanVampireProcesses(): Promise<VampireReport> {
  if (isTauriRuntime()) {
    return invoke<VampireReport>("scan_vampire_processes");
  }
  await new Promise((r) => setTimeout(r, 400));
  return {
    generated_at: new Date().toISOString(),
    os_family: mockOs,
    total_vampire_ram_mb: 785,
    processes: [
      {
        pid: 14820,
        name: "steamwebhelper.exe",
        memory_mb: 465,
        cpu_percent: 2.8,
        impact: "high",
        reason: "5 processus en arrière-plan sans fenêtre active · 465 Mo RAM",
        is_background: true,
        protected: false,
      },
      {
        pid: 9312,
        name: "AdobeIPCBroker.exe",
        memory_mb: 320,
        cpu_percent: 1.4,
        impact: "medium",
        reason: "Actif en arrière-plan sans fenêtre visible · 320 Mo RAM",
        is_background: true,
        protected: false,
      },
    ],
  };
}

export async function terminateVampireProcess(
  pid: number,
  name: string
): Promise<ProcessKillResult> {
  if (isTauriRuntime()) {
    return invoke<ProcessKillResult>("terminate_vampire_process", { pid, name });
  }
  await new Promise((r) => setTimeout(r, 250));
  return {
    pid,
    name,
    success: true,
    message: `Processus « ${name} » (PID ${pid}) arrêté (mode aperçu).`,
  };
}
