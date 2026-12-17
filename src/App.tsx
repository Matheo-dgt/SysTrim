import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Cpu,
  Download,
  Eye,
  HardDrive,
  HeartPulse,
  History,
  Laptop,
  RefreshCw,
  Search,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  Stethoscope,
  Terminal,
  X,
  Zap,
} from "lucide-react";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { DiskScannerView } from "./components/DiskScannerView";
import { DryRunModal } from "./components/DryRunModal";
import { HealthView } from "./components/HealthView";
import { PerformanceView } from "./components/PerformanceView";
import { RuleCard } from "./components/RuleCard";
import { SecurityView } from "./components/SecurityView";
import { SettingsView } from "./components/SettingsView";
import { SnapshotsView } from "./components/SnapshotsView";
import {
  loadAiSettings,
  saveAiSettings,
  type AiSettings,
} from "./lib/aiSettings";
import { Badge } from "./components/ui/Badge";
import { Button } from "./components/ui/Button";
import { EmptyState } from "./components/ui/EmptyState";
import { Panel } from "./components/ui/Panel";
import { ToastBanner } from "./components/ui/ToastBanner";
import {
  applyRules,
  getSystemInfo,
  isTauriRuntime,
  listRules,
  listSnapshots,
  previewDiff,
  rollbackSnapshot,
  setMockOs,
} from "./lib/tauri";
import type {
  DiffItem,
  RiskLevel,
  RuleCategory,
  RuleStatus,
  Snapshot,
  SystemInfo,
} from "./types/systrim";

type ActiveTab =
  | "health"
  | "performance"
  | "rules"
  | "disk"
  | "diagnostics"
  | "security"
  | "snapshots"
  | "settings";

const CATEGORIES: { id: RuleCategory | "all"; label: string }[] = [
  { id: "all", label: "Toutes" },
  { id: "telemetry", label: "Télémétrie" },
  { id: "bloatware", label: "Applications" },
  { id: "services", label: "Services" },
  { id: "performance", label: "Performance" },
  { id: "cleanup", label: "Nettoyage" },
];

const RISK_FILTERS: { id: RiskLevel | "all"; label: string }[] = [
  { id: "all", label: "Tous niveaux" },
  { id: "safe", label: "Sûr" },
  { id: "moderate", label: "Modéré" },
  { id: "breaking", label: "Attention" },
];

const TAB_META: Record<ActiveTab, { title: string; subtitle: string }> = {
  health: {
    title: "Bilan de santé matériel",
    subtitle:
      "Surveillez les températures de vos composants, croisez vos 4 modules en un clic et demandez un avis IA.",
  },
  performance: {
    title: "Performance et démarrage",
    subtitle:
      "Mesurez ce qui ralentit l'allumage du PC (avec rollback) et traquez les processus vampires en arrière-plan.",
  },
  rules: {
    title: "Règles d'optimisation",
    subtitle:
      "Sélectionnez les réglages à auditer. Chaque modification est prévisualisée puis sauvegardée avant écriture.",
  },
  disk: {
    title: "Scanner disque et caches",
    subtitle:
      "Repérez en quelques secondes les gigaoctets perdus dans vos caches système, shaders GPU et anciens dossiers de build.",
  },
  diagnostics: {
    title: "Diagnostic système et IA",
    subtitle:
      "Inspectez vos journaux d'erreurs récents et vos entrées de démarrage pour isoler la cause des ralentissements.",
  },
  security: {
    title: "Sécurité, pilotes et mises à jour",
    subtitle:
      "Auditez les protections natives de votre OS, vos logiciels obsolètes, l'âge de vos pilotes matériels et vos ports ouverts.",
  },
  snapshots: {
    title: "Points de restauration",
    subtitle:
      "Historique complet des modifications appliquées par SysTrim, avec retour arrière en un clic.",
  },
  settings: {
    title: "Paramètres",
    subtitle:
      "Configurez une seule fois votre fournisseur IA (Ollama local, Groq, Gemini ou OpenAI) pour tous les modules.",
  },
};

export default function App() {
  const [tab, setTab] = useState<ActiveTab>("rules");
  const [aiSettings, setAiSettings] = useState<AiSettings>(() =>
    loadAiSettings()
  );
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [rules, setRules] = useState<RuleStatus[]>([]);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<RuleCategory | "all">(
    "all"
  );
  const [riskFilter, setRiskFilter] = useState<RiskLevel | "all">("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [previewOs, setPreviewOs] = useState<"windows" | "linux">("windows");
  const [diffItems, setDiffItems] = useState<DiffItem[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{
    message: string;
    tone: "success" | "error";
  } | null>(null);

  const inTauri = isTauriRuntime();

  const refreshAll = useCallback(async () => {
    setBusy(true);
    try {
      const [info, loadedRules, loadedSnaps] = await Promise.all([
        getSystemInfo(),
        listRules(),
        listSnapshots(),
      ]);
      setSysInfo(info);
      setRules(loadedRules);
      setSnapshots(loadedSnaps);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Impossible de lire l'état du système : ${String(err)}`,
      });
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleSwitchPreviewOs = (nextOs: "windows" | "linux") => {
    setMockOs(nextOs);
    setPreviewOs(nextOs);
    setSelectedIds([]);
    setCategoryFilter("all");
    setRiskFilter("all");
    setSearchQuery("");
    void refreshAll();
  };

  const toggleRule = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const selectAllSafe = () => {
    const safeIds = rules
      .filter((r) => r.risk === "safe" && !r.already_applied)
      .map((r) => r.id);
    setSelectedIds(safeIds);
  };

  const handleOpenDryRun = async () => {
    if (selectedIds.length === 0) return;
    setBusy(true);
    try {
      const diffs = await previewDiff(selectedIds);
      setDiffItems(diffs);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Impossible de calculer la prévisualisation : ${String(err)}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmApply = async () => {
    setBusy(true);
    try {
      const report = await applyRules(selectedIds);
      setDiffItems(null);
      setSelectedIds([]);
      await refreshAll();
      if (report.errors.length > 0) {
        setNotice({
          tone: "error",
          message: `${report.applied_count} règle(s) appliquée(s), ${report.errors.length} erreur(s) : ${report.errors[0]}`,
        });
      } else {
        setNotice({
          tone: "success",
          message: `${report.applied_count} règle(s) appliquée(s). Point de restauration enregistré.`,
        });
      }
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Échec lors de l'application : ${String(err)}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (snapshotId: string) => {
    setBusy(true);
    try {
      const report = await rollbackSnapshot(snapshotId);
      await refreshAll();
      setNotice(
        report.errors.length > 0
          ? {
              tone: "error",
              message: `Restauration partielle (${report.applied_count} paramètre(s)) : ${report.errors[0]}`,
            }
          : {
              tone: "success",
              message: `Restauration terminée : ${report.applied_count} paramètre(s) rétabli(s).`,
            }
      );
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Échec de la restauration : ${String(err)}`,
      });
    } finally {
      setBusy(false);
    }
  };

  const exportProfileToml = () => {
    const lines = [
      `# Profil SysTrim généré le ${new Date().toISOString()}`,
      `os = "${sysInfo?.os_family ?? "unknown"}"`,
      `enabled_rules = [`,
      ...selectedIds.map((id) => `  "${id}",`),
      `]`,
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `systrim-profile-${sysInfo?.os_family ?? "pc"}.toml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredRules = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return rules.filter((r) => {
      if (categoryFilter !== "all" && r.category !== categoryFilter) {
        return false;
      }
      if (riskFilter !== "all" && r.risk !== riskFilter) {
        return false;
      }
      if (!query) return true;
      return (
        r.name.toLowerCase().includes(query) ||
        r.description.toLowerCase().includes(query) ||
        r.breaks_what.toLowerCase().includes(query) ||
        r.id.toLowerCase().includes(query)
      );
    });
  }, [rules, categoryFilter, riskFilter, searchQuery]);

  const estimatedRamGain = useMemo(() => {
    return rules
      .filter((r) => selectedIds.includes(r.id))
      .reduce((sum, r) => sum + r.estimated_ram_mb, 0);
  }, [rules, selectedIds]);

  const ramPercent = sysInfo
    ? Math.round(
        (sysInfo.used_memory_mb / Math.max(1, sysInfo.total_memory_mb)) * 100
      )
    : 0;

  const navItems: {
    id: ActiveTab;
    label: string;
    icon: typeof SlidersHorizontal;
    count?: number;
  }[] = [
    {
      id: "health",
      label: "Bilan de santé",
      icon: HeartPulse,
    },
    {
      id: "performance",
      label: "Démarrage & Vampires",
      icon: Zap,
    },
    {
      id: "rules",
      label: "Règles",
      icon: SlidersHorizontal,
      count: rules.length,
    },
    {
      id: "disk",
      label: "Scanner disque",
      icon: HardDrive,
    },
    {
      id: "diagnostics",
      label: "Diagnostic IA",
      icon: Stethoscope,
    },
    {
      id: "security",
      label: "Sécurité & Pilotes",
      icon: ShieldCheck,
    },
    {
      id: "snapshots",
      label: "Restauration",
      icon: History,
      count: snapshots.length,
    },
    {
      id: "settings",
      label: "Paramètres",
      icon: Settings,
    },
  ];

  return (
    <div className="min-h-screen bg-chassis text-ink lg:flex">
      {/* Persistent Desktop Left Rail */}
      <aside className="hidden w-60 shrink-0 flex-col justify-between border-r border-line bg-surface lg:flex">
        <div>
          <div className="flex items-center gap-2.5 border-b border-line px-5 py-4">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-ink text-white">
              <Terminal className="h-4 w-4" aria-hidden="true" />
            </div>
            <div>
              <span className="block text-sm font-bold tracking-tight text-ink">
                SysTrim
              </span>
              <span className="block font-mono text-[11px] text-ink-subtle">
                v0.1.0
              </span>
            </div>
          </div>

          <nav aria-label="Navigation principale" className="space-y-1 p-3">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                    active
                      ? "bg-cobalt-soft text-cobalt"
                      : "text-ink-muted hover:bg-chassis hover:text-ink"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="h-4 w-4" aria-hidden="true" />
                    {item.label}
                  </span>
                  {item.count !== undefined && (
                    <span
                      className={`font-mono text-xs tabular-nums ${
                        active ? "text-cobalt" : "text-ink-subtle"
                      }`}
                    >
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="space-y-3 border-t border-line p-4">
          {sysInfo && (
            <div className="space-y-1.5 text-xs">
              <p className="font-semibold text-ink">{sysInfo.os_name}</p>
              <p className="font-mono text-[11px] text-ink-subtle">
                {sysInfo.hostname}
              </p>
              <div className="pt-1">
                <div className="flex justify-between text-[11px] text-ink-muted tabular-nums">
                  <span>Mémoire</span>
                  <span>{ramPercent} %</span>
                </div>
                <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-recessed">
                  <div
                    className="h-full rounded-full bg-cobalt transition-all"
                    style={{ width: `${ramPercent}%` }}
                  />
                </div>
              </div>
            </div>
          )}

          {!inTauri && (
            <div className="rounded-md border border-line bg-chassis p-2.5">
              <p className="text-[11px] font-medium text-ink-muted">
                Aperçu navigateur
              </p>
              <div className="mt-1.5 grid grid-cols-2 gap-1">
                <button
                  type="button"
                  onClick={() => handleSwitchPreviewOs("windows")}
                  aria-pressed={previewOs === "windows"}
                  className={`rounded px-2 py-1 text-xs font-medium transition-colors ${
                    previewOs === "windows"
                      ? "bg-surface text-cobalt shadow-2xs"
                      : "text-ink-muted hover:text-ink"
                  }`}
                >
                  Windows
                </button>
                <button
                  type="button"
                  onClick={() => handleSwitchPreviewOs("linux")}
                  aria-pressed={previewOs === "linux"}
                  className={`rounded px-2 py-1 text-xs font-medium transition-colors ${
                    previewOs === "linux"
                      ? "bg-surface text-cobalt shadow-2xs"
                      : "text-ink-muted hover:text-ink"
                  }`}
                >
                  Linux
                </button>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Workspace Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile / Tablet Compact Header */}
        <header className="sticky top-0 z-30 border-b border-line bg-surface lg:hidden">
          <div className="flex items-center justify-between px-4 py-3">
            <div className="flex items-center gap-2">
              <div className="flex h-7 w-7 items-center justify-center rounded-md bg-ink text-white">
                <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
              </div>
              <span className="text-sm font-bold text-ink">SysTrim</span>
              {!inTauri && <Badge tone="cobalt">Aperçu</Badge>}
            </div>

            <div className="flex items-center gap-2">
              {!inTauri && (
                <div className="flex rounded-md border border-line bg-chassis p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => handleSwitchPreviewOs("windows")}
                    className={`rounded px-2 py-0.5 font-medium ${
                      previewOs === "windows"
                        ? "bg-surface text-cobalt"
                        : "text-ink-muted"
                    }`}
                  >
                    Win
                  </button>
                  <button
                    type="button"
                    onClick={() => handleSwitchPreviewOs("linux")}
                    className={`rounded px-2 py-0.5 font-medium ${
                      previewOs === "linux"
                        ? "bg-surface text-cobalt"
                        : "text-ink-muted"
                    }`}
                  >
                    Linux
                  </button>
                </div>
              )}
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void refreshAll()}
                disabled={busy}
                aria-label="Actualiser l'état système"
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
              </Button>
            </div>
          </div>

          <nav
            aria-label="Navigation mobile"
            className="flex overflow-x-auto border-t border-line px-2"
          >
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={`flex shrink-0 items-center justify-center gap-1.5 border-b-2 px-3 py-2.5 text-xs font-medium whitespace-nowrap transition-colors ${
                    active
                      ? "border-cobalt text-cobalt"
                      : "border-transparent text-ink-muted"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </header>

        {/* Page Content */}
        <main className="mx-auto w-full max-w-5xl flex-1 px-4 py-6 pb-28 sm:px-6 lg:px-8 lg:py-8">
          {/* Page Header */}
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="text-xl font-bold tracking-tight text-ink sm:text-2xl">
                {TAB_META[tab].title}
              </h1>
              <p className="mt-1 max-w-[68ch] text-sm text-ink-muted">
                {TAB_META[tab].subtitle}
              </p>
            </div>

            <div className="hidden lg:block">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void refreshAll()}
                disabled={busy}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                Actualiser
              </Button>
            </div>
          </div>

          {/* Inline System Instrument Strip */}
          {sysInfo && (
            <Panel className="mt-6 grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
              <div className="flex items-start gap-3 p-3.5">
                <Laptop
                  className="mt-0.5 h-4 w-4 shrink-0 text-ink-subtle"
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <p className="text-xs text-ink-subtle">Système</p>
                  <p className="truncate text-sm font-semibold text-ink">
                    {sysInfo.os_name}
                  </p>
                  <p className="font-mono text-[11px] text-ink-muted">
                    {sysInfo.os_version}
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3 p-3.5">
                <Activity
                  className="mt-0.5 h-4 w-4 shrink-0 text-ink-subtle"
                  aria-hidden="true"
                />
                <div className="min-w-0 flex-1">
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="text-ink-subtle">Mémoire vive</span>
                    <span className="font-mono text-ink-muted tabular-nums">
                      {ramPercent} %
                    </span>
                  </div>
                  <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                    {(sysInfo.used_memory_mb / 1024).toFixed(1)} /{" "}
                    {(sysInfo.total_memory_mb / 1024).toFixed(1)} Go
                  </p>
                  <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-recessed">
                    <div
                      className="h-full rounded-full bg-cobalt transition-all"
                      style={{ width: `${ramPercent}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="flex items-start gap-3 p-3.5">
                <Cpu
                  className="mt-0.5 h-4 w-4 shrink-0 text-ink-subtle"
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <p className="text-xs text-ink-subtle">Processus actifs</p>
                  <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                    {sysInfo.process_count}
                  </p>
                  <p className="truncate text-[11px] text-ink-muted">
                    {sysInfo.cpu_cores} cœurs logiques
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-3 p-3.5">
                <ShieldCheck
                  className="mt-0.5 h-4 w-4 shrink-0 text-ink-subtle"
                  aria-hidden="true"
                />
                <div className="min-w-0">
                  <p className="text-xs text-ink-subtle">Privilèges</p>
                  <p className="text-sm font-semibold text-ink">
                    {sysInfo.is_elevated ? "Administrateur" : "Standard"}
                  </p>
                  <p className="text-[11px] text-ink-muted">
                    {sysInfo.is_elevated
                      ? "Écriture système autorisée"
                      : "Lecture seule par défaut"}
                  </p>
                </div>
              </div>
            </Panel>
          )}

          {notice && (
            <div className="mt-5">
              <ToastBanner
                tone={notice.tone}
                message={notice.message}
                onDismiss={() => setNotice(null)}
              />
            </div>
          )}

          {/* Active View */}
          <div className="mt-6">
            {tab === "health" && (
              <HealthView
                aiSettings={aiSettings}
                onOpenSettings={() => setTab("settings")}
                onGoToDiskScanner={() => setTab("disk")}
                onNavigateTab={(target) => {
                  const validTabs: ActiveTab[] = [
                    "health",
                    "performance",
                    "rules",
                    "disk",
                    "diagnostics",
                    "security",
                    "snapshots",
                    "settings",
                  ];
                  if (validTabs.includes(target as ActiveTab)) {
                    setTab(target as ActiveTab);
                  }
                }}
              />
            )}

            {tab === "performance" && <PerformanceView />}

            {tab === "disk" && <DiskScannerView />}

            {tab === "rules" && (
              <div className="space-y-4">
                {/* Filter & Search Toolbar */}
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div
                    role="tablist"
                    aria-label="Filtrer par catégorie"
                    className="flex flex-wrap gap-1.5"
                  >
                    {CATEGORIES.map((cat) => {
                      const active = categoryFilter === cat.id;
                      return (
                        <button
                          key={cat.id}
                          type="button"
                          role="tab"
                          aria-selected={active}
                          onClick={() => setCategoryFilter(cat.id)}
                          className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                            active
                              ? "border-cobalt bg-cobalt-soft text-cobalt"
                              : "border-line bg-surface text-ink-muted hover:text-ink"
                          }`}
                        >
                          {cat.label}
                        </button>
                      );
                    })}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative flex-1 sm:w-52 sm:flex-none">
                      <Search
                        className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-ink-subtle"
                        aria-hidden="true"
                      />
                      <input
                        type="search"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder="Rechercher une règle..."
                        aria-label="Rechercher une règle"
                        className="w-full rounded-md border border-line-strong bg-surface py-1.5 pr-3 pl-8 text-xs text-ink placeholder:text-ink-subtle"
                      />
                    </div>

                    <select
                      aria-label="Filtrer par niveau de risque"
                      value={riskFilter}
                      onChange={(e) =>
                        setRiskFilter(e.target.value as RiskLevel | "all")
                      }
                      className="rounded-md border border-line-strong bg-surface px-2.5 py-1.5 text-xs text-ink"
                    >
                      {RISK_FILTERS.map((rf) => (
                        <option key={rf.id} value={rf.id}>
                          {rf.label}
                        </option>
                      ))}
                    </select>

                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={selectAllSafe}
                    >
                      Sélectionner les règles sûres
                    </Button>
                  </div>
                </div>

                {/* Unified Rules Table */}
                {filteredRules.length === 0 ? (
                  <EmptyState
                    icon={<SlidersHorizontal className="h-5 w-5" aria-hidden="true" />}
                    title="Aucune règle ne correspond à ces filtres"
                    description="Essayez de réinitialiser votre recherche ou de changer de catégorie pour afficher le catalogue complet."
                    action={
                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => {
                          setCategoryFilter("all");
                          setRiskFilter("all");
                          setSearchQuery("");
                        }}
                      >
                        Réinitialiser les filtres
                      </Button>
                    }
                  />
                ) : (
                  <Panel className="overflow-hidden">
                    {filteredRules.map((rule) => (
                      <RuleCard
                        key={rule.id}
                        rule={rule}
                        selected={selectedIds.includes(rule.id)}
                        onToggle={toggleRule}
                      />
                    ))}
                  </Panel>
                )}
              </div>
            )}

            {tab === "diagnostics" && (
              <DiagnosticsView
                aiSettings={aiSettings}
                onOpenSettings={() => setTab("settings")}
                onJumpToRule={(ruleId) => {
                  setSelectedIds((prev) =>
                    prev.includes(ruleId) ? prev : [...prev, ruleId]
                  );
                  setCategoryFilter("all");
                  setRiskFilter("all");
                  setSearchQuery("");
                  setTab("rules");
                  setNotice({
                    tone: "success",
                    message: `Règle « ${ruleId} » ajoutée à votre sélection. Cliquez sur Prévisualiser les changements pour vérifier avant d'appliquer.`,
                  });
                }}
              />
            )}

            {tab === "security" && <SecurityView aiSettings={aiSettings} />}

            {tab === "snapshots" && (
              <SnapshotsView
                snapshots={snapshots}
                busy={busy}
                onRollback={(id) => void handleRollback(id)}
                onGoToRules={() => setTab("rules")}
              />
            )}

            {tab === "settings" && (
              <SettingsView
                settings={aiSettings}
                onSave={(next) => {
                  setAiSettings(next);
                  saveAiSettings(next);
                }}
              />
            )}
          </div>
        </main>
      </div>

      {/* Signature Sticky Staging Dock — appears only when rules are staged */}
      {tab === "rules" && selectedIds.length > 0 && (
        <div className="animate-dock-rise fixed inset-x-0 bottom-0 z-40 border-t border-line-strong bg-surface/95 px-4 py-3 shadow-lg backdrop-blur-sm lg:left-60">
          <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <span className="font-semibold text-ink tabular-nums">
                {selectedIds.length} règle(s) sélectionnée(s)
              </span>
              {estimatedRamGain > 0 && (
                <Badge tone="safe" mono>
                  ~{estimatedRamGain} Mo estimés
                </Badge>
              )}
              <button
                type="button"
                onClick={() => setSelectedIds([])}
                className="inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                Effacer la sélection
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={exportProfileToml}
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Exporter en .toml
              </Button>
              <Button
                variant="primary"
                size="sm"
                onClick={() => void handleOpenDryRun()}
                disabled={busy}
              >
                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                Prévisualiser les changements
              </Button>
            </div>
          </div>
        </div>
      )}

      {diffItems && (
        <DryRunModal
          diffs={diffItems}
          applying={busy}
          onClose={() => setDiffItems(null)}
          onConfirm={() => void handleConfirmApply()}
        />
      )}
    </div>
  );
}
