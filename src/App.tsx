import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Cpu,
  Download,
  Eye,
  History,
  Laptop,
  RefreshCw,
  ShieldCheck,
  SlidersHorizontal,
  Stethoscope,
  Terminal,
} from "lucide-react";
import { DiagnosticsView } from "./components/DiagnosticsView";
import { DryRunModal } from "./components/DryRunModal";
import { RuleCard } from "./components/RuleCard";
import { SnapshotsView } from "./components/SnapshotsView";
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
  RuleCategory,
  RuleStatus,
  Snapshot,
  SystemInfo,
} from "./types/systrim";

type ActiveTab = "rules" | "diagnostics" | "snapshots";

const CATEGORIES: { id: RuleCategory | "all"; label: string }[] = [
  { id: "all", label: "Toutes" },
  { id: "telemetry", label: "Télémétrie" },
  { id: "bloatware", label: "Bloatware" },
  { id: "services", label: "Services" },
  { id: "performance", label: "Performance" },
  { id: "cleanup", label: "Nettoyage" },
];

export default function App() {
  const [tab, setTab] = useState<ActiveTab>("rules");
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [rules, setRules] = useState<RuleStatus[]>([]);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [categoryFilter, setCategoryFilter] = useState<RuleCategory | "all">(
    "all"
  );
  const [previewOs, setPreviewOs] = useState<"windows" | "linux">("windows");
  const [diffItems, setDiffItems] = useState<DiffItem[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);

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
      setBanner(`Erreur de lecture système : ${String(err)}`);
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
      setBanner(`Impossible de calculer le diff : ${String(err)}`);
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
        setBanner(
          `${report.applied_count} règle(s) appliquée(s), ${report.errors.length} erreur(s) : ${report.errors[0]}`
        );
      } else {
        setBanner(
          `${report.applied_count} règle(s) appliquée(s) avec succès. Snapshot sauvegardé.`
        );
      }
    } catch (err) {
      setBanner(`Échec d'application : ${String(err)}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (snapshotId: string) => {
    setBusy(true);
    try {
      const report = await rollbackSnapshot(snapshotId);
      await refreshAll();
      setBanner(
        report.errors.length > 0
          ? `Rollback partiel (${report.applied_count} restaurée(s)) : ${report.errors[0]}`
          : `Rollback terminé : ${report.applied_count} paramètre(s) restauré(s).`
      );
    } catch (err) {
      setBanner(`Erreur rollback : ${String(err)}`);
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
    if (categoryFilter === "all") return rules;
    return rules.filter((r) => r.category === categoryFilter);
  }, [rules, categoryFilter]);

  const estimatedRamGain = useMemo(() => {
    return rules
      .filter((r) => selectedIds.includes(r.id))
      .reduce((sum, r) => sum + r.estimated_ram_mb, 0);
  }, [rules, selectedIds]);

  const ramPercent = sysInfo
    ? Math.round((sysInfo.used_memory_mb / Math.max(1, sysInfo.total_memory_mb)) * 100)
    : 0;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top bar */}
      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Terminal className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-bold tracking-tight">SysTrim</h1>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-400">
                  v0.1.0
                </span>
                {!inTauri && (
                  <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[11px] font-medium text-sky-300">
                    Mode Preview Navigateur
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-400">
                Optimiseur déclaratif Windows & Linux • Dry-Run & Rollback
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {!inTauri && (
              <div className="flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-xs">
                <button
                  onClick={() => handleSwitchPreviewOs("windows")}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    previewOs === "windows"
                      ? "bg-slate-800 text-emerald-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Simuler Windows
                </button>
                <button
                  onClick={() => handleSwitchPreviewOs("linux")}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    previewOs === "linux"
                      ? "bg-slate-800 text-emerald-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Simuler Linux
                </button>
              </div>
            )}

            <button
              onClick={() => void refreshAll()}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              Rescanner
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-6 py-6">
        {/* Live system telemetry strip */}
        {sysInfo && (
          <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Laptop className="h-4 w-4 text-emerald-400" />
                Système détecté
              </div>
              <p className="mt-1.5 font-semibold text-slate-100">
                {sysInfo.os_name}
              </p>
              <p className="font-mono text-xs text-slate-500">
                {sysInfo.hostname} • {sysInfo.os_version}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-sky-400" />
                  Mémoire RAM
                </span>
                <span className="font-mono text-slate-300">{ramPercent}%</span>
              </div>
              <p className="mt-1.5 font-mono text-sm font-semibold text-slate-100">
                {(sysInfo.used_memory_mb / 1024).toFixed(1)} /{" "}
                {(sysInfo.total_memory_mb / 1024).toFixed(1)} Go
              </p>
              <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                <div
                  className="h-full rounded-full bg-sky-400 transition-all"
                  style={{ width: `${ramPercent}%` }}
                />
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <Cpu className="h-4 w-4 text-violet-400" />
                Processus actifs
              </div>
              <p className="mt-1.5 font-mono text-lg font-semibold text-slate-100">
                {sysInfo.process_count}
              </p>
              <p className="truncate text-xs text-slate-500">
                {sysInfo.cpu_cores} cœurs • {sysInfo.cpu_brand}
              </p>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <ShieldCheck className="h-4 w-4 text-amber-400" />
                Privilèges
              </div>
              <p className="mt-1.5 font-semibold text-slate-100">
                {sysInfo.is_elevated ? "Élevés (Admin / Root)" : "Standard (Lecture)"}
              </p>
              <p className="text-xs text-slate-500">
                {sysInfo.is_elevated
                  ? "Toutes les règles sont applicables"
                  : "Les règles système demanderont une élévation"}
              </p>
            </div>
          </section>
        )}

        {banner && (
          <div className="mt-4 flex items-center justify-between rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
            <span>{banner}</span>
            <button
              onClick={() => setBanner(null)}
              className="text-xs text-emerald-300 underline"
            >
              Fermer
            </button>
          </div>
        )}

        {/* Navigation tabs + actions */}
        <div className="mt-6 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2">
            <button
              onClick={() => setTab("rules")}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                tab === "rules"
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <SlidersHorizontal className="h-4 w-4" />
              Règles ({rules.length})
            </button>
            <button
              onClick={() => setTab("diagnostics")}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                tab === "diagnostics"
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <Stethoscope className="h-4 w-4 text-emerald-400" />
              Diagnostic Logs & IA
            </button>
            <button
              onClick={() => setTab("snapshots")}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition ${
                tab === "snapshots"
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <History className="h-4 w-4" />
              Snapshots & Rollback ({snapshots.length})
            </button>
          </div>

          {tab === "rules" && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={selectAllSafe}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Tout sélectionner (Sûr)
              </button>
              <button
                onClick={exportProfileToml}
                disabled={selectedIds.length === 0}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
              >
                <Download className="h-3.5 w-3.5" />
                Exporter .toml
              </button>
              <button
                onClick={() => void handleOpenDryRun()}
                disabled={selectedIds.length === 0 || busy}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Eye className="h-4 w-4" />
                Dry-Run ({selectedIds.length})
                {estimatedRamGain > 0 && ` • ~${estimatedRamGain} Mo`}
              </button>
            </div>
          )}
        </div>

        {/* Main tab content */}
        {tab === "rules" ? (
          <div className="mt-5">
            <div className="mb-4 flex flex-wrap gap-2">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat.id}
                  onClick={() => setCategoryFilter(cat.id)}
                  className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                    categoryFilter === cat.id
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                      : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>

            <div className="space-y-3">
              {filteredRules.map((rule) => (
                <RuleCard
                  key={rule.id}
                  rule={rule}
                  selected={selectedIds.includes(rule.id)}
                  onToggle={toggleRule}
                />
              ))}
            </div>
          </div>
        ) : tab === "diagnostics" ? (
          <div className="mt-5">
            <DiagnosticsView
              onJumpToRule={(ruleId) => {
                setSelectedIds((prev) =>
                  prev.includes(ruleId) ? prev : [...prev, ruleId]
                );
                setCategoryFilter("all");
                setTab("rules");
                setBanner(
                  `Règle « ${ruleId} » sélectionnée. Cliquez sur Dry-Run pour prévisualiser avant d'appliquer.`
                );
              }}
            />
          </div>
        ) : (
          <div className="mt-5">
            <SnapshotsView
              snapshots={snapshots}
              busy={busy}
              onRollback={(id) => void handleRollback(id)}
            />
          </div>
        )}
      </main>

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
