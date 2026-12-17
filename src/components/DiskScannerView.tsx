import { useMemo, useState } from "react";
import {
  CheckCircle2,
  FolderOpen,
  HardDrive,
  Search,
  Trash2,
} from "lucide-react";
import { useScanCache } from "../context/ScanCacheContext";
import { cleanDiskTarget, scanDisk } from "../lib/tauri";
import type { DiskCategory } from "../types/systrim";
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} Go`;
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} Mo`;
  }
  if (bytes >= 1024) {
    return `${Math.round(bytes / 1024)} Ko`;
  }
  return `${bytes} o`;
}

const CATEGORY_META: Record<
  DiskCategory,
  { label: string; tone: BadgeTone }
> = {
  system_cache: { label: "Cache système", tone: "neutral" },
  gpu_shader: { label: "Shaders GPU", tone: "cobalt" },
  dev_cache: { label: "Cache dev", tone: "safe" },
  stale_project: { label: "Projet inactif", tone: "warn" },
};

export function DiskScannerView() {
  const [includeDev, setIncludeDev] = useState(true);
  const { diskReport: report, setDiskReport: setReport } = useScanCache();
  const [categoryFilter, setCategoryFilter] = useState<DiskCategory | "all">(
    "all"
  );
  const [scanning, setScanning] = useState(false);
  const [cleaningPath, setCleaningPath] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    message: string;
    tone: "success" | "error";
  } | null>(null);

  const handleScan = async () => {
    setScanning(true);
    setNotice(null);
    try {
      const res = await scanDisk(includeDev);
      setReport(res);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Erreur lors du scan disque : ${String(err)}`,
      });
    } finally {
      setScanning(false);
    }
  };

  const handleClean = async (path: string, name: string) => {
    setCleaningPath(path);
    setNotice(null);
    try {
      const result = await cleanDiskTarget(path);
      const freedStr = formatBytes(result.freed_bytes);
      const warnSuffix =
        result.warnings.length > 0
          ? ` (${result.warnings.length} fichier(s) verrouillé(s) ignoré(s))`
          : "";
      setNotice({
        tone: "success",
        message: `${name} nettoyé : ${freedStr} libérés${warnSuffix}.`,
      });
      // Retire ou met à jour la liste immédiatement
      setReport((prev) => {
        if (!prev) return prev;
        const remaining = prev.targets.filter((t) => t.path !== path);
        return {
          ...prev,
          targets: remaining,
          total_reclaimable_bytes: remaining.reduce(
            (s, t) => s + t.size_bytes,
            0
          ),
        };
      });
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setCleaningPath(null);
    }
  };

  const filteredTargets = useMemo(() => {
    if (!report) return [];
    if (categoryFilter === "all") return report.targets;
    return report.targets.filter((t) => t.category === categoryFilter);
  }, [report, categoryFilter]);

  return (
    <div className="space-y-6">
      <Panel className="p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Scanner de caches et dossiers volumineux
            </h2>
            <p className="mt-1 max-w-[66ch] text-sm leading-relaxed text-ink-muted">
              Parcourt en parallèle (multi-thread Rust) vos caches système,
              shaders GPU, caches de paquets et anciens dossiers de build
              régénérables.
            </p>
            <label className="mt-3 inline-flex cursor-pointer items-center gap-2 text-xs text-ink">
              <input
                type="checkbox"
                checked={includeDev}
                onChange={(e) => setIncludeDev(e.target.checked)}
                className="h-4 w-4 rounded border-line-strong accent-cobalt"
              />
              Inclure les dossiers{" "}
              <code className="font-mono text-[11px]">node_modules</code> et{" "}
              <code className="font-mono text-[11px]">target</code> (Rust)
              inactifs ou volumineux
            </label>
          </div>

          <Button
            variant="primary"
            size="md"
            onClick={() => void handleScan()}
            disabled={scanning}
          >
            <Search className="h-4 w-4" aria-hidden="true" />
            {scanning ? "Scan en cours..." : "Scanner le disque"}
          </Button>
        </div>
      </Panel>

      {notice && (
        <ToastBanner
          tone={notice.tone}
          message={notice.message}
          onDismiss={() => setNotice(null)}
        />
      )}

      {!report && !scanning && (
        <EmptyState
          icon={<HardDrive className="h-5 w-5" aria-hidden="true" />}
          title="Aucun scan disque lancé"
          description="Identifiez en quelques secondes les gigaoctets récupérables sans risque dans vos fichiers temporaires, caches shaders NVIDIA/DirectX/Mesa et dossiers dev oubliés."
          action={
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleScan()}
            >
              Lancer le scan rapide
            </Button>
          }
        />
      )}

      {report && (
        <>
          <Panel className="grid divide-y divide-line sm:grid-cols-3 sm:divide-x sm:divide-y-0">
            <div className="p-4">
              <p className="text-xs text-ink-muted">Espace récupérable</p>
              <p className="mt-1 font-mono text-2xl font-bold text-cobalt tabular-nums">
                {formatBytes(report.total_reclaimable_bytes)}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Caches et dossiers régénérables
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-ink-muted">Emplacements détectés</p>
              <p className="mt-1 font-mono text-2xl font-bold text-ink tabular-nums">
                {report.targets.length}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Vérifiés par liste blanche de sécurité
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-ink-muted">Durée du scan Rust</p>
              <p className="mt-1 font-mono text-2xl font-bold text-safe tabular-nums">
                {report.scan_duration_ms} ms
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Parcours parallèle multi-thread
              </p>
            </div>
          </Panel>

          <div
            role="tablist"
            aria-label="Filtrer par type de cache"
            className="flex flex-wrap gap-1.5"
          >
            {(
              [
                ["all", "Tout"],
                ["system_cache", "Caches système"],
                ["gpu_shader", "Shaders GPU"],
                ["dev_cache", "Caches dev"],
                ["stale_project", "Projets inactifs"],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={categoryFilter === id}
                onClick={() => setCategoryFilter(id)}
                className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                  categoryFilter === id
                    ? "border-cobalt bg-cobalt-soft text-cobalt"
                    : "border-line bg-surface text-ink-muted hover:text-ink"
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {filteredTargets.length === 0 ? (
            <Panel className="flex items-center gap-2.5 p-5 text-sm text-safe">
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              <span>Aucun fichier à nettoyer dans cette catégorie.</span>
            </Panel>
          ) : (
            <Panel className="divide-y divide-line overflow-hidden">
              {filteredTargets.map((target) => {
                const cat = CATEGORY_META[target.category];
                return (
                  <div
                    key={target.id}
                    className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-ink">
                          {target.name}
                        </span>
                        <Badge tone={cat.tone}>{cat.label}</Badge>
                      </div>
                      <p className="mt-1 max-w-[68ch] text-xs text-ink-muted">
                        {target.description}
                      </p>
                      <p className="mt-1 flex items-center gap-1.5 truncate font-mono text-[11px] text-ink-subtle">
                        <FolderOpen
                          className="h-3 w-3 shrink-0"
                          aria-hidden="true"
                        />
                        {target.path}
                      </p>
                    </div>

                    <div className="flex shrink-0 items-center gap-3">
                      <div className="text-right">
                        <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                          {formatBytes(target.size_bytes)}
                        </p>
                        <p className="font-mono text-[11px] text-ink-subtle tabular-nums">
                          {target.file_count.toLocaleString("fr-FR")} fichiers
                        </p>
                      </div>
                      <Button
                        variant="danger"
                        size="sm"
                        disabled={!target.safe_to_clean || cleaningPath !== null}
                        onClick={() => void handleClean(target.path, target.name)}
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        {cleaningPath === target.path
                          ? "Nettoyage..."
                          : "Nettoyer"}
                      </Button>
                    </div>
                  </div>
                );
              })}
            </Panel>
          )}
        </>
      )}
    </div>
  );
}
