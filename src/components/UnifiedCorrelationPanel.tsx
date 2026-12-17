import { useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  HardDrive,
  HeartPulse,
  Info,
  Layers,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Stethoscope,
  Wrench,
} from "lucide-react";
import { useScanCache } from "../context/ScanCacheContext";
import { runUnifiedCorrelation } from "../lib/tauri";
import type { CorrelationModule, Severity } from "../types/systrim";
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

interface UnifiedCorrelationPanelProps {
  onNavigateTab: (tab: string) => void;
}

const MODULE_META: Record<
  CorrelationModule,
  { label: string; tone: BadgeTone; icon: typeof HeartPulse }
> = {
  health: { label: "Santé", tone: "safe", icon: HeartPulse },
  security: { label: "Sécurité & Pilotes", tone: "cobalt", icon: ShieldCheck },
  diagnostics: { label: "Logs", tone: "warn", icon: Stethoscope },
  disk: { label: "Disque", tone: "neutral", icon: HardDrive },
};

const SEVERITY_META: Record<
  Severity,
  { label: string; tone: BadgeTone; icon: typeof ShieldAlert }
> = {
  critical: { label: "Critique", tone: "danger", icon: ShieldAlert },
  warning: { label: "Attention", tone: "warn", icon: AlertTriangle },
  info: { label: "Optimisation", tone: "cobalt", icon: Info },
  noise: { label: "Bruit", tone: "neutral", icon: Info },
};

const TAB_LABELS: Record<string, string> = {
  security: "Sécurité & Pilotes",
  disk: "Scanner disque",
  health: "Bilan de santé",
  diagnostics: "Diagnostic IA",
  performance: "Performance & Démarrage",
};

export function UnifiedCorrelationPanel({
  onNavigateTab,
}: UnifiedCorrelationPanelProps) {
  const { correlationReport: report, applyUnifiedBundle } = useScanCache();
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleRun = async () => {
    setRunning(true);
    setError(null);
    try {
      const bundle = await runUnifiedCorrelation();
      applyUnifiedBundle(bundle);
    } catch (err) {
      setError(`Échec de la corrélation multi-modules : ${String(err)}`);
    } finally {
      setRunning(false);
    }
  };

  return (
    <Panel className="overflow-hidden border-cobalt/25">
      <div className="flex flex-col gap-4 border-b border-line bg-cobalt-soft/40 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-start gap-3">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-cobalt text-white">
            <Layers className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-semibold text-ink">
                Diagnostic unifié · Corrélation automatique des 4 modules
              </h2>
              <Badge tone="cobalt">4-en-1</Badge>
            </div>
            <p className="mt-0.5 max-w-[68ch] text-xs leading-relaxed text-ink-muted">
              Croise en parallèle vos capteurs thermiques, vos pilotes &amp;
              mises à jour, vos journaux d&apos;erreurs et vos caches disque
              pour détecter les pannes multi-causes.
            </p>
          </div>
        </div>

        <Button
          variant="primary"
          size="md"
          onClick={() => void handleRun()}
          disabled={running}
          className="shrink-0"
        >
          {running ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              Corrélation en cours...
            </>
          ) : (
            <>
              <Layers className="h-4 w-4" aria-hidden="true" />
              {report ? "Relancer la corrélation" : "Lancer le diagnostic unifié"}
            </>
          )}
        </Button>
      </div>

      {error && (
        <div className="p-4">
          <ToastBanner
            tone="error"
            message={error}
            onDismiss={() => setError(null)}
          />
        </div>
      )}

      {running && !report && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 text-xs text-ink-muted">
          <span className="flex items-center gap-2">
            <Loader2
              className="h-3.5 w-3.5 animate-spin text-cobalt"
              aria-hidden="true"
            />
            Exécution parallèle des 4 sondes (Santé, Sécurité, Journaux 30 j,
            Disque)...
          </span>
          <div className="flex flex-wrap gap-1.5">
            {(["health", "security", "diagnostics", "disk"] as CorrelationModule[]).map(
              (m) => (
                <Badge key={m} tone={MODULE_META[m].tone}>
                  {MODULE_META[m].label}
                </Badge>
              )
            )}
          </div>
        </div>
      )}

      {report && (
        <div className="divide-y divide-line">
          {/* Top unified score & 4-module KPI strip */}
          <div className="grid gap-4 px-5 py-4 lg:grid-cols-12 lg:items-center">
            <div className="flex items-center gap-4 lg:col-span-6">
              <div
                className={`flex h-14 w-14 shrink-0 flex-col items-center justify-center rounded-xl border font-mono ${
                  report.unified_score >= 80
                    ? "border-safe/30 bg-safe-soft text-safe"
                    : report.unified_score >= 60
                      ? "border-warn/30 bg-warn-soft text-warn"
                      : "border-danger/30 bg-danger-soft text-danger"
                }`}
              >
                <span className="text-lg leading-none font-bold tabular-nums">
                  {report.unified_score}
                </span>
                <span className="text-[10px] opacity-80">/100</span>
              </div>
              <div>
                <p className="text-xs font-medium text-ink-subtle">
                  Verdict croisé ·{" "}
                  {new Date(report.generated_at).toLocaleTimeString("fr-FR", {
                    hour: "2-digit",
                    minute: "2-digit",
                  })}
                </p>
                <p className="mt-0.5 text-sm font-medium text-ink">
                  {report.overall_verdict}
                </p>
                <p className="mt-1 flex items-center gap-1 text-[11px] text-safe">
                  <CheckCircle2 className="h-3 w-3 shrink-0" aria-hidden="true" />
                  Les 4 onglets (Santé, Sécurité, Diagnostic IA, Disque) sont
                  pré-remplis automatiquement.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:col-span-6">
              <div className="rounded-md border border-line bg-chassis/60 px-3 py-2">
                <p className="text-[11px] text-ink-subtle">Santé</p>
                <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                  {report.modules_summary.health_score}/100
                </p>
              </div>
              <div className="rounded-md border border-line bg-chassis/60 px-3 py-2">
                <p className="text-[11px] text-ink-subtle">Sécurité</p>
                <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                  {report.modules_summary.security_score}/100
                </p>
              </div>
              <div className="rounded-md border border-line bg-chassis/60 px-3 py-2">
                <p className="text-[11px] text-ink-subtle">Logs critiques</p>
                <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                  {report.modules_summary.critical_log_clusters}
                </p>
              </div>
              <div className="rounded-md border border-line bg-chassis/60 px-3 py-2">
                <p className="text-[11px] text-ink-subtle">Caches disque</p>
                <p className="font-mono text-sm font-semibold text-ink tabular-nums">
                  {report.modules_summary.reclaimable_mb} Mo
                </p>
              </div>
            </div>
          </div>

          {/* Correlated incidents list */}
          {report.incidents.length === 0 ? (
            <div className="flex items-center gap-3 px-5 py-4 text-sm text-safe">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                Aucun incident multi-causes détecté entre vos 4 modules.
              </span>
            </div>
          ) : (
            <div className="divide-y divide-line">
              {report.incidents.map((incident) => {
                const sev =
                  SEVERITY_META[incident.severity] ?? SEVERITY_META.info;
                const SevIcon = sev.icon;
                return (
                  <div key={incident.id} className="px-5 py-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="text-sm font-semibold text-ink">
                          {incident.title}
                        </h3>
                        <Badge tone={sev.tone}>
                          <SevIcon className="h-3 w-3" aria-hidden="true" />
                          {sev.label}
                        </Badge>
                      </div>

                      <Button
                        variant="secondary"
                        size="sm"
                        onClick={() => onNavigateTab(incident.target_tab)}
                      >
                        Ouvrir {TAB_LABELS[incident.target_tab] ?? "le module"}
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </Button>
                    </div>

                    <p className="mt-1.5 max-w-[76ch] text-xs leading-relaxed text-ink-muted">
                      {incident.root_cause}
                    </p>

                    {/* Cross-module evidence pills */}
                    <div className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                      {incident.signals.map((sig, idx) => {
                        const mod = MODULE_META[sig.module];
                        const ModIcon = mod.icon;
                        return (
                          <div
                            key={idx}
                            className="rounded-md border border-line bg-chassis/70 px-3 py-2"
                          >
                            <div className="flex items-center gap-1.5">
                              <ModIcon
                                className="h-3.5 w-3.5 text-cobalt"
                                aria-hidden="true"
                              />
                              <span className="text-[11px] font-semibold text-ink">
                                {mod.label}
                              </span>
                            </div>
                            <p className="mt-1 text-[11px] text-ink-subtle">
                              {sig.label}
                            </p>
                            <p className="mt-0.5 font-mono text-xs font-medium text-ink">
                              {sig.value}
                            </p>
                          </div>
                        );
                      })}
                    </div>

                    {/* Action plan */}
                    {incident.recommended_actions.length > 0 && (
                      <div className="mt-3 rounded-md border border-cobalt/20 bg-cobalt-soft/35 px-3.5 py-2.5">
                        <p className="flex items-center gap-1.5 text-xs font-semibold text-cobalt">
                          <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
                          Plan d&apos;action unifié
                        </p>
                        <ol className="mt-1.5 list-decimal space-y-1 pl-4 text-xs text-ink">
                          {incident.recommended_actions.map((act, idx) => (
                            <li key={idx}>{act}</li>
                          ))}
                        </ol>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}
