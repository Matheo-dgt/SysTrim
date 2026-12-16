import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Clock,
  EyeOff,
  Flame,
  PowerOff,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Timer,
  Undo2,
  X,
  Zap,
} from "lucide-react";
import {
  getBootProfile,
  manageBootEntry,
  scanVampireProcesses,
  terminateVampireProcess,
} from "../lib/tauri";
import type {
  BootAction,
  BootEntry,
  BootImpact,
  BootProfileReport,
  VampireProcess,
  VampireReport,
} from "../types/systrim";
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

type PerfSubTab = "boot" | "vampires";

const EXCLUSIONS_KEY = "systrim.vampire.exclusions.v1";

function loadExclusions(): string[] {
  try {
    const raw = window.localStorage.getItem(EXCLUSIONS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === "string")
      : [];
  } catch {
    return [];
  }
}

function saveExclusions(list: string[]): void {
  try {
    window.localStorage.setItem(EXCLUSIONS_KEY, JSON.stringify(list));
  } catch {
    // Ignore storage errors
  }
}

const IMPACT_META: Record<BootImpact, { label: string; tone: BadgeTone }> = {
  high: { label: "Impact élevé", tone: "danger" },
  medium: { label: "Impact modéré", tone: "warn" },
  low: { label: "Impact faible", tone: "neutral" },
};

export function PerformanceView() {
  const [subTab, setSubTab] = useState<PerfSubTab>("boot");

  // Boot Profiler state
  const [bootReport, setBootReport] = useState<BootProfileReport | null>(null);
  const [bootLoading, setBootLoading] = useState(false);
  const [bootBusyId, setBootBusyId] = useState<string | null>(null);

  // Vampire Hunter state
  const [vampireReport, setVampireReport] = useState<VampireReport | null>(
    null
  );
  const [vampireLoading, setVampireLoading] = useState(false);
  const [killingPid, setKillingPid] = useState<number | null>(null);
  const [exclusions, setExclusions] = useState<string[]>(() =>
    loadExclusions()
  );

  // Shared banner
  const [notice, setNotice] = useState<{
    tone: "success" | "error";
    message: string;
  } | null>(null);

  const loadBoot = useCallback(async () => {
    setBootLoading(true);
    try {
      const res = await getBootProfile();
      setBootReport(res);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Impossible d'analyser le démarrage : ${String(err)}`,
      });
    } finally {
      setBootLoading(false);
    }
  }, []);

  const loadVampires = useCallback(async () => {
    setVampireLoading(true);
    try {
      const res = await scanVampireProcesses();
      setVampireReport(res);
    } catch (err) {
      setNotice({
        tone: "error",
        message: `Impossible d'analyser les processus en arrière-plan : ${String(err)}`,
      });
    } finally {
      setVampireLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadBoot();
    void loadVampires();
  }, [loadBoot, loadVampires]);

  const handleBootAction = async (entry: BootEntry, action: BootAction) => {
    setBootBusyId(entry.id);
    setNotice(null);
    try {
      const res = await manageBootEntry(
        entry.id,
        entry.name,
        entry.command,
        entry.location,
        action
      );
      setNotice({ tone: "success", message: res.message });
      await loadBoot();
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setBootBusyId(null);
    }
  };

  const handleKillVampire = async (proc: VampireProcess) => {
    setKillingPid(proc.pid);
    setNotice(null);
    try {
      const res = await terminateVampireProcess(proc.pid, proc.name);
      setNotice({ tone: "success", message: res.message });
      await loadVampires();
    } catch (err) {
      setNotice({ tone: "error", message: String(err) });
    } finally {
      setKillingPid(null);
    }
  };

  const handleExcludeVampire = (name: string) => {
    const key = name.toLowerCase();
    if (exclusions.includes(key)) return;
    const next = [...exclusions, key];
    setExclusions(next);
    saveExclusions(next);
    setNotice({
      tone: "success",
      message: `« ${name} » a été ajouté à la liste d'exclusions et ne sera plus signalé.`,
    });
  };

  const handleRemoveExclusion = (key: string) => {
    const next = exclusions.filter((x) => x !== key);
    setExclusions(next);
    saveExclusions(next);
  };

  const visibleVampires = useMemo(() => {
    if (!vampireReport) return [];
    return vampireReport.processes.filter(
      (p) => !exclusions.includes(p.name.toLowerCase())
    );
  }, [vampireReport, exclusions]);

  const visibleVampireRamMb = useMemo(() => {
    return Math.round(
      visibleVampires.reduce((acc, p) => acc + p.memory_mb, 0)
    );
  }, [visibleVampires]);

  const bootRollbackCount = useMemo(
    () => bootReport?.entries.filter((e) => e.can_rollback).length ?? 0,
    [bootReport]
  );

  return (
    <div className="space-y-6">
      {/* Segmented sub-tab header */}
      <Panel className="p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div
            role="tablist"
            aria-label="Outils de performance"
            className="inline-flex rounded-lg border border-line bg-chassis p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={subTab === "boot"}
              onClick={() => setSubTab("boot")}
              className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-xs font-semibold transition-colors ${
                subTab === "boot"
                  ? "bg-surface text-ink shadow-2xs"
                  : "text-ink-muted hover:text-ink"
              }`}
            >
              <Timer className="h-3.5 w-3.5 text-cobalt" aria-hidden="true" />
              Analyseur de démarrage
              {bootReport && (
                <Badge tone="neutral" mono>
                  {bootReport.entries.length}
                </Badge>
              )}
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={subTab === "vampires"}
              onClick={() => setSubTab("vampires")}
              className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 text-xs font-semibold transition-colors ${
                subTab === "vampires"
                  ? "bg-surface text-ink shadow-2xs"
                  : "text-ink-muted hover:text-ink"
              }`}
            >
              <Flame className="h-3.5 w-3.5 text-warn" aria-hidden="true" />
              Processus vampires
              <Badge tone={visibleVampires.length > 0 ? "warn" : "safe"} mono>
                {visibleVampires.length}
              </Badge>
            </button>
          </div>

          <Button
            variant="secondary"
            size="sm"
            onClick={() =>
              void (subTab === "boot" ? loadBoot() : loadVampires())
            }
            disabled={subTab === "boot" ? bootLoading : vampireLoading}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${
                (subTab === "boot" ? bootLoading : vampireLoading)
                  ? "animate-spin"
                  : ""
              }`}
              aria-hidden="true"
            />
            Actualiser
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

      {/* SUBTAB 1: BOOT PROFILER */}
      {subTab === "boot" && (
        <div className="space-y-5">
          {bootReport && (
            <Panel className="grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
              <div className="p-4">
                <p className="text-xs text-ink-muted">
                  Temps de démarrage total
                </p>
                <p className="mt-1 font-mono text-xl font-semibold text-ink tabular-nums">
                  {bootReport.total_boot_seconds !== null
                    ? `${bootReport.total_boot_seconds.toFixed(1)} s`
                    : "Non mesuré"}
                </p>
                <p className="mt-0.5 truncate text-[11px] text-ink-subtle">
                  {bootReport.measurement_source}
                </p>
              </div>

              <div className="p-4">
                <p className="text-xs text-ink-muted">Phase OS principale</p>
                <p className="mt-1 font-mono text-xl font-semibold text-cobalt tabular-nums">
                  {bootReport.os_seconds !== null
                    ? `${bootReport.os_seconds.toFixed(1)} s`
                    : "—"}
                </p>
                <p className="mt-0.5 text-[11px] text-ink-subtle">
                  Chargement noyau &amp; services
                </p>
              </div>

              <div className="p-4">
                <p className="text-xs text-ink-muted">
                  Post-démarrage / Firmware
                </p>
                <p className="mt-1 font-mono text-xl font-semibold text-ink tabular-nums">
                  {bootReport.firmware_seconds !== null
                    ? `${bootReport.firmware_seconds.toFixed(1)} s`
                    : "—"}
                </p>
                <p className="mt-0.5 text-[11px] text-ink-subtle">
                  Initialisation session &amp; applis
                </p>
              </div>

              <div className="p-4">
                <p className="text-xs text-ink-muted">Modifications réversibles</p>
                <p className="mt-1 font-mono text-xl font-semibold text-safe tabular-nums">
                  {bootRollbackCount}
                </p>
                <p className="mt-0.5 text-[11px] text-ink-subtle">
                  Restaurables en 1 clic
                </p>
              </div>
            </Panel>
          )}

          {bootReport && bootReport.entries.length === 0 ? (
            <EmptyState
              icon={<Zap className="h-5 w-5" aria-hidden="true" />}
              title="Démarrage déjà très propre"
              description="Aucun programme utilisateur lourd détecté au démarrage."
            />
          ) : (
            <Panel className="divide-y divide-line overflow-hidden">
              {(bootReport?.entries ?? []).map((entry) => {
                const imp = IMPACT_META[entry.impact];
                const isBusy = bootBusyId === entry.id;
                return (
                  <div
                    key={entry.id}
                    className={`px-5 py-4 ${
                      !entry.enabled ? "bg-chassis/45" : "bg-surface"
                    }`}
                  >
                    <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold text-ink">
                            {entry.name}
                          </h3>
                          <Badge tone={imp.tone}>{imp.label}</Badge>
                          <Badge tone="neutral" mono>
                            {entry.location}
                          </Badge>
                          {entry.estimated_ms !== null && (
                            <Badge tone="neutral" mono>
                              ~{(entry.estimated_ms / 1000).toFixed(1)} s
                            </Badge>
                          )}
                          {entry.deferred && (
                            <Badge tone="cobalt">
                              <Clock className="h-3 w-3" aria-hidden="true" />
                              Différé +90 s
                            </Badge>
                          )}
                          {!entry.enabled && !entry.deferred && (
                            <Badge tone="safe">
                              <ShieldCheck
                                className="h-3 w-3"
                                aria-hidden="true"
                              />
                              Désactivé · Rollback prêt
                            </Badge>
                          )}
                        </div>

                        <p className="mt-1 text-xs text-ink-muted">
                          {entry.description}
                        </p>
                        <p className="mt-1.5 truncate font-mono text-[11px] text-ink-subtle">
                          {entry.command}
                        </p>
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        {entry.can_rollback ? (
                          <Button
                            variant="secondary"
                            size="sm"
                            disabled={isBusy}
                            onClick={() =>
                              void handleBootAction(entry, "restore")
                            }
                          >
                            <RotateCcw
                              className="h-3.5 w-3.5"
                              aria-hidden="true"
                            />
                            {isBusy ? "Restauration..." : "Restaurer"}
                          </Button>
                        ) : (
                          <>
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={isBusy}
                              onClick={() =>
                                void handleBootAction(entry, "defer")
                              }
                            >
                              <Clock
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              Différer (+90 s)
                            </Button>
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={isBusy}
                              onClick={() =>
                                void handleBootAction(entry, "disable")
                              }
                            >
                              <PowerOff
                                className="h-3.5 w-3.5 text-danger"
                                aria-hidden="true"
                              />
                              Désactiver
                            </Button>
                          </>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </Panel>
          )}
        </div>
      )}

      {/* SUBTAB 2: VAMPIRE PROCESS HUNTER */}
      {subTab === "vampires" && (
        <div className="space-y-5">
          <Panel className="grid divide-y divide-line sm:grid-cols-3 sm:divide-y-0 sm:divide-x">
            <div className="p-4">
              <p className="text-xs text-ink-muted">
                RAM occupée en arrière-plan
              </p>
              <p className="mt-1 font-mono text-xl font-semibold text-warn tabular-nums">
                {visibleVampireRamMb >= 1024
                  ? `${(visibleVampireRamMb / 1024).toFixed(2)} Go`
                  : `${visibleVampireRamMb} Mo`}
              </p>
              <p className="mt-0.5 text-[11px] text-ink-subtle">
                Processus sans fenêtre active visible
              </p>
            </div>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Processus détectés</p>
              <p className="mt-1 font-mono text-xl font-semibold text-ink tabular-nums">
                {visibleVampires.length}
              </p>
              <p className="mt-0.5 text-[11px] text-ink-subtle">
                Processus système critiques protégés
              </p>
            </div>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Exclusions enregistrées</p>
              <p className="mt-1 font-mono text-xl font-semibold text-cobalt tabular-nums">
                {exclusions.length}
              </p>
              <p className="mt-0.5 text-[11px] text-ink-subtle">
                Ignorés lors des prochains scans
              </p>
            </div>
          </Panel>

          {exclusions.length > 0 && (
            <Panel className="flex flex-wrap items-center gap-2 px-4 py-3">
              <span className="text-xs font-medium text-ink-muted">
                Exclus :
              </span>
              {exclusions.map((name) => (
                <span
                  key={name}
                  className="inline-flex items-center gap-1 rounded-full border border-line bg-chassis px-2.5 py-0.5 font-mono text-[11px] text-ink"
                >
                  {name}
                  <button
                    type="button"
                    onClick={() => handleRemoveExclusion(name)}
                    aria-label={`Retirer ${name} des exclusions`}
                    className="text-ink-subtle hover:text-ink"
                  >
                    <X className="h-3 w-3" aria-hidden="true" />
                  </button>
                </span>
              ))}
              <button
                type="button"
                onClick={() => {
                  setExclusions([]);
                  saveExclusions([]);
                }}
                className="ml-auto inline-flex items-center gap-1 text-xs text-ink-muted hover:text-ink"
              >
                <Undo2 className="h-3 w-3" aria-hidden="true" />
                Tout réafficher
              </button>
            </Panel>
          )}

          {visibleVampires.length === 0 ? (
            <EmptyState
              icon={<ShieldCheck className="h-5 w-5" aria-hidden="true" />}
              title="Aucun processus vampire actif"
              description="Aucune application lourde sans fenêtre visible ne consomme votre RAM ou CPU en arrière-plan."
            />
          ) : (
            <Panel className="divide-y divide-line overflow-hidden">
              {visibleVampires.map((proc) => {
                const imp = IMPACT_META[proc.impact];
                const isKilling = killingPid === proc.pid;
                return (
                  <div
                    key={`${proc.name}-${proc.pid}`}
                    className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="font-mono text-sm font-semibold text-ink">
                          {proc.name}
                        </h3>
                        <Badge tone={imp.tone}>{imp.label}</Badge>
                        <Badge tone="neutral" mono>
                          PID {proc.pid}
                        </Badge>
                      </div>
                      <p className="mt-1 text-xs text-ink-muted">
                        {proc.reason}
                      </p>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-3">
                      <div className="flex items-center gap-3 font-mono text-xs tabular-nums">
                        <span className="rounded bg-chassis px-2 py-1 font-semibold text-ink">
                          {proc.memory_mb.toFixed(0)} Mo
                        </span>
                        <span className="text-ink-muted">
                          CPU {proc.cpu_percent.toFixed(1)} %
                        </span>
                      </div>

                      <div className="flex items-center gap-2">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => handleExcludeVampire(proc.name)}
                        >
                          <EyeOff
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          Exclure
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={isKilling}
                          onClick={() => void handleKillVampire(proc)}
                        >
                          <PowerOff
                            className="h-3.5 w-3.5 text-danger"
                            aria-hidden="true"
                          />
                          {isKilling ? "Arrêt..." : "Arrêter"}
                        </Button>
                      </div>
                    </div>
                  </div>
                );
              })}
            </Panel>
          )}
        </div>
      )}
    </div>
  );
}
