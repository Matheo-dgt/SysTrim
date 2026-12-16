import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Info,
  Loader2,
  Play,
  ShieldAlert,
  X,
} from "lucide-react";
import { installDriverUpdate, updateDriver } from "../lib/tauri";
import type { DriverInfo, DriverUpdateResult } from "../types/systrim";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";

interface DriverUpdateModalProps {
  oldDrivers: DriverInfo[];
  onClose: () => void;
}

type ItemState =
  | { phase: "pending" }
  | { phase: "searching" }
  | { phase: "downloading" }
  | { phase: "done"; result: DriverUpdateResult };

export function DriverUpdateModal({
  oldDrivers,
  onClose,
}: DriverUpdateModalProps) {
  const [states, setStates] = useState<Record<string, ItemState>>(() =>
    Object.fromEntries(
      oldDrivers.map((d) => [d.device_name, { phase: "pending" } as ItemState])
    )
  );
  const [running, setRunning] = useState(false);
  const [finished, setFinished] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !running) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [running, onClose]);

  const handleStartAll = async () => {
    setRunning(true);
    setFinished(false);

    for (const drv of oldDrivers) {
      setStates((prev) => ({
        ...prev,
        [drv.device_name]: { phase: "searching" },
      }));

      // Passe visuellement à l'étape téléchargement si la requête Windows Update dépasse 1,5 s
      const downloadHintTimer = window.setTimeout(() => {
        setStates((prev) => {
          const cur = prev[drv.device_name];
          if (cur && cur.phase === "searching") {
            return { ...prev, [drv.device_name]: { phase: "downloading" } };
          }
          return prev;
        });
      }, 1500);

      try {
        const res = await installDriverUpdate(drv.device_name);
        window.clearTimeout(downloadHintTimer);
        setStates((prev) => ({
          ...prev,
          [drv.device_name]: { phase: "done", result: res },
        }));
      } catch (err) {
        window.clearTimeout(downloadHintTimer);
        setStates((prev) => ({
          ...prev,
          [drv.device_name]: {
            phase: "done",
            result: {
              device_name: drv.device_name,
              status: "error",
              message: String(err),
            },
          },
        }));
      }
    }

    setRunning(false);
    setFinished(true);
  };

  const completedCount = Object.values(states).filter(
    (s) => s.phase === "done"
  ).length;
  const progressPercent = Math.round(
    (completedCount / Math.max(1, oldDrivers.length)) * 100
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="driver-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink/45 p-4 backdrop-blur-[2px]"
      onClick={(e) => {
        if (e.target === e.currentTarget && !running) onClose();
      }}
    >
      <div className="flex max-h-[86vh] w-full max-w-2xl flex-col overflow-hidden rounded-[12px] border border-line-strong bg-surface shadow-xl">
        <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div>
            <h2
              id="driver-modal-title"
              className="text-base font-semibold text-ink"
            >
              Mise à jour des pilotes anciens ({oldDrivers.length})
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-ink-muted">
              Recherche et télécharge les pilotes officiels signés disponibles
              sur Windows Update pour chaque périphérique listé ci-dessous.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={running}
            aria-label="Fermer la fenêtre de mise à jour des pilotes"
            className="rounded-md p-1.5 text-ink-muted hover:bg-recessed hover:text-ink disabled:opacity-40"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Progress strip */}
        <div className="border-b border-line bg-chassis/50 px-6 py-3">
          <div className="flex items-center justify-between text-xs text-ink-muted tabular-nums">
            <span>
              {running
                ? "Recherche et téléchargement en cours..."
                : finished
                  ? "Traitement terminé"
                  : "Prêt à vérifier les pilotes anciens"}
            </span>
            <span className="font-mono font-semibold text-ink">
              {completedCount} / {oldDrivers.length} ({progressPercent} %)
            </span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-recessed">
            <div
              className="h-full rounded-full bg-cobalt transition-all"
              style={{ width: `${progressPercent}%` }}
            />
          </div>
        </div>

        {/* Drivers list with live spinners */}
        <div className="flex-1 divide-y divide-line overflow-y-auto">
          {oldDrivers.map((drv) => {
            const st = states[drv.device_name] ?? { phase: "pending" };
            return (
              <div
                key={drv.device_name}
                className="flex items-start justify-between gap-4 px-6 py-3.5"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-ink">
                      {drv.device_name}
                    </span>
                    {drv.age_months !== null && (
                      <Badge tone="warn" mono>
                        {drv.age_months} mois
                      </Badge>
                    )}
                  </div>
                  <p className="mt-0.5 font-mono text-xs text-ink-subtle">
                    {drv.provider} — v{drv.version}
                  </p>
                  {st.phase === "searching" && (
                    <p className="mt-1.5 text-xs font-medium text-ink-muted">
                      Étape 1/2 : Recherche sur Windows Update...
                    </p>
                  )}
                  {st.phase === "downloading" && (
                    <p className="mt-1.5 text-xs font-medium text-cobalt">
                      Étape 2/2 : Téléchargement et installation du pilote...
                    </p>
                  )}
                  {st.phase === "done" && (
                    <p className="mt-1.5 text-xs text-ink-muted">
                      {st.result.message}
                    </p>
                  )}
                </div>

                <div className="shrink-0 pt-0.5">
                  {st.phase === "pending" && (
                    <Badge tone="neutral">En attente</Badge>
                  )}
                  {st.phase === "searching" && (
                    <Badge tone="neutral">
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin"
                        aria-hidden="true"
                      />
                      Recherche...
                    </Badge>
                  )}
                  {st.phase === "downloading" && (
                    <Badge tone="cobalt">
                      <Loader2
                        className="h-3.5 w-3.5 animate-spin"
                        aria-hidden="true"
                      />
                      Téléchargement...
                    </Badge>
                  )}
                  {st.phase === "done" && st.result.status === "updated" && (
                    <Badge tone="safe">
                      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                      Mis à jour
                    </Badge>
                  )}
                  {st.phase === "done" && st.result.status === "up_to_date" && (
                    <Badge tone="neutral">
                      <Info className="h-3.5 w-3.5" aria-hidden="true" />
                      À jour (WU)
                    </Badge>
                  )}
                  {st.phase === "done" &&
                    st.result.status === "needs_admin" && (
                      <Badge tone="warn">
                        <AlertTriangle
                          className="h-3.5 w-3.5"
                          aria-hidden="true"
                        />
                        Admin requis
                      </Badge>
                    )}
                  {st.phase === "done" && st.result.status === "error" && (
                    <Badge tone="danger">
                      <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                      Erreur
                    </Badge>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-chassis/60 px-6 py-3.5">
          <Button
            variant="ghost"
            size="sm"
            disabled={running}
            onClick={() => void updateDriver("Tous les pilotes")}
          >
            <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
            Ouvrir Windows Update
          </Button>

          <div className="flex items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={onClose}
              disabled={running}
            >
              Fermer
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleStartAll()}
              disabled={running}
            >
              {running ? (
                <>
                  <Loader2
                    className="h-3.5 w-3.5 animate-spin"
                    aria-hidden="true"
                  />
                  Mise à jour en cours...
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  {finished ? "Relancer" : "Lancer la mise à jour"}
                </>
              )}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
