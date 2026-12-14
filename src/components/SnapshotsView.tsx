import { History, RotateCcw } from "lucide-react";
import type { Snapshot } from "../types/systrim";

interface SnapshotsViewProps {
  snapshots: Snapshot[];
  busy: boolean;
  onRollback: (snapshotId: string) => void;
}

export function SnapshotsView({
  snapshots,
  busy,
  onRollback,
}: SnapshotsViewProps) {
  if (snapshots.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 py-16 text-center">
        <History className="h-10 w-10 text-slate-600" />
        <h3 className="mt-3 text-base font-medium text-slate-200">
          Aucun snapshot enregistré
        </h3>
        <p className="mt-1 max-w-md text-sm text-slate-400">
          Dès que vous appliquerez un lot de règles, SysTrim sauvegardera
          automatiquement l&apos;état exact de votre système ici pour un retour en
          arrière en 1 clic.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {snapshots.map((snap) => (
        <div
          key={snap.id}
          className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="font-semibold text-slate-100">{snap.label}</h3>
                <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-slate-300">
                  {snap.os}
                </span>
              </div>
              <p className="mt-1 font-mono text-xs text-slate-400">
                {new Date(snap.created_at).toLocaleString("fr-FR")} • ID:{" "}
                {snap.id}
              </p>
            </div>

            <button
              onClick={() => onRollback(snap.id)}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3.5 py-2 text-sm font-medium text-amber-300 transition hover:bg-amber-500/20 disabled:opacity-50"
            >
              <RotateCcw className="h-4 w-4" />
              Restaurer cet état (Rollback)
            </button>
          </div>

          <div className="mt-4 space-y-1.5 border-t border-slate-800 pt-3">
            {snap.entries.map((entry) => (
              <div
                key={`${snap.id}-${entry.rule_id}`}
                className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-300"
              >
                <span>{entry.rule_name}</span>
                <span className="font-mono text-slate-400">
                  {entry.previous_state} → {entry.applied_state}
                </span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
