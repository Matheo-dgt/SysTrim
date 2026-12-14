import { ArrowRight, Play, ShieldAlert, X } from "lucide-react";
import type { DiffItem } from "../types/systrim";

interface DryRunModalProps {
  diffs: DiffItem[];
  applying: boolean;
  onClose: () => void;
  onConfirm: () => void;
}

export function DryRunModal({
  diffs,
  applying,
  onClose,
  onConfirm,
}: DryRunModalProps) {
  const activeChanges = diffs.filter((d) => d.will_change);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-2xl border border-slate-800 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Aperçu Dry-Run (Diff avant exécution)
            </h2>
            <p className="text-xs text-slate-400">
              Un snapshot JSON sera sauvegardé automatiquement avant toute
              modification pour permettre un rollback en 1 clic.
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="flex-1 space-y-3 overflow-y-auto p-6">
          {activeChanges.length === 0 ? (
            <p className="text-center text-sm text-slate-400">
              Toutes les règles sélectionnées sont déjà dans l&apos;état souhaité.
            </p>
          ) : (
            activeChanges.map((item) => (
              <div
                key={item.rule_id}
                className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-slate-100">
                    {item.rule_name}
                  </span>
                  <span className="font-mono text-xs text-slate-400">
                    {item.target}
                  </span>
                </div>

                <div className="mt-2.5 flex items-center gap-2 font-mono text-xs">
                  <span className="rounded bg-rose-500/15 px-2 py-0.5 text-rose-300">
                    {item.before}
                  </span>
                  <ArrowRight className="h-3.5 w-3.5 text-slate-500" />
                  <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                    {item.after}
                  </span>
                </div>

                {item.risk !== "safe" && (
                  <div className="mt-2.5 flex items-start gap-2 rounded-lg bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                    <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                    <span>{item.breaks_what}</span>
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        <div className="flex items-center justify-end gap-3 border-t border-slate-800 px-6 py-4">
          <button
            onClick={onClose}
            disabled={applying}
            className="rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
          >
            Annuler
          </button>
          <button
            onClick={onConfirm}
            disabled={applying || activeChanges.length === 0}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-4 w-4" />
            {applying
              ? "Application en cours..."
              : `Sauvegarder le snapshot & appliquer (${activeChanges.length})`}
          </button>
        </div>
      </div>
    </div>
  );
}
