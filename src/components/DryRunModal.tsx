import { useEffect } from "react";
import { ArrowRight, ShieldAlert, X } from "lucide-react";
import type { DiffItem } from "../types/systrim";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";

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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !applying) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [applying, onClose]);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="dry-run-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink/45 p-4 backdrop-blur-[2px]"
      onClick={(e) => {
        if (e.target === e.currentTarget && !applying) onClose();
      }}
    >
      <div className="flex max-h-[86vh] w-full max-w-3xl flex-col overflow-hidden rounded-[12px] border border-line-strong bg-surface shadow-xl">
        <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div>
            <h2
              id="dry-run-title"
              className="text-base font-semibold text-ink"
            >
              Prévisualisation avant application
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-ink-muted">
              Un point de restauration JSON sera enregistré avant la première
              modification pour permettre un retour arrière complet.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={applying}
            aria-label="Fermer la fenêtre de prévisualisation"
            className="rounded-md p-1.5 text-ink-muted hover:bg-recessed hover:text-ink disabled:opacity-40"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="flex-1 divide-y divide-line overflow-y-auto">
          {activeChanges.length === 0 ? (
            <div className="px-6 py-10 text-sm text-ink-muted">
              Tous les éléments sélectionnés sont déjà dans l&apos;état cible.
              Aucune modification ne sera écrite.
            </div>
          ) : (
            activeChanges.map((item) => (
              <div key={item.rule_id} className="px-6 py-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="text-sm font-semibold text-ink">
                    {item.rule_name}
                  </span>
                  <span className="font-mono text-xs text-ink-subtle">
                    {item.target}
                  </span>
                </div>

                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <Badge tone="danger" mono>
                    {item.before}
                  </Badge>
                  <ArrowRight
                    className="h-3.5 w-3.5 text-ink-subtle"
                    aria-hidden="true"
                  />
                  <Badge tone="safe" mono>
                    {item.after}
                  </Badge>
                </div>

                {item.risk !== "safe" && (
                  <div className="mt-3 flex items-start gap-2 rounded-md border border-warn/25 bg-warn-soft px-3 py-2 text-xs text-warn">
                    <ShieldAlert
                      className="mt-0.5 h-3.5 w-3.5 shrink-0"
                      aria-hidden="true"
                    />
                    <span>{item.breaks_what}</span>
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line bg-chassis/60 px-6 py-3.5">
          <span className="text-xs text-ink-muted tabular-nums">
            {activeChanges.length} modification(s) prête(s)
          </span>
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" onClick={onClose} disabled={applying}>
              Annuler
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={onConfirm}
              disabled={applying || activeChanges.length === 0}
            >
              {applying
                ? "Application en cours..."
                : "Enregistrer le point et appliquer"}
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}
