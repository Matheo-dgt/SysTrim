import { History, RotateCcw } from "lucide-react";
import type { Snapshot } from "../types/systrim";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { Panel } from "./ui/Panel";

interface SnapshotsViewProps {
  snapshots: Snapshot[];
  busy: boolean;
  onRollback: (snapshotId: string) => void;
  onGoToRules: () => void;
}

export function SnapshotsView({
  snapshots,
  busy,
  onRollback,
  onGoToRules,
}: SnapshotsViewProps) {
  if (snapshots.length === 0) {
    return (
      <EmptyState
        icon={<History className="h-5 w-5" aria-hidden="true" />}
        title="Aucun point de restauration enregistré"
        description="Chaque fois que vous appliquez un lot de règles, SysTrim sauvegarde l'état exact de votre système ici. Vous pourrez annuler l'opération en un clic."
        action={
          <Button variant="primary" size="sm" onClick={onGoToRules}>
            Parcourir les règles
          </Button>
        }
      />
    );
  }

  return (
    <div className="space-y-4">
      {snapshots.map((snap) => (
        <Panel key={snap.id} className="overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-line px-5 py-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-semibold text-ink">{snap.label}</h3>
                <Badge tone="neutral" mono>
                  {snap.os}
                </Badge>
              </div>
              <p className="mt-1 font-mono text-xs text-ink-subtle tabular-nums">
                {new Date(snap.created_at).toLocaleString("fr-FR")} ({snap.id})
              </p>
            </div>

            <Button
              variant="secondary"
              size="sm"
              onClick={() => onRollback(snap.id)}
              disabled={busy}
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Restaurer ce point
            </Button>
          </div>

          <div className="divide-y divide-line bg-chassis/30">
            {snap.entries.map((entry) => (
              <div
                key={`${snap.id}-${entry.rule_id}`}
                className="flex flex-wrap items-center justify-between gap-2 px-5 py-2.5 text-xs"
              >
                <span className="font-medium text-ink">{entry.rule_name}</span>
                <span className="font-mono text-ink-muted">
                  {entry.previous_state} → {entry.applied_state}
                </span>
              </div>
            ))}
          </div>
        </Panel>
      ))}
    </div>
  );
}
