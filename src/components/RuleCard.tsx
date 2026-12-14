import {
  AlertTriangle,
  CheckCircle2,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { RiskLevel, RuleStatus } from "../types/systrim";

interface RuleCardProps {
  rule: RuleStatus;
  selected: boolean;
  onToggle: (id: string) => void;
}

const RISK_BADGE: Record<
  RiskLevel,
  { label: string; classes: string; icon: typeof ShieldCheck }
> = {
  safe: {
    label: "Sûr",
    classes: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    icon: ShieldCheck,
  },
  moderate: {
    label: "Modéré",
    classes: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    icon: AlertTriangle,
  },
  breaking: {
    label: "Attention",
    classes: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    icon: ShieldAlert,
  },
};

export function RuleCard({ rule, selected, onToggle }: RuleCardProps) {
  const badge = RISK_BADGE[rule.risk];
  const RiskIcon = badge.icon;

  return (
    <div
      onClick={() => !rule.already_applied && onToggle(rule.id)}
      className={`group rounded-xl border p-4 transition-all ${
        rule.already_applied
          ? "border-slate-800/80 bg-slate-900/40 opacity-75"
          : selected
            ? "cursor-pointer border-emerald-500/70 bg-emerald-950/20 shadow-sm shadow-emerald-950/50"
            : "cursor-pointer border-slate-800 bg-slate-900/70 hover:border-slate-700 hover:bg-slate-900"
      }`}
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <input
            type="checkbox"
            checked={selected || rule.already_applied}
            disabled={rule.already_applied}
            onChange={() => onToggle(rule.id)}
            onClick={(e) => e.stopPropagation()}
            className="mt-1 h-4 w-4 rounded border-slate-600 bg-slate-800 accent-emerald-500 disabled:opacity-50"
          />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-medium text-slate-100">{rule.name}</h3>
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${badge.classes}`}
              >
                <RiskIcon className="h-3 w-3" />
                {badge.label}
              </span>
              {rule.requires_admin && (
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-xs text-slate-300">
                  <Lock className="h-3 w-3" />
                  Admin / Root
                </span>
              )}
              {rule.already_applied && (
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
                  <CheckCircle2 className="h-3 w-3" />
                  Déjà appliqué
                </span>
              )}
            </div>

            <p className="mt-1.5 text-sm text-slate-400">{rule.description}</p>

            <div className="mt-3 rounded-lg border border-slate-800/90 bg-slate-950/60 px-3 py-2 text-xs text-slate-300">
              <span className="font-semibold text-slate-200">
                Ce que ça peut casser :{" "}
              </span>
              {rule.breaks_what}
            </div>
          </div>
        </div>

        <div className="flex shrink-0 flex-col items-end gap-1.5 text-right">
          <span className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-xs text-slate-300">
            état : {rule.current_state}
          </span>
          {rule.estimated_ram_mb > 0 && (
            <span className="font-mono text-xs text-emerald-400">
              ~{rule.estimated_ram_mb} Mo RAM
            </span>
          )}
        </div>
      </div>
    </div>
  );
}
