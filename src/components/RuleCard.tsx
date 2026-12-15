import {
  AlertTriangle,
  Check,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { RiskLevel, RuleStatus } from "../types/systrim";
import { Badge, type BadgeTone } from "./ui/Badge";

interface RuleCardProps {
  rule: RuleStatus;
  selected: boolean;
  onToggle: (id: string) => void;
}

const RISK_CONFIG: Record<
  RiskLevel,
  { label: string; tone: BadgeTone; icon: typeof ShieldCheck }
> = {
  safe: { label: "Sûr", tone: "safe", icon: ShieldCheck },
  moderate: { label: "Modéré", tone: "warn", icon: AlertTriangle },
  breaking: { label: "Attention", tone: "danger", icon: ShieldAlert },
};

export function RuleCard({ rule, selected, onToggle }: RuleCardProps) {
  const risk = RISK_CONFIG[rule.risk];
  const RiskIcon = risk.icon;
  const checkboxId = `rule-${rule.id}`;

  return (
    <div
      className={`border-b border-line last:border-b-0 transition-colors ${
        rule.already_applied
          ? "bg-chassis/45"
          : selected
            ? "bg-cobalt-soft/75"
            : "bg-surface hover:bg-chassis/40"
      }`}
    >
      <label
        htmlFor={checkboxId}
        className={`flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-start sm:justify-between sm:gap-6 sm:px-5 ${
          rule.already_applied ? "cursor-default" : "cursor-pointer"
        }`}
      >
        <div className="flex items-start gap-3.5">
          <div className="pt-0.5">
            {rule.already_applied ? (
              <span
                aria-label="Règle déjà appliquée"
                className="flex h-4 w-4 items-center justify-center rounded border border-safe/30 bg-safe-soft text-safe"
              >
                <Check className="h-3 w-3" aria-hidden="true" />
              </span>
            ) : (
              <input
                id={checkboxId}
                type="checkbox"
                checked={selected}
                onChange={() => onToggle(rule.id)}
                className="h-4 w-4 rounded border-line-strong text-cobalt accent-cobalt"
              />
            )}
          </div>

          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`text-sm font-semibold ${
                  rule.already_applied ? "text-ink-muted" : "text-ink"
                }`}
              >
                {rule.name}
              </span>
              <Badge tone={risk.tone}>
                <RiskIcon className="h-3 w-3" aria-hidden="true" />
                {risk.label}
              </Badge>
              {rule.requires_admin && (
                <Badge tone="neutral">
                  <Lock className="h-3 w-3" aria-hidden="true" />
                  Admin
                </Badge>
              )}
              {rule.already_applied && <Badge tone="safe">Appliquée</Badge>}
            </div>

            <p className="mt-1.5 max-w-[70ch] text-sm leading-relaxed text-ink-muted">
              {rule.description}
            </p>

            <p className="mt-2 max-w-[70ch] text-xs leading-relaxed text-ink-subtle">
              <span className="font-medium text-ink-muted">Impact connu : </span>
              {rule.breaks_what}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-2 pl-7 sm:flex-col sm:items-end sm:gap-1.5 sm:pl-0">
          <Badge tone="neutral" mono>
            {rule.current_state}
          </Badge>
          {rule.estimated_ram_mb > 0 && (
            <span className="font-mono text-xs text-safe tabular-nums">
              ~{rule.estimated_ram_mb} Mo
            </span>
          )}
        </div>
      </label>
    </div>
  );
}
