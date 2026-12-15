import type { ReactNode } from "react";

export type BadgeTone = "neutral" | "safe" | "warn" | "danger" | "cobalt";

interface BadgeProps {
  tone?: BadgeTone;
  mono?: boolean;
  children: ReactNode;
  className?: string;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: "bg-recessed text-ink-muted border-line",
  safe: "bg-safe-soft text-safe border-safe/20",
  warn: "bg-warn-soft text-warn border-warn/25",
  danger: "bg-danger-soft text-danger border-danger/25",
  cobalt: "bg-cobalt-soft text-cobalt border-cobalt/20",
};

export function Badge({
  tone = "neutral",
  mono = false,
  children,
  className = "",
}: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs font-medium leading-tight ${
        mono ? "font-mono text-[11px]" : ""
      } ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}
