import type { ReactNode } from "react";

interface PanelProps {
  children: ReactNode;
  className?: string;
}

export function Panel({ children, className = "" }: PanelProps) {
  return (
    <div
      className={`rounded-[10px] border border-line bg-surface ${className}`}
    >
      {children}
    </div>
  );
}
