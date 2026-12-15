import { AlertCircle, CheckCircle2, X } from "lucide-react";

interface ToastBannerProps {
  message: string;
  tone?: "success" | "error";
  onDismiss: () => void;
}

export function ToastBanner({
  message,
  tone = "success",
  onDismiss,
}: ToastBannerProps) {
  const isError = tone === "error";

  return (
    <div
      role={isError ? "alert" : "status"}
      aria-live="polite"
      className={`flex items-start justify-between gap-3 rounded-[10px] border px-4 py-3 text-sm ${
        isError
          ? "border-danger/25 bg-danger-soft text-danger"
          : "border-safe/25 bg-safe-soft text-safe"
      }`}
    >
      <div className="flex items-start gap-2.5">
        {isError ? (
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        ) : (
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        )}
        <span className="leading-snug">{message}</span>
      </div>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Fermer la notification"
        className="rounded p-0.5 opacity-75 hover:opacity-100"
      >
        <X className="h-4 w-4" aria-hidden="true" />
      </button>
    </div>
  );
}
