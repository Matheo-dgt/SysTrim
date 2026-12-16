import { useCallback, useEffect, useMemo, useState } from "react";
import { Activity, Cpu, RefreshCw, Thermometer, X } from "lucide-react";
import { getTelemetryHistory } from "../lib/tauri";
import type { TelemetryHistoryResponse, TelemetrySample } from "../types/systrim";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";

export type ComponentFocus = "cpu" | "gpu";

interface TelemetryHistoryModalProps {
  focus: ComponentFocus;
  componentName: string;
  onClose: () => void;
}

const PERIODS = [
  { minutes: 5, label: "5 min" },
  { minutes: 15, label: "15 min" },
  { minutes: 60, label: "1 h" },
  { minutes: 360, label: "6 h" },
];

function computeStats(values: number[]): { min: number; avg: number; max: number } | null {
  if (values.length === 0) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const avg = values.reduce((a, b) => a + b, 0) / values.length;
  return {
    min: Number(min.toFixed(1)),
    avg: Number(avg.toFixed(1)),
    max: Number(max.toFixed(1)),
  };
}

function SvgLineChart({
  points,
  unit,
  color,
  yMin,
  yMax,
  timestamps,
}: {
  points: (number | null)[];
  unit: string;
  color: string;
  yMin: number;
  yMax: number;
  timestamps: string[];
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const width = 640;
  const height = 180;
  const padX = 36;
  const padY = 16;
  const plotW = width - padX * 2;
  const plotH = height - padY * 2;

  const validCoords = points
    .map((val, idx) => {
      if (val === null) return null;
      const x =
        points.length <= 1
          ? padX + plotW / 2
          : padX + (idx / (points.length - 1)) * plotW;
      const clamped = Math.max(yMin, Math.min(yMax, val));
      const y = padY + plotH - ((clamped - yMin) / Math.max(1, yMax - yMin)) * plotH;
      return { x, y, val, idx };
    })
    .filter((p): p is { x: number; y: number; val: number; idx: number } => p !== null);

  if (validCoords.length === 0) {
    return (
      <div className="flex h-40 items-center justify-center rounded-md border border-dashed border-line bg-chassis/50 text-xs text-ink-muted">
        Aucune mesure disponible pour ce capteur sur la période sélectionnée.
      </div>
    );
  }

  const polyline = validCoords.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const areaPath = `M ${validCoords[0].x.toFixed(1)},${(padY + plotH).toFixed(1)} L ${validCoords
    .map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`)
    .join(" L ")} L ${validCoords[validCoords.length - 1].x.toFixed(1)},${(padY + plotH).toFixed(1)} Z`;

  const hovered =
    hoverIdx !== null ? validCoords.find((p) => p.idx === hoverIdx) ?? null : null;

  const gridTicks = [yMin, Math.round((yMin + yMax) / 2), yMax];

  return (
    <div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-44 w-full overflow-visible rounded-md border border-line bg-chassis/35"
        onMouseLeave={() => setHoverIdx(null)}
      >
        {gridTicks.map((tick) => {
          const y = padY + plotH - ((tick - yMin) / Math.max(1, yMax - yMin)) * plotH;
          return (
            <g key={tick}>
              <line
                x1={padX}
                x2={width - padX}
                y1={y}
                y2={y}
                stroke="#d9dfe7"
                strokeDasharray="3 3"
              />
              <text
                x={padX - 6}
                y={y + 4}
                textAnchor="end"
                className="fill-ink-subtle font-mono text-[10px]"
              >
                {tick}
              </text>
            </g>
          );
        })}

        <path d={areaPath} fill={color} fillOpacity={0.1} />
        <polyline
          fill="none"
          stroke={color}
          strokeWidth={2}
          strokeLinejoin="round"
          strokeLinecap="round"
          points={polyline}
        />

        {validCoords.map((p) => (
          <circle
            key={p.idx}
            cx={p.x}
            cy={p.y}
            r={hoverIdx === p.idx ? 4.5 : validCoords.length <= 25 ? 2.5 : 0}
            fill={color}
          />
        ))}

        {/* Zones invisibles pour survol fluide */}
        {validCoords.map((p) => (
          <rect
            key={`hit-${p.idx}`}
            x={p.x - plotW / Math.max(2, points.length * 2)}
            y={padY}
            width={Math.max(8, plotW / Math.max(1, points.length))}
            height={plotH}
            fill="transparent"
            onMouseEnter={() => setHoverIdx(p.idx)}
          />
        ))}
      </svg>

      <div className="mt-1.5 flex items-center justify-between font-mono text-[11px] text-ink-subtle">
        <span>
          {timestamps[0]
            ? new Date(timestamps[0]).toLocaleTimeString("fr-FR")
            : ""}
        </span>
        {hovered ? (
          <span className="font-semibold text-ink">
            {new Date(timestamps[hovered.idx]).toLocaleTimeString("fr-FR")} :{" "}
            {hovered.val} {unit}
          </span>
        ) : (
          <span>Survolez la courbe pour inspecter une mesure</span>
        )}
        <span>
          {timestamps[timestamps.length - 1]
            ? new Date(timestamps[timestamps.length - 1]).toLocaleTimeString(
                "fr-FR"
              )
            : ""}
        </span>
      </div>
    </div>
  );
}

export function TelemetryHistoryModal({
  focus,
  componentName,
  onClose,
}: TelemetryHistoryModalProps) {
  const [minutes, setMinutes] = useState<number>(15);
  const [history, setHistory] = useState<TelemetryHistoryResponse | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await getTelemetryHistory(minutes);
      setHistory(res);
    } finally {
      setLoading(false);
    }
  }, [minutes]);

  useEffect(() => {
    let active = true;
    let inFlight = false;

    const tick = async () => {
      if (inFlight || !active) return;
      inFlight = true;
      setLoading(true);
      try {
        const res = await getTelemetryHistory(minutes);
        if (active) setHistory(res);
      } finally {
        inFlight = false;
        if (active) setLoading(false);
      }
    };

    void tick();
    const timer = window.setInterval(() => {
      void tick();
    }, 5000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [minutes]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const samples: TelemetrySample[] = history?.samples ?? [];
  const timestamps = useMemo(() => samples.map((s) => s.timestamp), [samples]);

  const temps = useMemo(
    () =>
      samples.map((s) => (focus === "cpu" ? s.cpu_temp_c : s.gpu_temp_c)),
    [samples, focus]
  );
  const usages = useMemo(
    () =>
      samples.map((s) =>
        focus === "cpu" ? s.cpu_usage_percent : s.gpu_usage_percent
      ),
    [samples, focus]
  );

  const tempStats = useMemo(
    () => computeStats(temps.filter((v): v is number => v !== null)),
    [temps]
  );
  const usageStats = useMemo(
    () => computeStats(usages.filter((v): v is number => v !== null)),
    [usages]
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="history-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-ink/45 p-4 backdrop-blur-[2px]"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-[12px] border border-line-strong bg-surface shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line px-6 py-4">
          <div className="flex items-start gap-2.5">
            <Cpu className="mt-0.5 h-5 w-5 text-cobalt" aria-hidden="true" />
            <div>
              <h2
                id="history-modal-title"
                className="text-base font-semibold text-ink"
              >
                Historique {focus.toUpperCase()} ({componentName})
              </h2>
              <p className="mt-0.5 text-xs text-ink-muted">
                Échantillonnage automatique toutes les{" "}
                {history?.sample_interval_secs ?? 5} secondes ({samples.length}{" "}
                mesures enregistrées sur la période).
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer l'historique"
            className="rounded-md p-1.5 text-ink-muted hover:bg-recessed hover:text-ink"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Period T Selector */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-chassis/50 px-6 py-3">
          <div
            role="group"
            aria-label="Choisir la période T"
            className="inline-flex rounded-md border border-line bg-surface p-0.5"
          >
            {PERIODS.map((p) => (
              <button
                key={p.minutes}
                type="button"
                onClick={() => setMinutes(p.minutes)}
                aria-pressed={minutes === p.minutes}
                className={`rounded px-3 py-1 text-xs font-medium transition-colors ${
                  minutes === p.minutes
                    ? "bg-cobalt text-white"
                    : "text-ink-muted hover:text-ink"
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <Button
            variant="secondary"
            size="sm"
            onClick={() => void load()}
            disabled={loading}
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Actualiser
          </Button>
        </div>

        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {/* Temperature chart */}
          <div>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold text-ink">
                <Thermometer className="h-4 w-4 text-warn" aria-hidden="true" />
                Température (°C)
              </h3>
              {tempStats && (
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone="neutral" mono>
                    Min {tempStats.min} °C
                  </Badge>
                  <Badge tone="cobalt" mono>
                    Moy {tempStats.avg} °C
                  </Badge>
                  <Badge
                    tone={tempStats.max >= 85 ? "danger" : tempStats.max >= 72 ? "warn" : "safe"}
                    mono
                  >
                    Max {tempStats.max} °C
                  </Badge>
                </div>
              )}
            </div>
            <SvgLineChart
              points={temps}
              unit="°C"
              color="#b45309"
              yMin={20}
              yMax={100}
              timestamps={timestamps}
            />
          </div>

          {/* Usage chart */}
          <div>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold text-ink">
                <Activity className="h-4 w-4 text-cobalt" aria-hidden="true" />
                Charge (%)
              </h3>
              {usageStats && (
                <div className="flex flex-wrap gap-1.5">
                  <Badge tone="neutral" mono>
                    Min {usageStats.min} %
                  </Badge>
                  <Badge tone="cobalt" mono>
                    Moy {usageStats.avg} %
                  </Badge>
                  <Badge tone="neutral" mono>
                    Max {usageStats.max} %
                  </Badge>
                </div>
              )}
            </div>
            <SvgLineChart
              points={usages}
              unit="%"
              color="#1d4ed8"
              yMin={0}
              yMax={100}
              timestamps={timestamps}
            />
          </div>
        </div>
      </div>
    </div>
  );
}
