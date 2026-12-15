import { useCallback, useEffect, useState } from "react";
import {
  Battery,
  Bot,
  ChevronRight,
  Cpu,
  Download,
  HardDrive,
  Info,
  RefreshCw,
  Sparkles,
  Thermometer,
} from "lucide-react";
import { analyzeHealthAi, getHealthReport } from "../lib/tauri";
import type {
  AiConfig,
  AiProvider,
  HealthAiReport,
  HealthReport,
  ThermalStatus,
} from "../types/systrim";
import {
  TelemetryHistoryModal,
  type ComponentFocus,
} from "./TelemetryHistoryModal";
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

interface HealthViewProps {
  onGoToDiskScanner: () => void;
}

const THERMAL_META: Record<
  ThermalStatus,
  { label: string; tone: BadgeTone; barClass: string }
> = {
  normal: { label: "Normal", tone: "safe", barClass: "bg-safe" },
  warm: { label: "Chaud", tone: "warn", barClass: "bg-warn" },
  hot: { label: "Critique", tone: "danger", barClass: "bg-danger" },
};

export function HealthView({ onGoToDiskScanner }: HealthViewProps) {
  const [report, setReport] = useState<HealthReport | null>(null);
  const [aiReport, setAiReport] = useState<HealthAiReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [historyFocus, setHistoryFocus] = useState<ComponentFocus | null>(null);

  const [provider, setProvider] = useState<AiProvider>("ollama");
  const [endpoint, setEndpoint] = useState("http://localhost:11434");
  const [model, setModel] = useState("llama3.2");
  const [apiKey, setApiKey] = useState("");

  const loadHealth = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getHealthReport();
      setReport(res);
    } catch (err) {
      setError(`Impossible de lire les capteurs matériels : ${String(err)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  const handleProviderChange = (next: AiProvider) => {
    setProvider(next);
    if (next === "ollama") {
      setEndpoint("http://localhost:11434");
      setModel("llama3.2");
    } else {
      setEndpoint("https://api.openai.com/v1");
      setModel("gpt-4o-mini");
    }
  };

  const handleAnalyzeAi = async () => {
    if (!report) return;
    setAnalyzing(true);
    setError(null);
    try {
      const config: AiConfig = {
        provider,
        endpoint,
        model,
        api_key:
          provider === "openai_compatible" && apiKey.trim()
            ? apiKey.trim()
            : null,
      };
      const res = await analyzeHealthAi(report, config);
      setAiReport(res);
    } catch (err) {
      setError(`Échec de l'analyse IA des composants : ${String(err)}`);
    } finally {
      setAnalyzing(false);
    }
  };

  const exportMarkdown = () => {
    if (!report) return;
    const lines = [
      `# Bilan de santé SysTrim (${new Date(report.generated_at).toLocaleString("fr-FR")})`,
      "",
      `- **Score santé matériel :** ${report.health_score} / 100`,
      `- **OS :** ${report.os_family}`,
      `- **CPU :** ${report.cpu_brand} (${report.cpu_usage_percent} % utilisés)`,
      `- **RAM :** ${report.ram_used_gb} / ${report.ram_total_gb} Go`,
      `- **Temps de fonctionnement :** ${report.uptime_hours} h`,
      "",
      "## Températures",
      ...report.sensors.map(
        (s) => `- ${s.label} : **${s.temperature_c} °C** (${s.status})`
      ),
      "",
      "## Disques",
      ...report.disks.map(
        (d) =>
          `- ${d.mount_point} (${d.fs_type}) : ${d.used_gb}/${d.total_gb} Go (${d.free_percent} % libre) — SMART : ${d.smart_status}`
      ),
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `systrim-bilan-sante.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <Panel className="p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Capteurs thermiques et état des composants
            </h2>
            <p className="mt-1 max-w-[66ch] text-sm leading-relaxed text-ink-muted">
              Surveillez en direct les températures CPU/GPU/SSD, l&apos;état SMART
              des disques et la batterie, puis demandez un avis détaillé à une IA
              locale (Ollama) ou API.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={exportMarkdown}
              disabled={!report}
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Exporter .md
            </Button>
            <Button
              variant="primary"
              size="sm"
              onClick={() => void loadHealth()}
              disabled={loading}
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {loading ? "Mesure..." : "Actualiser les capteurs"}
            </Button>
          </div>
        </div>
      </Panel>

      {error && (
        <ToastBanner
          tone="error"
          message={error}
          onDismiss={() => setError(null)}
        />
      )}

      {report && (
        <>
          {/* Summary Strip */}
          <Panel className="grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
            <div className="p-4">
              <p className="text-xs text-ink-muted">Score santé matériel</p>
              <p
                className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                  report.health_score >= 85
                    ? "text-safe"
                    : report.health_score >= 65
                      ? "text-warn"
                      : "text-danger"
                }`}
              >
                {report.health_score} / 100
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Allumé depuis {report.uptime_hours} h
              </p>
            </div>

            <button
              type="button"
              onClick={() => setHistoryFocus("cpu")}
              className="group p-4 text-left transition-colors hover:bg-cobalt-soft/45"
            >
              <div className="flex items-center justify-between text-xs text-ink-muted">
                <span>Processeur (CPU)</span>
                <span className="inline-flex items-center gap-0.5 text-[11px] font-medium text-cobalt">
                  Historique
                  <ChevronRight className="h-3 w-3" aria-hidden="true" />
                </span>
              </div>
              <div className="mt-1 flex items-baseline gap-2.5">
                <span className="font-mono text-2xl font-bold text-ink tabular-nums">
                  {report.cpu_temp_c !== null
                    ? `${report.cpu_temp_c.toFixed(1)} °C`
                    : `${report.cpu_usage_percent} %`}
                </span>
                {report.cpu_temp_c !== null && (
                  <span className="font-mono text-xs text-ink-muted tabular-nums">
                    {report.cpu_usage_percent} % charge
                  </span>
                )}
              </div>
              <p className="mt-0.5 truncate text-xs text-ink-subtle">
                {report.cpu_brand}
              </p>
            </button>

            <div className="p-4">
              <p className="text-xs text-ink-muted">Mémoire vive</p>
              <p className="mt-1 font-mono text-2xl font-bold text-ink tabular-nums">
                {report.ram_used_gb} / {report.ram_total_gb} Go
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle tabular-nums">
                {Math.round(
                  (report.ram_used_gb / Math.max(1, report.ram_total_gb)) * 100
                )}{" "}
                % occupés
              </p>
            </div>

            <div className="p-4">
              <p className="flex items-center gap-1.5 text-xs text-ink-muted">
                <Battery className="h-3.5 w-3.5" aria-hidden="true" />
                Batterie
              </p>
              <p className="mt-1 font-mono text-2xl font-bold text-ink tabular-nums">
                {report.battery.present && report.battery.charge_percent !== null
                  ? `${report.battery.charge_percent} %`
                  : "Secteur"}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                {report.battery.wear_percent !== null
                  ? `Usure : ${report.battery.wear_percent} %`
                  : report.battery.status}
              </p>
            </div>
          </Panel>

          {/* Thermal Sensors */}
          <section aria-labelledby="temps-heading">
            <h3
              id="temps-heading"
              className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-ink"
            >
              <Thermometer
                className="h-4 w-4 text-ink-subtle"
                aria-hidden="true"
              />
              Températures mesurées ({report.sensors.length})
            </h3>

            {report.sensor_note && (
              <Panel className="mb-3 flex items-start gap-2.5 bg-cobalt-soft/50 p-4 text-xs leading-relaxed text-ink-muted">
                <Info
                  className="mt-0.5 h-4 w-4 shrink-0 text-cobalt"
                  aria-hidden="true"
                />
                <span>{report.sensor_note}</span>
              </Panel>
            )}

            {report.sensors.length > 0 && (
              <Panel className="divide-y divide-line overflow-hidden">
                {report.sensors.map((sensor, idx) => {
                  const meta = THERMAL_META[sensor.status];
                  const fillPercent = Math.min(
                    100,
                    Math.max(10, Math.round((sensor.temperature_c / 100) * 100))
                  );
                  return (
                    <div key={`${sensor.label}-${idx}`} className="px-5 py-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-semibold text-ink">
                            {sensor.label}
                          </span>
                          <Badge tone={meta.tone}>{meta.label}</Badge>
                        </div>
                        <span className="font-mono text-base font-bold text-ink tabular-nums">
                          {sensor.temperature_c.toFixed(1)} °C
                        </span>
                      </div>
                      <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-recessed">
                        <div
                          className={`h-full rounded-full transition-all ${meta.barClass}`}
                          style={{ width: `${fillPercent}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </Panel>
            )}
          </section>

          {/* GPU Details if detected — clickable for history */}
          {report.gpu && (
            <section aria-labelledby="gpu-heading">
              <h3
                id="gpu-heading"
                className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <Cpu className="h-4 w-4 text-ink-subtle" aria-hidden="true" />
                Carte graphique détectée
              </h3>
              <Panel className="overflow-hidden">
                <button
                  type="button"
                  onClick={() => setHistoryFocus("gpu")}
                  className="flex w-full flex-wrap items-center justify-between gap-4 px-5 py-4 text-left transition-colors hover:bg-cobalt-soft/45"
                >
                  <div>
                    <p className="text-sm font-semibold text-ink">
                      {report.gpu.name}
                    </p>
                    <p className="mt-1 font-mono text-xs text-ink-muted">
                      {report.gpu.vram_used_mb !== null &&
                      report.gpu.vram_total_mb !== null
                        ? `VRAM : ${report.gpu.vram_used_mb} / ${report.gpu.vram_total_mb} Mo`
                        : "VRAM non renseignée"}
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {report.gpu.temperature_c !== null && (
                      <Badge
                        tone={
                          report.gpu.temperature_c >= 85
                            ? "danger"
                            : report.gpu.temperature_c >= 72
                              ? "warn"
                              : "safe"
                        }
                        mono
                      >
                        {report.gpu.temperature_c} °C
                      </Badge>
                    )}
                    {report.gpu.utilization_percent !== null && (
                      <Badge tone="neutral" mono>
                        Charge {report.gpu.utilization_percent} %
                      </Badge>
                    )}
                    {report.gpu.fan_percent !== null && (
                      <Badge tone="neutral" mono>
                        Ventilo {report.gpu.fan_percent} %
                      </Badge>
                    )}
                    <span className="ml-1 inline-flex items-center gap-0.5 text-xs font-medium text-cobalt">
                      Historique
                      <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </span>
                  </div>
                </button>
              </Panel>
            </section>
          )}

          {/* Disks Health */}
          <section aria-labelledby="disks-heading">
            <div className="mb-2.5 flex items-center justify-between">
              <h3
                id="disks-heading"
                className="flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <HardDrive
                  className="h-4 w-4 text-ink-subtle"
                  aria-hidden="true"
                />
                Disques et stockage ({report.disks.length})
              </h3>
              <Button
                variant="secondary"
                size="sm"
                onClick={onGoToDiskScanner}
              >
                Ouvrir le scanner disque
              </Button>
            </div>
            <Panel className="divide-y divide-line overflow-hidden">
              {report.disks.map((disk, idx) => {
                const usedPct = 100 - disk.free_percent;
                const lowSpace = disk.free_percent < 15;
                return (
                  <div key={`${disk.mount_point}-${idx}`} className="px-5 py-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-sm font-semibold text-ink">
                          {disk.mount_point}
                        </span>
                        <Badge tone="neutral" mono>
                          {disk.fs_type}
                        </Badge>
                        <Badge
                          tone={
                            disk.smart_status.toLowerCase() === "ok"
                              ? "safe"
                              : "danger"
                          }
                        >
                          SMART : {disk.smart_status}
                        </Badge>
                        {lowSpace && (
                          <Badge tone="warn">Espace libre faible</Badge>
                        )}
                      </div>
                      <span className="font-mono text-xs text-ink-muted tabular-nums">
                        {disk.used_gb} / {disk.total_gb} Go ({disk.free_percent}{" "}
                        % libre)
                      </span>
                    </div>
                    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-recessed">
                      <div
                        className={`h-full rounded-full ${
                          lowSpace ? "bg-warn" : "bg-cobalt"
                        }`}
                        style={{ width: `${usedPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </Panel>
          </section>

          {/* AI Hardware Analysis Panel */}
          <Panel className="overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-chassis/50 px-5 py-4">
              <div className="flex items-start gap-2.5">
                <Bot
                  className="mt-0.5 h-5 w-5 shrink-0 text-cobalt"
                  aria-hidden="true"
                />
                <div>
                  <h3 className="text-sm font-semibold text-ink">
                    Analyse IA de l&apos;état des composants
                  </h3>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    Demandez à Ollama (100 % local) ou à votre API d&apos;interpréter
                    vos températures, votre espace SSD et votre batterie.
                  </p>
                </div>
              </div>
            </div>

            <div className="p-5">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label
                    htmlFor="health-ai-provider"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Fournisseur
                  </label>
                  <select
                    id="health-ai-provider"
                    value={provider}
                    onChange={(e) =>
                      handleProviderChange(e.target.value as AiProvider)
                    }
                    className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-xs text-ink"
                  >
                    <option value="ollama">Ollama (100 % local)</option>
                    <option value="openai_compatible">
                      API compatible OpenAI
                    </option>
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="health-ai-endpoint"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Adresse du serveur
                  </label>
                  <input
                    id="health-ai-endpoint"
                    value={endpoint}
                    onChange={(e) => setEndpoint(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
                  />
                </div>

                <div>
                  <label
                    htmlFor="health-ai-model"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Modèle
                  </label>
                  <input
                    id="health-ai-model"
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
                  />
                </div>

                {provider === "openai_compatible" ? (
                  <div>
                    <label
                      htmlFor="health-ai-key"
                      className="block text-xs font-medium text-ink-muted"
                    >
                      Clé API (non enregistrée)
                    </label>
                    <input
                      id="health-ai-key"
                      type="password"
                      placeholder="sk-..."
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
                    />
                  </div>
                ) : (
                  <div className="flex items-end">
                    <Button
                      variant="primary"
                      size="md"
                      className="w-full"
                      onClick={() => void handleAnalyzeAi()}
                      disabled={analyzing}
                    >
                      <Sparkles className="h-4 w-4" aria-hidden="true" />
                      {analyzing ? "Analyse..." : "Analyser mes composants"}
                    </Button>
                  </div>
                )}
              </div>

              {provider === "openai_compatible" && (
                <div className="mt-4 flex justify-end">
                  <Button
                    variant="primary"
                    size="md"
                    onClick={() => void handleAnalyzeAi()}
                    disabled={analyzing}
                  >
                    <Sparkles className="h-4 w-4" aria-hidden="true" />
                    {analyzing ? "Analyse..." : "Analyser mes composants"}
                  </Button>
                </div>
              )}
            </div>

            {aiReport && (
              <div className="border-t border-line">
                <div className="bg-cobalt-soft/60 px-5 py-4">
                  <p className="text-xs font-medium text-cobalt">
                    Avis généré via {aiReport.provider_used} ({aiReport.model_used})
                  </p>
                  <p className="mt-1 max-w-[74ch] text-sm leading-relaxed text-ink">
                    {aiReport.summary}
                  </p>
                </div>
                {aiReport.advice.length > 0 && (
                  <div className="divide-y divide-line">
                    {aiReport.advice.map((item, idx) => (
                      <div key={idx} className="px-5 py-4">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-ink">
                            {item.component}
                          </span>
                          <Badge
                            tone={
                              item.status.toLowerCase().includes("crit")
                                ? "danger"
                                : item.status.toLowerCase().includes("surveill")
                                  ? "warn"
                                  : "safe"
                            }
                          >
                            {item.status}
                          </Badge>
                        </div>
                        <p className="mt-1.5 max-w-[72ch] text-sm text-ink-muted">
                          {item.diagnosis}
                        </p>
                        {item.actions.length > 0 && (
                          <ul className="mt-2.5 list-disc space-y-1 pl-5 text-xs text-ink-muted">
                            {item.actions.map((act, aIdx) => (
                              <li key={aIdx}>{act}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </div>
                )}
                {aiReport.raw_response && (
                  <pre className="m-5 overflow-auto rounded-md border border-line bg-chassis p-3.5 font-mono text-xs text-ink">
                    {aiReport.raw_response}
                  </pre>
                )}
              </div>
            )}
          </Panel>

          {historyFocus && (
            <TelemetryHistoryModal
              focus={historyFocus}
              componentName={
                historyFocus === "cpu"
                  ? report.cpu_brand
                  : (report.gpu?.name ?? "GPU")
              }
              onClose={() => setHistoryFocus(null)}
            />
          )}
        </>
      )}
    </div>
  );
}
