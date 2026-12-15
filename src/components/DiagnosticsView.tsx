import { useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Code2,
  Ghost,
  Info,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from "lucide-react";
import { analyzeDiagnosticsAi, scanDiagnostics } from "../lib/tauri";
import type {
  AiConfig,
  AiDiagnosisReport,
  AiProvider,
  DiagnosticDigest,
  DiagnosticFinding,
  Severity,
} from "../types/systrim";

interface DiagnosticsViewProps {
  onJumpToRule: (ruleId: string) => void;
}

const SEVERITY_STYLE: Record<
  Severity,
  { label: string; classes: string; icon: typeof ShieldCheck }
> = {
  critical: {
    label: "Critique",
    classes: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    icon: ShieldAlert,
  },
  warning: {
    label: "Avertissement",
    classes: "border-amber-500/40 bg-amber-500/15 text-amber-300",
    icon: AlertTriangle,
  },
  info: {
    label: "Info",
    classes: "border-sky-500/40 bg-sky-500/15 text-sky-300",
    icon: Info,
  },
  noise: {
    label: "Bruit bénin ignoré",
    classes: "border-slate-700 bg-slate-800/80 text-slate-400",
    icon: CheckCircle2,
  },
};

function FindingCard({
  finding,
  onJumpToRule,
}: {
  finding: DiagnosticFinding;
  onJumpToRule: (ruleId: string) => void;
}) {
  const style = SEVERITY_STYLE[finding.severity];
  const Icon = style.icon;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h4 className="font-semibold text-slate-100">{finding.title}</h4>
          <span
            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ${style.classes}`}
          >
            <Icon className="h-3 w-3" />
            {style.label}
          </span>
          <span className="rounded-full border border-slate-800 bg-slate-950 px-2 py-0.5 text-xs text-slate-400">
            {finding.category}
          </span>
        </div>

        {finding.suggested_rule_id && (
          <button
            onClick={() => onJumpToRule(finding.suggested_rule_id!)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <Wrench className="h-3.5 w-3.5" />
            Sélectionner le correctif SysTrim
          </button>
        )}
      </div>

      <p className="mt-2 text-sm text-slate-300">{finding.root_cause}</p>

      <div className="mt-2.5 rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2 font-mono text-xs text-slate-400">
        Preuve : {finding.evidence}
      </div>

      {finding.recommended_steps.length > 0 && (
        <ul className="mt-3 space-y-1 text-xs text-slate-300">
          {finding.recommended_steps.map((step, idx) => (
            <li key={idx} className="flex items-start gap-2">
              <span className="mt-0.5 text-emerald-400">→</span>
              <span>{step}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function DiagnosticsView({ onJumpToRule }: DiagnosticsViewProps) {
  const [days, setDays] = useState<number>(30);
  const [digest, setDigest] = useState<DiagnosticDigest | null>(null);
  const [aiReport, setAiReport] = useState<AiDiagnosisReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRawJson, setShowRawJson] = useState(false);

  const [provider, setProvider] = useState<AiProvider>("ollama");
  const [endpoint, setEndpoint] = useState("http://localhost:11434");
  const [model, setModel] = useState("llama3.2");
  const [apiKey, setApiKey] = useState("");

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

  const handleScan = async () => {
    setScanning(true);
    setError(null);
    setAiReport(null);
    try {
      const res = await scanDiagnostics(days);
      setDigest(res);
    } catch (err) {
      setError(`Erreur lors du scan des logs : ${String(err)}`);
    } finally {
      setScanning(false);
    }
  };

  const handleAnalyzeAi = async () => {
    if (!digest) return;
    setAnalyzing(true);
    setError(null);
    try {
      const config: AiConfig = {
        provider,
        endpoint,
        model,
        api_key: provider === "openai_compatible" && apiKey.trim() ? apiKey.trim() : null,
      };
      const report = await analyzeDiagnosticsAi(digest, config);
      setAiReport(report);
    } catch (err) {
      setError(`Erreur d'analyse IA : ${String(err)}`);
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Scan controls */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Docteur Système — Analyse des logs & entrées fantômes
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Collecte en lecture seule (Observateur d&apos;événements Windows ou{" "}
              <code className="text-slate-300">journalctl</code> Linux),
              déduplication en Rust et anonymisation automatique des chemins
              utilisateur, IP et e-mails.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
              {[7, 30, 90].map((d) => (
                <button
                  key={d}
                  onClick={() => setDays(d)}
                  className={`rounded-md px-3 py-1.5 font-medium transition ${
                    days === d
                      ? "bg-slate-800 text-emerald-300"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {d} jours
                </button>
              ))}
            </div>

            <button
              onClick={() => void handleScan()}
              disabled={scanning}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Search className="h-4 w-4" />
              {scanning ? "Scan en cours..." : "Scanner les logs"}
            </button>
          </div>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      )}

      {digest && (
        <>
          {/* Metrics */}
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Événements bruts scannés</p>
              <p className="mt-1 font-mono text-xl font-bold text-slate-100">
                {digest.raw_event_count}
              </p>
              <p className="text-xs text-slate-500">
                Sur les {digest.days_analyzed} derniers jours
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Signatures uniques (Rust)</p>
              <p className="mt-1 font-mono text-xl font-bold text-emerald-400">
                {digest.cluster_count}
              </p>
              <p className="text-xs text-slate-500">
                {digest.ignored_noise_count} bruits bénins filtrés
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Entrées fantômes</p>
              <p className="mt-1 font-mono text-xl font-bold text-amber-300">
                {digest.ghost_entries.length}
              </p>
              <p className="text-xs text-slate-500">
                Fichiers de démarrage introuvables
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <p className="text-xs text-slate-400">Confidentialité</p>
              <p className="mt-1 flex items-center gap-1.5 text-sm font-semibold text-emerald-300">
                <ShieldCheck className="h-4 w-4" />
                PII anonymisées
              </p>
              <p className="text-xs text-slate-500">
                Chemins &lt;USER&gt;, IP et e-mails masqués
              </p>
            </div>
          </div>

          {/* AI Analysis Panel */}
          <div className="rounded-2xl border border-indigo-500/30 bg-indigo-950/20 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <Bot className="h-5 w-5 text-indigo-400" />
                <div>
                  <h3 className="font-semibold text-slate-100">
                    Diagnostic IA approfondi (100 % Local avec Ollama ou API)
                  </h3>
                  <p className="text-xs text-slate-400">
                    L&apos;IA ne reçoit que le résumé anonymisé (jamais de commande
                    exécutée automatiquement sans votre accord).
                  </p>
                </div>
              </div>

              <button
                onClick={() => setShowRawJson((v) => !v)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
              >
                <Code2 className="h-3.5 w-3.5" />
                {showRawJson
                  ? "Masquer le résumé JSON"
                  : "Inspecter le JSON anonymisé"}
              </button>
            </div>

            {showRawJson && (
              <pre className="mt-3 max-h-56 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">
                {JSON.stringify(
                  {
                    os: digest.os_family,
                    days: digest.days_analyzed,
                    ghost_entries: digest.ghost_entries,
                    clusters: digest.clusters.filter((c) => !c.known_noise),
                  },
                  null,
                  2
                )}
              </pre>
            )}

            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="block text-xs text-slate-400">Moteur IA</label>
                <select
                  value={provider}
                  onChange={(e) =>
                    handleProviderChange(e.target.value as AiProvider)
                  }
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
                >
                  <option value="ollama">Ollama (100 % Local, gratuit)</option>
                  <option value="openai_compatible">
                    API OpenAI / Mistral / Groq
                  </option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400">Endpoint</label>
                <input
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400">Modèle</label>
                <input
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                />
              </div>
              {provider === "openai_compatible" ? (
                <div>
                  <label className="block text-xs text-slate-400">
                    Clé API (mémoire uniquement)
                  </label>
                  <input
                    type="password"
                    placeholder="sk-..."
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
                  />
                </div>
              ) : (
                <div className="flex items-end">
                  <button
                    onClick={() => void handleAnalyzeAi()}
                    disabled={analyzing}
                    className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-indigo-500 px-4 py-2 text-xs font-semibold text-white transition hover:bg-indigo-400 disabled:opacity-50"
                  >
                    <Sparkles className="h-4 w-4" />
                    {analyzing ? "Analyse IA..." : "Analyser avec Ollama"}
                  </button>
                </div>
              )}
            </div>

            {provider === "openai_compatible" && (
              <div className="mt-3 flex justify-end">
                <button
                  onClick={() => void handleAnalyzeAi()}
                  disabled={analyzing}
                  className="inline-flex items-center gap-2 rounded-lg bg-indigo-500 px-4 py-2 text-xs font-semibold text-white transition hover:bg-indigo-400 disabled:opacity-50"
                >
                  <Sparkles className="h-4 w-4" />
                  {analyzing ? "Analyse IA..." : "Analyser le résumé avec l'IA"}
                </button>
              </div>
            )}

            {aiReport && (
              <div className="mt-5 space-y-3 border-t border-indigo-500/20 pt-4">
                <div className="rounded-xl border border-indigo-500/30 bg-slate-950/70 p-4">
                  <div className="flex items-center justify-between text-xs text-indigo-300">
                    <span>
                      Rapport généré par {aiReport.provider_used} ({aiReport.model_used})
                    </span>
                  </div>
                  <p className="mt-1.5 text-sm text-slate-100">
                    {aiReport.summary}
                  </p>
                </div>
                {aiReport.findings.map((f, idx) => (
                  <FindingCard
                    key={`ai-${idx}`}
                    finding={f}
                    onJumpToRule={onJumpToRule}
                  />
                ))}
                {aiReport.raw_response && (
                  <pre className="overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs text-slate-300">
                    {aiReport.raw_response}
                  </pre>
                )}
              </div>
            )}
          </div>

          {/* Instant heuristic findings (no AI required) */}
          <div className="space-y-3">
            <h3 className="text-sm font-semibold text-slate-200">
              Diagnostic heuristique instantané (sans IA) —{" "}
              {digest.heuristic_findings.length} piste(s)
            </h3>
            {digest.heuristic_findings.length === 0 ? (
              <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
                Aucun problème majeur détecté automatiquement dans vos logs sur
                les {digest.days_analyzed} derniers jours.
              </div>
            ) : (
              digest.heuristic_findings.map((f, idx) => (
                <FindingCard
                  key={`heur-${idx}`}
                  finding={f}
                  onJumpToRule={onJumpToRule}
                />
              ))
            )}
          </div>

          {/* Ghost entries */}
          {digest.ghost_entries.length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Ghost className="h-4 w-4 text-amber-400" />
                Entrées de démarrage fantômes détectées
              </h3>
              <div className="mt-3 space-y-2">
                {digest.ghost_entries.map((g, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs"
                  >
                    <span className="font-medium text-slate-200">{g.name}</span>
                    <span className="font-mono text-rose-300">
                      Introuvable : {g.missing_target}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Raw deduplicated clusters */}
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-slate-200">
              Signatures de logs regroupées ({digest.clusters.length})
            </h3>
            {digest.clusters.map((cluster) => {
              const style = SEVERITY_STYLE[cluster.severity];
              return (
                <div
                  key={cluster.signature}
                  className={`rounded-xl border p-3.5 ${
                    cluster.known_noise
                      ? "border-slate-800/60 bg-slate-900/30 opacity-65"
                      : "border-slate-800 bg-slate-900/70"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-200">
                        {cluster.source}
                        {cluster.event_id !== null ? ` #${cluster.event_id}` : ""}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${style.classes}`}
                      >
                        {style.label}
                      </span>
                    </div>
                    <span className="rounded bg-slate-950 px-2 py-0.5 font-mono text-xs text-slate-300">
                      ×{cluster.count}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-400">
                    {cluster.sample_message}
                  </p>
                  {cluster.noise_reason && (
                    <p className="mt-1 text-xs text-slate-500">
                      ℹ {cluster.noise_reason}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
