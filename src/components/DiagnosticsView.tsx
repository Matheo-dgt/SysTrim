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
import { Badge, type BadgeTone } from "./ui/Badge";
import { Button } from "./ui/Button";
import { EmptyState } from "./ui/EmptyState";
import { Panel } from "./ui/Panel";
import { ToastBanner } from "./ui/ToastBanner";

interface DiagnosticsViewProps {
  onJumpToRule: (ruleId: string) => void;
}

const SEVERITY_CONFIG: Record<
  Severity,
  { label: string; tone: BadgeTone; icon: typeof ShieldCheck }
> = {
  critical: { label: "Critique", tone: "danger", icon: ShieldAlert },
  warning: { label: "Avertissement", tone: "warn", icon: AlertTriangle },
  info: { label: "Information", tone: "cobalt", icon: Info },
  noise: { label: "Bruit ignoré", tone: "neutral", icon: CheckCircle2 },
};

function FindingRow({
  finding,
  onJumpToRule,
}: {
  finding: DiagnosticFinding;
  onJumpToRule: (ruleId: string) => void;
}) {
  const sev = SEVERITY_CONFIG[finding.severity];
  const Icon = sev.icon;

  return (
    <div className="px-5 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <h4 className="text-sm font-semibold text-ink">{finding.title}</h4>
          <Badge tone={sev.tone}>
            <Icon className="h-3 w-3" aria-hidden="true" />
            {sev.label}
          </Badge>
          <Badge tone="neutral">{finding.category}</Badge>
        </div>

        {finding.suggested_rule_id && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => onJumpToRule(finding.suggested_rule_id!)}
          >
            <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
            Sélectionner le correctif
          </Button>
        )}
      </div>

      <p className="mt-2 max-w-[74ch] text-sm leading-relaxed text-ink-muted">
        {finding.root_cause}
      </p>

      <div className="mt-2.5 rounded-md border border-line bg-chassis/70 px-3 py-2 font-mono text-xs text-ink-muted">
        {finding.evidence}
      </div>

      {finding.recommended_steps.length > 0 && (
        <ul className="mt-3 list-disc space-y-1 pl-5 text-xs leading-relaxed text-ink-muted">
          {finding.recommended_steps.map((step, idx) => (
            <li key={idx} className="max-w-[72ch]">
              {step}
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
      setError(`Échec de lecture des journaux système : ${String(err)}`);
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
        api_key:
          provider === "openai_compatible" && apiKey.trim()
            ? apiKey.trim()
            : null,
      };
      const report = await analyzeDiagnosticsAi(digest, config);
      setAiReport(report);
    } catch (err) {
      setError(`Échec de l'analyse IA : ${String(err)}`);
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Control bar */}
      <Panel className="p-5">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-ink">
              Analyse des journaux système et du démarrage
            </h2>
            <p className="mt-1 max-w-[66ch] text-sm leading-relaxed text-ink-muted">
              Lit les événements d&apos;erreur en lecture seule, regroupe les
              répétitions en Rust et masque automatiquement vos chemins
              utilisateur, adresses IP et e-mails.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div
              role="group"
              aria-label="Période d'analyse des journaux"
              className="inline-flex rounded-md border border-line bg-chassis p-0.5"
            >
              {[7, 30, 90].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setDays(d)}
                  aria-pressed={days === d}
                  className={`rounded px-3 py-1.5 text-xs font-medium transition-colors ${
                    days === d
                      ? "bg-surface text-ink shadow-2xs"
                      : "text-ink-muted hover:text-ink"
                  }`}
                >
                  {d} jours
                </button>
              ))}
            </div>

            <Button
              variant="primary"
              size="md"
              onClick={() => void handleScan()}
              disabled={scanning}
            >
              <Search className="h-4 w-4" aria-hidden="true" />
              {scanning ? "Analyse en cours..." : "Scanner les journaux"}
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

      {!digest && !scanning && (
        <EmptyState
          icon={<Search className="h-5 w-5" aria-hidden="true" />}
          title="Prêt à inspecter votre machine"
          description="Lancez un scan en lecture seule pour détecter les pilotes qui plantent, les services bloqués en boucle, les ralentissements au démarrage et les raccourcis orphelins."
          action={
            <Button
              variant="primary"
              size="sm"
              onClick={() => void handleScan()}
            >
              Lancer un scan sur {days} jours
            </Button>
          }
        />
      )}

      {digest && (
        <>
          {/* Unified 4-column telemetry summary strip */}
          <Panel className="grid divide-y divide-line sm:grid-cols-2 sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
            <div className="p-4">
              <p className="text-xs text-ink-muted">Événements scannés</p>
              <p className="mt-1 font-mono text-xl font-semibold text-ink tabular-nums">
                {digest.raw_event_count}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Période de {digest.days_analyzed} jours
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-ink-muted">Signatures uniques</p>
              <p className="mt-1 font-mono text-xl font-semibold text-cobalt tabular-nums">
                {digest.cluster_count}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle tabular-nums">
                {digest.ignored_noise_count} bruits bénins écartés
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-ink-muted">Entrées fantômes</p>
              <p className="mt-1 font-mono text-xl font-semibold text-warn tabular-nums">
                {digest.ghost_entries.length}
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Exécutables absents au démarrage
              </p>
            </div>
            <div className="p-4">
              <p className="text-xs text-ink-muted">Anonymisation</p>
              <p className="mt-1.5 flex items-center gap-1.5 text-sm font-semibold text-safe">
                <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                Données masquées
              </p>
              <p className="mt-0.5 text-xs text-ink-subtle">
                Chemins utilisateur, IP et e-mails
              </p>
            </div>
          </Panel>

          {/* Instant heuristic findings */}
          <section aria-labelledby="heuristics-heading">
            <div className="mb-2.5 flex items-center justify-between">
              <h3
                id="heuristics-heading"
                className="text-sm font-semibold text-ink"
              >
                Constats immédiats sans IA ({digest.heuristic_findings.length})
              </h3>
            </div>
            {digest.heuristic_findings.length === 0 ? (
              <Panel className="flex items-center gap-3 p-4 text-sm text-safe">
                <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>
                  Aucun problème critique ou répétitif détecté dans vos journaux
                  sur les {digest.days_analyzed} derniers jours.
                </span>
              </Panel>
            ) : (
              <Panel className="divide-y divide-line overflow-hidden">
                {digest.heuristic_findings.map((finding, idx) => (
                  <FindingRow
                    key={`heur-${idx}`}
                    finding={finding}
                    onJumpToRule={onJumpToRule}
                  />
                ))}
              </Panel>
            )}
          </section>

          {/* Optional AI Analysis workbench */}
          <Panel className="overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-chassis/50 px-5 py-4">
              <div className="flex items-start gap-2.5">
                <Bot
                  className="mt-0.5 h-5 w-5 shrink-0 text-cobalt"
                  aria-hidden="true"
                />
                <div>
                  <h3 className="text-sm font-semibold text-ink">
                    Analyse approfondie par IA (Ollama local ou API)
                  </h3>
                  <p className="mt-0.5 text-xs text-ink-muted">
                    Seul le résumé anonymisé est transmis. Aucune commande
                    n&apos;est exécutée automatiquement.
                  </p>
                </div>
              </div>

              <Button
                variant="secondary"
                size="sm"
                onClick={() => setShowRawJson((v) => !v)}
                aria-expanded={showRawJson}
              >
                <Code2 className="h-3.5 w-3.5" aria-hidden="true" />
                {showRawJson
                  ? "Masquer le JSON envoyé"
                  : "Inspecter le JSON envoyé"}
              </Button>
            </div>

            <div className="p-5">
              {showRawJson && (
                <pre className="mb-4 max-h-60 overflow-auto rounded-md border border-line bg-chassis p-3.5 font-mono text-xs text-ink">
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

              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <label
                    htmlFor="ai-provider"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Fournisseur
                  </label>
                  <select
                    id="ai-provider"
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
                    htmlFor="ai-endpoint"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Adresse du serveur
                  </label>
                  <input
                    id="ai-endpoint"
                    value={endpoint}
                    onChange={(e) => setEndpoint(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
                  />
                </div>

                <div>
                  <label
                    htmlFor="ai-model"
                    className="block text-xs font-medium text-ink-muted"
                  >
                    Modèle
                  </label>
                  <input
                    id="ai-model"
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                    className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
                  />
                </div>

                {provider === "openai_compatible" ? (
                  <div>
                    <label
                      htmlFor="ai-key"
                      className="block text-xs font-medium text-ink-muted"
                    >
                      Clé API (non enregistrée)
                    </label>
                    <input
                      id="ai-key"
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
                      {analyzing ? "Analyse IA..." : "Analyser avec Ollama"}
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
                    {analyzing ? "Analyse IA..." : "Lancer l'analyse IA"}
                  </Button>
                </div>
              )}
            </div>

            {aiReport && (
              <div className="border-t border-line">
                <div className="bg-cobalt-soft/60 px-5 py-4">
                  <p className="text-xs font-medium text-cobalt">
                    Synthèse générée via {aiReport.provider_used} ({aiReport.model_used})
                  </p>
                  <p className="mt-1 max-w-[74ch] text-sm leading-relaxed text-ink">
                    {aiReport.summary}
                  </p>
                </div>
                {aiReport.findings.length > 0 && (
                  <div className="divide-y divide-line">
                    {aiReport.findings.map((finding, idx) => (
                      <FindingRow
                        key={`ai-${idx}`}
                        finding={finding}
                        onJumpToRule={onJumpToRule}
                      />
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

          {/* Ghost startup entries */}
          {digest.ghost_entries.length > 0 && (
            <section aria-labelledby="ghosts-heading">
              <h3
                id="ghosts-heading"
                className="mb-2.5 flex items-center gap-2 text-sm font-semibold text-ink"
              >
                <Ghost className="h-4 w-4 text-warn" aria-hidden="true" />
                Entrées de démarrage fantômes ({digest.ghost_entries.length})
              </h3>
              <Panel className="divide-y divide-line overflow-hidden">
                {digest.ghost_entries.map((ghost, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-xs"
                  >
                    <div>
                      <span className="font-semibold text-ink">
                        {ghost.name}
                      </span>
                      <span className="ml-2 text-ink-subtle">
                        ({ghost.location})
                      </span>
                    </div>
                    <span className="font-mono text-danger">
                      Fichier introuvable : {ghost.missing_target}
                    </span>
                  </div>
                ))}
              </Panel>
            </section>
          )}

          {/* Deduplicated log clusters table */}
          <section aria-labelledby="clusters-heading">
            <h3
              id="clusters-heading"
              className="mb-2.5 text-sm font-semibold text-ink"
            >
              Signatures de journaux regroupées ({digest.clusters.length})
            </h3>
            <Panel className="divide-y divide-line overflow-hidden">
              {digest.clusters.map((cluster) => {
                const sev = SEVERITY_CONFIG[cluster.severity];
                return (
                  <div
                    key={cluster.signature}
                    className={`px-5 py-3.5 ${
                      cluster.known_noise ? "bg-chassis/45" : "bg-surface"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-ink">
                          {cluster.source}
                          {cluster.event_id !== null
                            ? ` #${cluster.event_id}`
                            : ""}
                        </span>
                        <Badge tone={sev.tone}>{sev.label}</Badge>
                      </div>
                      <Badge tone="neutral" mono>
                        {cluster.count} occ.
                      </Badge>
                    </div>
                    <p className="mt-1.5 max-w-[76ch] text-xs leading-relaxed text-ink-muted">
                      {cluster.sample_message}
                    </p>
                    {cluster.noise_reason && (
                      <p className="mt-1 text-xs text-ink-subtle">
                        Note : {cluster.noise_reason}
                      </p>
                    )}
                  </div>
                );
              })}
            </Panel>
          </section>
        </>
      )}
    </div>
  );
}
