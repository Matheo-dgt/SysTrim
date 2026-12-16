import { useState } from "react";
import {
  Bot,
  CheckCircle2,
  Eye,
  EyeOff,
  RotateCcw,
  Save,
  ShieldCheck,
} from "lucide-react";
import {
  AI_PRESETS,
  DEFAULT_AI_SETTINGS,
  type AiSettings,
} from "../lib/aiSettings";
import type { AiProvider } from "../types/systrim";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Panel } from "./ui/Panel";

interface SettingsViewProps {
  settings: AiSettings;
  onSave: (next: AiSettings) => void;
}

export function SettingsView({ settings, onSave }: SettingsViewProps) {
  const [draft, setDraft] = useState<AiSettings>(settings);
  const [showKey, setShowKey] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleProviderChange = (provider: AiProvider) => {
    if (provider === "ollama") {
      setDraft((prev) => ({
        ...prev,
        provider,
        endpoint: "http://localhost:11434",
        model: "llama3.2",
      }));
    } else {
      setDraft((prev) => ({
        ...prev,
        provider,
        endpoint:
          prev.endpoint === "http://localhost:11434"
            ? "https://api.groq.com/openai/v1"
            : prev.endpoint,
        model:
          prev.model === "llama3.2" ? "openai/gpt-oss-120b" : prev.model,
      }));
    }
    setSavedNotice(false);
  };

  const applyPreset = (preset: (typeof AI_PRESETS)[number]) => {
    setDraft((prev) => ({
      ...prev,
      provider: preset.provider,
      endpoint: preset.endpoint,
      model: preset.model,
    }));
    setSavedNotice(false);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onSave({
      ...draft,
      endpoint: draft.endpoint.trim(),
      model: draft.model.trim(),
      apiKey: draft.apiKey.trim(),
    });
    setSavedNotice(true);
  };

  const handleReset = () => {
    setDraft(DEFAULT_AI_SETTINGS);
    onSave(DEFAULT_AI_SETTINGS);
    setSavedNotice(true);
  };

  return (
    <div className="space-y-6">
      <Panel className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-chassis/50 px-5 py-4">
          <div className="flex items-start gap-2.5">
            <Bot
              className="mt-0.5 h-5 w-5 shrink-0 text-cobalt"
              aria-hidden="true"
            />
            <div>
              <h2 className="text-sm font-semibold text-ink">
                Configuration du fournisseur IA
              </h2>
              <p className="mt-0.5 text-xs text-ink-muted">
                Définissez une seule fois votre moteur IA : il sera utilisé dans
                Diagnostic système et Bilan de santé.
              </p>
            </div>
          </div>

          <Badge tone="safe">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Stockage local uniquement
          </Badge>
        </div>

        <form onSubmit={handleSubmit} className="space-y-6 p-5">
          {/* Quick presets */}
          <div>
            <p className="text-xs font-medium text-ink-muted">
              Préréglages rapides
            </p>
            <div className="mt-2 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
              {AI_PRESETS.map((preset) => {
                const active =
                  draft.provider === preset.provider &&
                  draft.endpoint.trim() === preset.endpoint;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className={`rounded-md border px-3.5 py-2.5 text-left transition-colors ${
                      active
                        ? "border-cobalt bg-cobalt-soft/70 text-ink"
                        : "border-line bg-surface text-ink hover:border-line-strong hover:bg-chassis/50"
                    }`}
                  >
                    <p className="text-xs font-semibold text-ink">
                      {preset.label}
                    </p>
                    <p className="mt-0.5 text-[11px] leading-snug text-ink-muted">
                      {preset.description}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Fields */}
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="settings-ai-provider"
                className="block text-xs font-medium text-ink-muted"
              >
                Fournisseur
              </label>
              <select
                id="settings-ai-provider"
                value={draft.provider}
                onChange={(e) =>
                  handleProviderChange(e.target.value as AiProvider)
                }
                className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-xs text-ink"
              >
                <option value="ollama">Ollama (100 % local)</option>
                <option value="openai_compatible">API compatible OpenAI</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="settings-ai-model"
                className="block text-xs font-medium text-ink-muted"
              >
                Modèle
              </label>
              <input
                id="settings-ai-model"
                value={draft.model}
                onChange={(e) => {
                  setDraft((prev) => ({ ...prev, model: e.target.value }));
                  setSavedNotice(false);
                }}
                placeholder="ex: openai/gpt-oss-120b ou llama3.2"
                className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="settings-ai-endpoint"
                className="block text-xs font-medium text-ink-muted"
              >
                Adresse du serveur
              </label>
              <input
                id="settings-ai-endpoint"
                value={draft.endpoint}
                onChange={(e) => {
                  setDraft((prev) => ({ ...prev, endpoint: e.target.value }));
                  setSavedNotice(false);
                }}
                placeholder="https://api.groq.com/openai/v1"
                className="mt-1.5 w-full rounded-md border border-line-strong bg-surface px-3 py-2 font-mono text-xs text-ink"
              />
            </div>

            {draft.provider === "openai_compatible" && (
              <div className="sm:col-span-2">
                <label
                  htmlFor="settings-ai-key"
                  className="block text-xs font-medium text-ink-muted"
                >
                  Clé API
                </label>
                <div className="relative mt-1.5">
                  <input
                    id="settings-ai-key"
                    type={showKey ? "text" : "password"}
                    value={draft.apiKey}
                    onChange={(e) => {
                      setDraft((prev) => ({ ...prev, apiKey: e.target.value }));
                      setSavedNotice(false);
                    }}
                    placeholder="gsk_... ou sk-..."
                    className="w-full rounded-md border border-line-strong bg-surface py-2 pr-10 pl-3 font-mono text-xs text-ink"
                  />
                  <button
                    type="button"
                    onClick={() => setShowKey((v) => !v)}
                    aria-label={
                      showKey
                        ? "Masquer la clé API"
                        : "Afficher la clé API"
                    }
                    className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-1 text-ink-subtle hover:text-ink"
                  >
                    {showKey ? (
                      <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                  </button>
                </div>
                <p className="mt-1.5 text-[11px] text-ink-subtle">
                  Enregistrée localement dans le profil applicatif de SysTrim sur
                  ce PC. Jamais envoyée ailleurs que vers l&apos;adresse du
                  serveur configurée ci-dessus.
                </p>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={handleReset}
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              Réinitialiser par défaut
            </Button>

            <div className="flex items-center gap-3">
              {savedNotice && (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-safe">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Paramètres enregistrés
                </span>
              )}
              <Button type="submit" variant="primary" size="md">
                <Save className="h-4 w-4" aria-hidden="true" />
                Enregistrer la configuration
              </Button>
            </div>
          </div>
        </form>
      </Panel>
    </div>
  );
}
