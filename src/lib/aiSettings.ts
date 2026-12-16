import type { AiConfig, AiProvider } from "../types/systrim";

export interface AiSettings {
  provider: AiProvider;
  endpoint: string;
  model: string;
  apiKey: string;
}

export interface AiPreset {
  id: string;
  label: string;
  description: string;
  provider: AiProvider;
  endpoint: string;
  model: string;
}

export const AI_PRESETS: AiPreset[] = [
  {
    id: "ollama",
    label: "Ollama (Local)",
    description: "100 % hors-ligne, aucune donnée ne quitte le PC",
    provider: "ollama",
    endpoint: "http://localhost:11434",
    model: "llama3.2",
  },
  {
    id: "groq",
    label: "Groq (Gratuit)",
    description: "Ultra rapide, API compatible OpenAI (clé gsk_...)",
    provider: "openai_compatible",
    endpoint: "https://api.groq.com/openai/v1",
    model: "openai/gpt-oss-120b",
  },
  {
    id: "gemini",
    label: "Google Gemini",
    description: "Google AI Studio (clé AIza...)",
    provider: "openai_compatible",
    endpoint: "https://generativelanguage.googleapis.com/v1beta/openai",
    model: "gemini-2.5-flash",
  },
  {
    id: "openai",
    label: "OpenAI",
    description: "API officielle OpenAI (clé sk-...)",
    provider: "openai_compatible",
    endpoint: "https://api.openai.com/v1",
    model: "gpt-4o-mini",
  },
];

const STORAGE_KEY = "systrim.ai.settings.v1";

export const DEFAULT_AI_SETTINGS: AiSettings = {
  provider: "ollama",
  endpoint: "http://localhost:11434",
  model: "llama3.2",
  apiKey: "",
};

export function loadAiSettings(): AiSettings {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_AI_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<AiSettings>;
    return {
      provider:
        parsed.provider === "openai_compatible"
          ? "openai_compatible"
          : "ollama",
      endpoint:
        typeof parsed.endpoint === "string" && parsed.endpoint.trim()
          ? parsed.endpoint
          : DEFAULT_AI_SETTINGS.endpoint,
      model:
        typeof parsed.model === "string" && parsed.model.trim()
          ? parsed.model
          : DEFAULT_AI_SETTINGS.model,
      apiKey: typeof parsed.apiKey === "string" ? parsed.apiKey : "",
    };
  } catch {
    return DEFAULT_AI_SETTINGS;
  }
}

export function saveAiSettings(settings: AiSettings): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // Ignore storage quota / private mode errors
  }
}

export function toAiConfig(settings: AiSettings): AiConfig {
  return {
    provider: settings.provider,
    endpoint: settings.endpoint.trim(),
    model: settings.model.trim(),
    api_key:
      settings.provider === "openai_compatible" && settings.apiKey.trim()
        ? settings.apiKey.trim()
        : null,
  };
}

export function aiProviderDisplayName(provider: AiProvider): string {
  return provider === "ollama" ? "Ollama (Local)" : "API compatible OpenAI";
}
