import React, { createContext, useContext, useEffect, useState } from "react";

export type ThemeChoice = "system" | "graphite-dark" | "obsidian-dark" | "light-neutral" | "warm-paper";
export type ResolvedTheme = "graphite-dark" | "obsidian-dark" | "light-neutral" | "warm-paper";

export interface ThemeOptionSpec {
  id: ThemeChoice;
  label: string;
  mode: string;
  preview: {
    canvas: string;
    surface: string;
    sidebar: string;
    border: string;
    text: string;
    muted: string;
    accent: string;
  };
}

export const THEME_OPTIONS: ThemeOptionSpec[] = [
  {
    id: "system",
    label: "System",
    mode: "Matches your OS appearance",
    preview: {
      canvas: "#111214",
      surface: "#18191c",
      sidebar: "#f7f8f9",
      border: "#2c2f36",
      text: "#eceef2",
      muted: "#707784",
      accent: "#3b82f6",
    },
  },
  {
    id: "graphite-dark",
    label: "Graphite",
    mode: "Neutral charcoal dark",
    preview: {
      canvas: "#111214",
      surface: "#18191c",
      sidebar: "#151619",
      border: "#2c2f36",
      text: "#eceef2",
      muted: "#707784",
      accent: "#3b82f6",
    },
  },
  {
    id: "obsidian-dark",
    label: "Obsidian",
    mode: "High-contrast carbon dark",
    preview: {
      canvas: "#0a0b0c",
      surface: "#121316",
      sidebar: "#0f1013",
      border: "#262930",
      text: "#f1f3f5",
      muted: "#686f7c",
      accent: "#60a5fa",
    },
  },
  {
    id: "light-neutral",
    label: "Light",
    mode: "Crisp neutral light",
    preview: {
      canvas: "#f7f8f9",
      surface: "#ffffff",
      sidebar: "#f1f3f5",
      border: "#d8dee4",
      text: "#171a1f",
      muted: "#6e7683",
      accent: "#2563eb",
    },
  },
  {
    id: "warm-paper",
    label: "Paper",
    mode: "Warm stone light",
    preview: {
      canvas: "#f6f4f0",
      surface: "#fdfcfa",
      sidebar: "#eeebe4",
      border: "#dbd6cc",
      text: "#1f1d1a",
      muted: "#78716c",
      accent: "#1d4ed8",
    },
  },
];

const THEME_STORAGE_KEY = "veriem_theme";
const LEGACY_THEME_STORAGE_KEY = "varmint_theme";

interface ThemeContextValue {
  choice: ThemeChoice;
  resolved: ResolvedTheme;
  setChoice: (choice: ThemeChoice) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function normalizeThemeChoice(val: string | null): ThemeChoice | null {
  if (
    val === "system" ||
    val === "graphite-dark" ||
    val === "obsidian-dark" ||
    val === "light-neutral" ||
    val === "warm-paper"
  ) {
    return val;
  }
  if (val === "tokyo-night") return "graphite-dark";
  if (val === "kanagawa-dark") return "obsidian-dark";
  if (val === "github-light") return "light-neutral";
  if (val === "catppuccin-latte") return "warm-paper";
  return null;
}

function readStoredTheme(): ThemeChoice {
  try {
    const val = normalizeThemeChoice(localStorage.getItem(THEME_STORAGE_KEY));
    if (val) return val;
    const legacy = normalizeThemeChoice(localStorage.getItem(LEGACY_THEME_STORAGE_KEY));
    if (legacy) return legacy;
  } catch {
    // ignore storage errors
  }
  return "system";
}

function getSystemResolved(): ResolvedTheme {
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches) {
    return "graphite-dark";
  }
  return "light-neutral";
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [choice, setChoiceState] = useState<ThemeChoice>(readStoredTheme);
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(getSystemResolved);

  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => {
      setSystemTheme(e.matches ? "graphite-dark" : "light-neutral");
    };
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  const resolved: ResolvedTheme = choice === "system" ? systemTheme : choice;

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", resolved);
  }, [resolved]);

  const setChoice = (next: ThemeChoice) => {
    setChoiceState(next);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // ignore storage errors
    }
  };

  return <ThemeContext.Provider value={{ choice, resolved, setChoice }}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useTheme must be used inside ThemeProvider");
  }
  return ctx;
}
