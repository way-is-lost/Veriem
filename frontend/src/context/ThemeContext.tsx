import React, { createContext, useContext, useEffect, useState } from "react";

export type ThemeChoice = "system" | "github-light" | "catppuccin-latte" | "tokyo-night" | "kanagawa-dark";
export type ResolvedTheme = "github-light" | "catppuccin-latte" | "tokyo-night" | "kanagawa-dark";

export const THEME_OPTIONS: {
  id: ThemeChoice;
  label: string;
  mode: string;
  swatches: [string, string, string, string];
}[] = [
  {
    id: "system",
    label: "System (Auto)",
    mode: "Follows OS light/dark",
    swatches: ["#f6f8fa", "#0969da", "#1a1b26", "#7aa2f7"],
  },
  {
    id: "github-light",
    label: "GitHub Light",
    mode: "Light neutral",
    swatches: ["#f6f8fa", "#ffffff", "#1f2328", "#0969da"],
  },
  {
    id: "catppuccin-latte",
    label: "Catppuccin Latte",
    mode: "Warm daylight",
    swatches: ["#eff1f5", "#fcfcfd", "#4c4f69", "#1e66f5"],
  },
  {
    id: "tokyo-night",
    label: "Tokyo Night",
    mode: "Deep slate dark",
    swatches: ["#16161e", "#1a1b26", "#c0caf5", "#7aa2f7"],
  },
  {
    id: "kanagawa-dark",
    label: "Kanagawa Dark",
    mode: "Warm charcoal dark",
    swatches: ["#16161d", "#1f1f28", "#dcd7ba", "#7e9cd8"],
  },
];

const THEME_STORAGE_KEY = "varmint_theme";

interface ThemeContextValue {
  choice: ThemeChoice;
  resolved: ResolvedTheme;
  setChoice: (choice: ThemeChoice) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function readStoredTheme(): ThemeChoice {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (
      val === "system" ||
      val === "github-light" ||
      val === "catppuccin-latte" ||
      val === "tokyo-night" ||
      val === "kanagawa-dark"
    ) {
      return val;
    }
  } catch {
    // ignore storage errors
  }
  return "system";
}

function getSystemResolved(): ResolvedTheme {
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches) {
    return "tokyo-night";
  }
  return "github-light";
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [choice, setChoiceState] = useState<ThemeChoice>(readStoredTheme);
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(getSystemResolved);

  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!mq) return;
    const onChange = (e: MediaQueryListEvent) => {
      setSystemTheme(e.matches ? "tokyo-night" : "github-light");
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

  return (
    <ThemeContext.Provider value={{ choice, resolved, setChoice }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useTheme must be used inside ThemeProvider");
  }
  return ctx;
}
