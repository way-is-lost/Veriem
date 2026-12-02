import { Check, Copy } from "lucide-react";
import { useState } from "react";

export function HashCell({ value, chars = 12 }: { value: string; chars?: number }) {
  const [copied, setCopied] = useState(false);
  const short = value.length > chars ? value.slice(0, chars) : value;

  const copy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  };

  return (
    <span className="hash-cell" title={value}>
      <span className="mono">{short}</span>
      <button
        type="button"
        className="icon-btn"
        onClick={(e) => void copy(e)}
        aria-label={`Copy ${value}`}
        title="Copy full SHA-256"
      >
        {copied ? <Check size={12} /> : <Copy size={12} />}
      </button>
    </span>
  );
}
