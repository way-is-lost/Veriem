import { Check, Copy } from "lucide-react";
import { useState } from "react";

export function HashCell({ value, chars = 12 }: { value: string; chars?: number }) {
  const [copied, setCopied] = useState(false);
  const short = value.length > chars * 2 ? `${value.slice(0, chars)}...${value.slice(-6)}` : value;

  const copy = async () => {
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
        onClick={copy}
        aria-label={`Copy ${value}`}
        title="Copy full hash"
      >
        {copied ? <Check size={12} /> : <Copy size={12} />}
      </button>
    </span>
  );
}
