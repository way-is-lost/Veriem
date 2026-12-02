export function VerdictBadge({
  percentage,
  label,
  showBar = false,
}: {
  percentage: number;
  label: string;
  showBar?: boolean;
}) {
  const isAi = label.includes("AI-Generated");
  const isLikelyAi = label === "Likely AI-Generated";
  const isInconclusive = label === "Inconclusive";

  let barColor = "var(--ok)";
  if (isAi) {
    barColor = isLikelyAi ? "var(--warn)" : "var(--danger)";
  } else if (isInconclusive) {
    barColor = "var(--warn)";
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span
          className="mono tabular"
          style={{
            fontWeight: 600,
            color: isAi ? (isLikelyAi ? "var(--warn)" : "var(--danger)") : "var(--text-primary)",
          }}
        >
          {percentage.toFixed(2)}%
        </span>

        {isAi ? (
          <span className={`badge ${isLikelyAi ? "badge-warn" : "badge-danger"}`}>{label}</span>
        ) : isInconclusive ? (
          <span className="status-quiet" style={{ color: "var(--warn)" }}>
            <span className="status-dot warn" />
            {label}
          </span>
        ) : (
          <span className="status-quiet">
            <span className="status-dot ok" />
            {label}
          </span>
        )}
      </div>

      {showBar && (
        <div className="verdict-bar-track" aria-label={`AI probability ${percentage.toFixed(2)}%`}>
          <div
            className="verdict-bar-fill"
            style={{ width: `${Math.max(0, Math.min(100, percentage))}%`, background: barColor }}
          />
        </div>
      )}
    </div>
  );
}
