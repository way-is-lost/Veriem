export function VerdictBadge({
  percentage,
  label,
  showBar = false,
}: {
  percentage: number;
  label: string;
  showBar?: boolean;
}) {
  let tone = "badge-warn";
  let barColor = "var(--warn)";
  if (label.includes("Authentic")) {
    tone = "badge-ok";
    barColor = "var(--ok)";
  } else if (label.includes("AI-Generated")) {
    tone = "badge-danger";
    barColor = "var(--danger)";
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 5 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span className="mono tabular" style={{ fontWeight: 600 }}>
          {percentage.toFixed(2)}%
        </span>
        <span className={`badge ${tone}`}>{label}</span>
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
