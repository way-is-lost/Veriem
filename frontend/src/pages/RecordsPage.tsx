import { ExternalLink, FileJson, FileText, Search } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { VerdictBadge } from "../components/VerdictBadge";
import { useAuth } from "../context/AuthContext";

const VERDICT_OPTIONS = [
  "",
  "Very Likely Authentic",
  "Likely Authentic",
  "Inconclusive",
  "Likely AI-Generated",
  "Very Likely AI-Generated",
];

export function RecordsPage() {
  const { user } = useAuth();
  const [items, setItems] = useState<UploadRecordItem[]>([]);
  const [total, setTotal] = useState(0);
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const limit = 25;

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listUploads({ limit, offset, search: search || undefined, verdict: verdict || undefined });
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load records.");
    } finally {
      setLoading(false);
    }
  }, [limit, offset, search, verdict]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="panel">
      <div className="panel-header" style={{ flexWrap: "wrap" }}>
        <span className="panel-title">
          {user?.role === "admin" ? "All Verification Records" : "My Verification Records"} ({total})
        </span>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ position: "relative", width: 230 }}>
            <Search size={13} style={{ position: "absolute", left: 9, top: 10, color: "var(--text-muted)" }} />
            <input
              className="input"
              style={{ paddingLeft: 28 }}
              placeholder="Filename or SHA-256..."
              value={search}
              onChange={(e) => {
                setOffset(0);
                setSearch(e.target.value);
              }}
            />
          </div>
          <select
            className="select"
            style={{ width: 190 }}
            value={verdict}
            onChange={(e) => {
              setOffset(0);
              setVerdict(e.target.value);
            }}
          >
            <option value="">All Verdicts</option>
            {VERDICT_OPTIONS.filter(Boolean).map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && (
        <div className="panel-body">
          <IntegrityStatus status="fail" message={error} />
        </div>
      )}

      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Filename</th>
              {user?.role === "admin" && <th>Uploader</th>}
              <th>Image SHA-256</th>
              <th>Verdict</th>
              <th>Storage</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={7} style={{ color: "var(--text-muted)", padding: 16 }}>
                  Loading records...
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ color: "var(--text-muted)", padding: 16 }}>
                  No upload records found.
                </td>
              </tr>
            ) : (
              items.map((row) => (
                <tr key={row.id}>
                  <td className="mono" style={{ whiteSpace: "nowrap" }}>
                    {new Date(row.created_at).toISOString().replace("T", " ").slice(0, 19)}
                  </td>
                  <td>
                    <Link to={`/records/${row.id}`} style={{ fontWeight: 500 }}>
                      {row.original_filename}
                    </Link>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {row.width_px}x{row.height_px} · {(row.byte_size / 1024).toFixed(1)} KB
                    </div>
                  </td>
                  {user?.role === "admin" && <td className="mono">@{row.owner_username}</td>}
                  <td>
                    <HashCell value={row.sha256_hex} chars={8} />
                  </td>
                  <td>
                    <VerdictBadge percentage={row.report.ai_percentage} label={row.report.verdict_label} />
                  </td>
                  <td>
                    <span className="badge badge-info mono">{row.enc_alg}</span>
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6 }}>
                      <Link className="btn btn-sm" to={`/records/${row.id}`} title="Inspect">
                        <ExternalLink size={12} /> Inspect
                      </Link>
                      <a
                        className="btn btn-sm"
                        href={`/api/v1/reports/${row.report.id}/download/json`}
                        title="Signed JSON"
                      >
                        <FileJson size={12} />
                      </a>
                      <a
                        className="btn btn-sm"
                        href={`/api/v1/reports/${row.report.id}/download/pdf`}
                        title="PDF Report"
                      >
                        <FileText size={12} />
                      </a>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {total > limit && (
        <div className="panel-header" style={{ borderTop: "1px solid var(--border-subtle)", borderBottom: "none" }}>
          <span style={{ fontSize: 12, color: "var(--text-muted)" }}>
            Showing {offset + 1}–{Math.min(offset + limit, total)} of {total}
          </span>
          <div style={{ display: "flex", gap: 6 }}>
            <button className="btn btn-sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
              Previous
            </button>
            <button
              className="btn btn-sm"
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
