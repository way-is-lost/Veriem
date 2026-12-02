import { Download, ExternalLink, FileJson, FileText, Search } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { VerdictBadge } from "../components/VerdictBadge";
import { useAuth } from "../context/AuthContext";
import { formatBytes, formatTimestamp } from "../utils/format";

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

  const colCount = user?.role === "admin" ? 6 : 5;

  return (
    <div className="panel">
      <div className="panel-header" style={{ flexWrap: "wrap" }}>
        <span className="panel-title">
          {total} {total === 1 ? "record" : "records"}
        </span>
        <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
          <div style={{ position: "relative", width: 240 }}>
            <Search size={13} style={{ position: "absolute", left: 10, top: 11, color: "var(--text-muted)" }} />
            <input
              className="input"
              style={{ paddingLeft: 30 }}
              placeholder="Search filename or SHA-256"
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
            <option value="">All verdicts</option>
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
              <th>Image</th>
              <th>Recorded</th>
              {user?.role === "admin" && <th>Owner</th>}
              <th>SHA-256</th>
              <th>Verdict</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={colCount} style={{ color: "var(--text-muted)", padding: 18 }}>
                  Loading records...
                </td>
              </tr>
            ) : items.length === 0 ? (
              <tr>
                <td colSpan={colCount} style={{ color: "var(--text-muted)", padding: 18 }}>
                  No upload records found.
                </td>
              </tr>
            ) : (
              items.map((row) => (
                <tr key={row.id}>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <img
                        src={`/api/v1/uploads/${row.id}/thumbnail`}
                        alt=""
                        className="thumb-40"
                        loading="lazy"
                      />
                      <div>
                        <Link to={`/records/${row.id}`} style={{ fontWeight: 500 }}>
                          {row.original_filename}
                        </Link>
                        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                          {row.width_px}x{row.height_px} · {formatBytes(row.byte_size)}
                        </div>
                      </div>
                    </div>
                  </td>
                  <td className="mono" style={{ whiteSpace: "nowrap", color: "var(--text-secondary)" }}>
                    {formatTimestamp(row.created_at)}
                  </td>
                  {user?.role === "admin" && <td className="mono">@{row.owner_username}</td>}
                  <td>
                    <HashCell value={row.sha256_hex} chars={10} />
                  </td>
                  <td>
                    <VerdictBadge percentage={row.report.ai_percentage} label={row.report.verdict_label} />
                  </td>
                  <td>
                    <div style={{ display: "flex", gap: 6 }}>
                      <Link className="btn btn-sm" to={`/records/${row.id}`}>
                        <ExternalLink size={12} /> Inspect
                      </Link>
                      <a
                        className="btn btn-sm"
                        href={`/api/v1/reports/${row.report.id}/download/json`}
                        download
                      >
                        <FileJson size={12} /> JSON
                      </a>
                      <a
                        className="btn btn-sm"
                        href={`/api/v1/reports/${row.report.id}/download/pdf`}
                        download
                      >
                        <FileText size={12} /> <Download size={11} /> PDF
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
