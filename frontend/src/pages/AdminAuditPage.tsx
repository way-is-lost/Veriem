import { ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { AuditChainVerifyResponse, AuditLogItem } from "../api/types";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";

export function AdminAuditPage() {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [actor, setActor] = useState("");
  const [outcome, setOutcome] = useState("");
  const [chainStatus, setChainStatus] = useState<AuditChainVerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const res = await api.adminListAuditLogs({
        limit: 50,
        offset: 0,
        actor: actor || undefined,
        outcome: outcome || undefined,
      });
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit log.");
    }
  }, [actor, outcome]);

  useEffect(() => {
    void load();
  }, [load]);

  const verifyChain = async () => {
    setError(null);
    try {
      setChainStatus(await api.adminVerifyAuditChain());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to verify hash chain.");
    }
  };

  return (
    <>
      {error && <IntegrityStatus status="fail" message={error} />}
      {chainStatus && (
        <IntegrityStatus
          status={chainStatus.valid ? "pass" : "fail"}
          message={
            chainStatus.valid
              ? `Audit hash chain verified across ${chainStatus.checked_count} entries.`
              : `Audit hash chain BROKEN at sequence #${chainStatus.broken_seq}!`
          }
        />
      )}

      <div className="panel">
        <div className="panel-header" style={{ flexWrap: "wrap" }}>
          <span className="panel-title">Append-Only Security Audit Log ({total})</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input
              className="input"
              style={{ width: 150 }}
              placeholder="Actor username"
              value={actor}
              onChange={(e) => setActor(e.target.value)}
            />
            <select className="select" style={{ width: 130 }} value={outcome} onChange={(e) => setOutcome(e.target.value)}>
              <option value="">All Outcomes</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failed">failed</option>
              <option value="alert">alert</option>
            </select>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => void verifyChain()}>
              <ShieldCheck size={13} /> Verify Hash Chain
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Occurred (UTC)</th>
                <th>Event Type</th>
                <th>Actor</th>
                <th>Outcome</th>
                <th>Entry Hash</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {items.map((row) => (
                <tr key={row.seq}>
                  <td className="mono tabular">{row.seq}</td>
                  <td className="mono" style={{ whiteSpace: "nowrap" }}>
                    {new Date(row.occurred_at).toISOString().replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="mono">{row.event_type}</td>
                  <td className="mono">{row.actor_username ? `@${row.actor_username}` : "—"}</td>
                  <td>
                    <span
                      className={`badge ${
                        row.outcome === "success"
                          ? "badge-ok"
                          : row.outcome === "alert"
                            ? "badge-danger"
                            : "badge-warn"
                      }`}
                    >
                      {row.outcome}
                    </span>
                  </td>
                  <td>
                    <HashCell value={row.entry_hash} chars={6} />
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", maxWidth: 320 }}>
                    {JSON.stringify(row.details_json)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
