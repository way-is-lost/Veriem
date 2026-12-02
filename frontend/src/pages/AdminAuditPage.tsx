import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { AuditChainVerifyResponse, AuditLogItem } from "../api/types";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { formatTimestamp } from "../utils/format";

function formatDetailEntries(details: Record<string, unknown>): Array<[string, string]> {
  return Object.entries(details).map(([k, v]) => {
    const raw = typeof v === "string" ? v : JSON.stringify(v);
    const short = raw.length > 28 && /^[0-9a-f-]{28,}$/i.test(raw) ? raw.slice(0, 12) : raw;
    return [k, short];
  });
}

export function AdminAuditPage() {
  const [items, setItems] = useState<AuditLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [actor, setActor] = useState("");
  const [outcome, setOutcome] = useState("");
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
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
          <span className="panel-title">{total} audit entries</span>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input
              className="input"
              style={{ width: 160 }}
              placeholder="Actor username"
              value={actor}
              onChange={(e) => setActor(e.target.value)}
            />
            <select className="select" style={{ width: 135 }} value={outcome} onChange={(e) => setOutcome(e.target.value)}>
              <option value="">All outcomes</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failed">failed</option>
              <option value="alert">alert</option>
            </select>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => void verifyChain()}>
              Verify Hash Chain
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Seq</th>
                <th>Timestamp</th>
                <th>Event</th>
                <th>Actor</th>
                <th>Outcome</th>
                <th>Entry Hash</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {items.map((row) => {
                const detailPairs = formatDetailEntries(row.details_json || {});
                const hasDetails = detailPairs.length > 0;
                const isExpanded = expandedSeq === row.seq;
                return (
                  <Fragment key={row.seq}>
                    <tr
                      className={hasDetails ? "row-clickable" : undefined}
                      onClick={() => {
                        if (hasDetails) setExpandedSeq(isExpanded ? null : row.seq);
                      }}
                    >
                      <td className="mono tabular">{row.seq}</td>
                      <td className="mono" style={{ whiteSpace: "nowrap", color: "var(--text-secondary)" }}>
                        {formatTimestamp(row.occurred_at)}
                      </td>
                      <td className="mono">{row.event_type}</td>
                      <td className="mono">{row.actor_username ? `@${row.actor_username}` : "—"}</td>
                      <td>
                        {row.outcome === "success" ? (
                          <span className="status-quiet">
                            <span className="status-dot ok" />
                            success
                          </span>
                        ) : (
                          <span className={`badge ${row.outcome === "alert" ? "badge-danger" : "badge-warn"}`}>
                            {row.outcome}
                          </span>
                        )}
                      </td>
                      <td>
                        <HashCell value={row.entry_hash} chars={10} />
                      </td>
                      <td>
                        {hasDetails ? (
                          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                            <div className="detail-chips">
                              {detailPairs.slice(0, 4).map(([k, v]) => (
                                <span key={k} className="detail-chip">
                                  {k}={v}
                                </span>
                              ))}
                            </div>
                            <span style={{ color: "var(--text-muted)", flexShrink: 0 }}>
                              {isExpanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                            </span>
                          </div>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>—</span>
                        )}
                      </td>
                    </tr>
                    {isExpanded && hasDetails && (
                      <tr>
                        <td colSpan={7} className="audit-drawer">
                          <pre className="mono" style={{ margin: 0, fontSize: 11.5, overflowX: "auto" }}>
                            {JSON.stringify(row.details_json, null, 2)}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
