import { Download, ExternalLink, FileJson, FileText, Loader2, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { AdvisoryNotice } from "../components/AdvisoryNotice";
import { FileDropzone } from "../components/FileDropzone";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { VerdictBadge } from "../components/VerdictBadge";
import { formatBytes, formatTimestamp } from "../utils/format";

type BatchStatus = "queued" | "analyzing" | "done" | "error";

interface BatchItem {
  localId: string;
  file: File;
  previewUrl: string;
  status: BatchStatus;
  record: UploadRecordItem | null;
  error: string | null;
}

const MAX_CONCURRENT = 2;

async function uploadWithRetry(file: File): Promise<UploadRecordItem> {
  const maxAttempts = 3;
  for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
    try {
      return await api.uploadImage(file);
    } catch (err) {
      const retryable = err instanceof ApiError && (err.status === 429 || err.status === 503);
      if (!retryable || attempt === maxAttempts - 1) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 1200 * (attempt + 1)));
    }
  }
  throw new Error("Upload failed.");
}

export function AnalyzePage() {
  const [batch, setBatch] = useState<BatchItem[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [recent, setRecent] = useState<UploadRecordItem[]>([]);
  const previewUrlsRef = useRef<Set<string>>(new Set());
  const inFlightRef = useRef<Set<string>>(new Set());

  const loadRecent = async () => {
    try {
      const res = await api.listUploads({ limit: 6, offset: 0 });
      setRecent(res.items);
    } catch {
      // ignore initial recent list failures cleanly
    }
  };

  useEffect(() => {
    void loadRecent();
    return () => {
      previewUrlsRef.current.forEach((url) => URL.revokeObjectURL(url));
      previewUrlsRef.current.clear();
    };
  }, []);

  const runQueue = async (pendingItems: BatchItem[]) => {
    const queue = [...pendingItems];
    const worker = async () => {
      while (queue.length > 0) {
        const item = queue.shift();
        if (!item || inFlightRef.current.has(item.localId)) continue;
        inFlightRef.current.add(item.localId);

        setBatch((prev) =>
          prev.map((entry) => (entry.localId === item.localId ? { ...entry, status: "analyzing" } : entry))
        );

        try {
          const record = await uploadWithRetry(item.file);
          setBatch((prev) =>
            prev.map((entry) =>
              entry.localId === item.localId ? { ...entry, status: "done", record, error: null } : entry
            )
          );
          setSelectedId((cur) => cur ?? item.localId);
        } catch (err) {
          const msg = err instanceof ApiError ? err.message : "Upload or detection failed.";
          setBatch((prev) =>
            prev.map((entry) =>
              entry.localId === item.localId ? { ...entry, status: "error", error: msg } : entry
            )
          );
        } finally {
          inFlightRef.current.delete(item.localId);
        }
      }
    };

    const workers = Array.from({ length: Math.min(MAX_CONCURRENT, queue.length) }, () => worker());
    await Promise.all(workers);
    void loadRecent();
  };

  const handleFiles = (files: File[]) => {
    if (files.length === 0) return;
    const added: BatchItem[] = files.map((file, idx) => {
      const url = URL.createObjectURL(file);
      previewUrlsRef.current.add(url);
      return {
        localId: `${Date.now()}-${idx}-${file.name}`,
        file,
        previewUrl: url,
        status: "queued",
        record: null,
        error: null,
      };
    });

    setBatch((prev) => [...added, ...prev]);
    if (!selectedId && added.length > 0) {
      setSelectedId(added[0].localId);
    }
    void runQueue(added);
  };

  const clearCompleted = () => {
    setBatch((prev) => {
      const remaining: BatchItem[] = [];
      for (const item of prev) {
        if (item.status === "queued" || item.status === "analyzing") {
          remaining.push(item);
        } else {
          URL.revokeObjectURL(item.previewUrl);
          previewUrlsRef.current.delete(item.previewUrl);
        }
      }
      if (!remaining.some((item) => item.localId === selectedId)) {
        setSelectedId(remaining[0]?.localId ?? null);
      }
      return remaining;
    });
  };

  const activeCount = batch.filter((b) => b.status === "queued" || b.status === "analyzing").length;
  const completedCount = batch.filter((b) => b.status === "done").length;
  const selectedItem = batch.find((b) => b.localId === selectedId) ?? batch.find((b) => b.record !== null) ?? null;

  return (
    <>
      <div className="panel">
        <div className="panel-body">
          <FileDropzone
            accept="image/jpeg,image/png,image/webp"
            multiple
            title="Drop images here or click to browse"
            subtitle="Supports batch selection · JPEG, PNG, or WebP · max 15 MB · max 40 MP per image"
            onFiles={handleFiles}
          />
        </div>

        {batch.length > 0 && (
          <>
            <div className="panel-header" style={{ borderTop: "1px solid var(--border-subtle)" }}>
              <span className="panel-title">
                {activeCount > 0
                  ? `Processing batch (${completedCount}/${batch.length} finished)`
                  : `Batch results (${completedCount}/${batch.length} complete)`}
              </span>
              {activeCount === 0 && (
                <button type="button" className="btn btn-sm btn-ghost" onClick={clearCompleted}>
                  <Trash2 size={13} /> Clear list
                </button>
              )}
            </div>

            <div className="batch-list">
              {batch.map((item) => (
                <div
                  key={item.localId}
                  className={`batch-row ${selectedItem?.localId === item.localId ? "selected" : ""}`}
                  onClick={() => setSelectedId(item.localId)}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 12, minWidth: 0 }}>
                    <img src={item.previewUrl} alt={item.file.name} className="thumb-40" />
                    <div style={{ minWidth: 0 }}>
                      <div
                        style={{
                          fontWeight: 500,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {item.file.name}
                      </div>
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {formatBytes(item.file.size)}
                        {item.record ? ` · ${item.record.width_px}x${item.record.height_px}` : ""}
                      </div>
                    </div>
                  </div>

                  <div style={{ display: "flex", alignItems: "center", gap: 10, flexShrink: 0 }}>
                    {item.status === "queued" && (
                      <span className="status-quiet">
                        <span className="status-dot muted" /> Queued
                      </span>
                    )}
                    {item.status === "analyzing" && (
                      <span className="status-quiet" style={{ color: "var(--accent)" }}>
                        <Loader2 size={13} /> Analyzing...
                      </span>
                    )}
                    {item.status === "error" && (
                      <span className="badge badge-danger">{item.error ?? "Failed"}</span>
                    )}
                    {item.status === "done" && item.record && (
                      <VerdictBadge
                        percentage={item.record.report.ai_percentage}
                        label={item.record.report.verdict_label}
                      />
                    )}
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      {selectedItem?.error && !selectedItem.record && (
        <IntegrityStatus status="fail" message={`${selectedItem.file.name}: ${selectedItem.error}`} />
      )}

      {selectedItem?.record && (
        <div className="split-grid">
          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">{selectedItem.record.original_filename}</span>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {selectedItem.record.width_px}x{selectedItem.record.height_px} · {selectedItem.record.detected_mime}
              </span>
            </div>
            <div className="panel-body">
              <div className="image-preview-frame">
                <img src={selectedItem.previewUrl} alt={selectedItem.record.original_filename} />
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Detection Receipt</span>
              <Link className="btn btn-sm" to={`/records/${selectedItem.record.id}`}>
                <ExternalLink size={12} /> Full Record
              </Link>
            </div>
            <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <VerdictBadge
                percentage={selectedItem.record.report.ai_percentage}
                label={selectedItem.record.report.verdict_label}
                showBar
              />

              <AdvisoryNotice text={selectedItem.record.report.advisory_notice} />

              <div className="kv-grid">
                <div className="kv-label">Image SHA-256</div>
                <div className="kv-value">
                  <HashCell value={selectedItem.record.sha256_hex} />
                </div>
                <div className="kv-label">Model Engine</div>
                <div className="kv-value mono">{selectedItem.record.report.model_name}</div>
                {selectedItem.record.report.content_domain && (
                  <>
                    <div className="kv-label">Content Domain</div>
                    <div className="kv-value mono">{selectedItem.record.report.content_domain}</div>
                  </>
                )}
                {selectedItem.record.report.provenance && (
                  <>
                    <div className="kv-label">C2PA Provenance</div>
                    <div className="kv-value">
                      {selectedItem.record.report.provenance.verified_ai_provenance
                        ? `Verified AI claim (${selectedItem.record.report.provenance.claim_generator ?? "signed manifest"})`
                        : selectedItem.record.report.provenance.c2pa_tampered
                          ? "Tampered C2PA manifest detected"
                          : "No C2PA manifest embedded"}
                    </div>
                  </>
                )}
                {selectedItem.record.report.signals && (
                  <>
                    <div className="kv-label">Signal Breakdown</div>
                    <div className="kv-value mono" style={{ fontSize: 12 }}>
                      CommFor{" "}
                      {((selectedItem.record.report.signals.commfor_frontier_2026_08_prob ?? 0) * 100).toFixed(1)}% ·
                      RAIW {((selectedItem.record.report.signals.raiw_v10_synthetic_prob ?? 0) * 100).toFixed(1)}%
                    </div>
                  </>
                )}
                <div className="kv-label">Signing Cert Serial</div>
                <div className="kv-value mono">{selectedItem.record.report.signing_cert_serial}</div>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <a
                  className="btn btn-primary btn-sm"
                  href={`/api/v1/reports/${selectedItem.record.report.id}/download/json`}
                  download
                >
                  <FileJson size={13} /> Signed JSON
                </a>
                <a
                  className="btn btn-sm"
                  href={`/api/v1/reports/${selectedItem.record.report.id}/download/pdf`}
                  download
                >
                  <FileText size={13} /> <Download size={12} /> PDF Report
                </a>
              </div>
            </div>
          </div>
        </div>
      )}

      {batch.length === 0 && recent.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Recent Analyses</span>
            <Link className="btn btn-sm" to="/records">
              View All
            </Link>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Verdict</th>
                  <th>SHA-256</th>
                  <th>Recorded</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {recent.map((row) => (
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
                    <td>
                      <VerdictBadge percentage={row.report.ai_percentage} label={row.report.verdict_label} />
                    </td>
                    <td>
                      <HashCell value={row.sha256_hex} chars={10} />
                    </td>
                    <td className="mono" style={{ whiteSpace: "nowrap", color: "var(--text-secondary)" }}>
                      {formatTimestamp(row.created_at)}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <Link className="btn btn-sm" to={`/records/${row.id}`}>
                        Inspect
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
