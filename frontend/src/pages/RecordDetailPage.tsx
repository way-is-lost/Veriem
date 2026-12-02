import { ArrowLeft, Download, FileJson, FileText } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { AdvisoryNotice } from "../components/AdvisoryNotice";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { VerdictBadge } from "../components/VerdictBadge";
import { formatTimestamp } from "../utils/format";

export function RecordDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [record, setRecord] = useState<UploadRecordItem | null>(null);
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [imageIntegrityError, setImageIntegrityError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let revoked = false;
    let objUrl: string | null = null;

    (async () => {
      try {
        const rec = await api.getUpload(id);
        if (!revoked) setRecord(rec);

        const imgRes = await fetch(`/api/v1/uploads/${id}/image`, { credentials: "include" });
        if (!imgRes.ok) {
          const body = await imgRes.json().catch(() => null);
          if (!revoked) {
            setImageIntegrityError(body?.detail || `Image retrieval failed (${imgRes.status})`);
          }
          return;
        }
        const blob = await imgRes.blob();
        objUrl = URL.createObjectURL(blob);
        if (!revoked) setImageUrl(objUrl);
      } catch (err) {
        if (!revoked) setError(err instanceof ApiError ? err.message : "Failed to load record.");
      }
    })();

    return () => {
      revoked = true;
      if (objUrl) URL.revokeObjectURL(objUrl);
    };
  }, [id]);

  if (error) {
    return <IntegrityStatus status="fail" message={error} />;
  }

  if (!record) {
    return <div className="panel panel-body">Loading inspection detail...</div>;
  }

  return (
    <>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <Link className="btn btn-sm" to="/records">
          <ArrowLeft size={13} /> Back to Records
        </Link>
        <div style={{ display: "flex", gap: 8 }}>
          <a className="btn btn-primary btn-sm" href={`/api/v1/reports/${record.report.id}/download/json`} download>
            <FileJson size={13} /> Signed JSON
          </a>
          <a className="btn btn-sm" href={`/api/v1/reports/${record.report.id}/download/pdf`} download>
            <FileText size={13} /> <Download size={12} /> PDF Report
          </a>
        </div>
      </div>

      {imageIntegrityError ? (
        <IntegrityStatus status="fail" message={`ALERT: ${imageIntegrityError}`} />
      ) : imageUrl ? (
        <IntegrityStatus
          status="pass"
          message="AES-256-GCM AAD authentication tag and plaintext SHA-256 verified on retrieval."
        />
      ) : null}

      <div className="split-grid">
        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">{record.original_filename}</span>
            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {record.width_px}x{record.height_px} · {record.detected_mime}
            </span>
          </div>
          <div className="panel-body">
            <div className="image-preview-frame">
              {imageUrl ? (
                <img src={imageUrl} alt={record.original_filename} />
              ) : (
                <span style={{ color: "var(--text-muted)", fontSize: 12 }}>
                  {imageIntegrityError ? "Image unavailable due to integrity alert" : "Decrypting in memory..."}
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Forensic Verdict & Signature Metadata</span>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <VerdictBadge
              percentage={record.report.ai_percentage}
              label={record.report.verdict_label}
              showBar
            />
            <AdvisoryNotice text={record.report.advisory_notice} />

            <div className="kv-grid">
              <div className="kv-label">Upload ID</div>
              <div className="kv-value mono">{record.id}</div>
              <div className="kv-label">Report ID</div>
              <div className="kv-value mono">{record.report.id}</div>
              <div className="kv-label">Owner</div>
              <div className="kv-value">
                {record.owner_display_name} (<span className="mono">@{record.owner_username}</span>)
              </div>
              <div className="kv-label">Recorded</div>
              <div className="kv-value mono">{formatTimestamp(record.created_at)}</div>
              <div className="kv-label">Image SHA-256</div>
              <div className="kv-value">
                <HashCell value={record.sha256_hex} />
              </div>
              <div className="kv-label">Model Engine</div>
              <div className="kv-value mono">
                {record.report.model_name} ({record.report.model_version.slice(0, 14)})
              </div>
              {record.report.content_domain && (
                <>
                  <div className="kv-label">Content Domain</div>
                  <div className="kv-value mono">{record.report.content_domain}</div>
                </>
              )}
              {record.report.provenance && (
                <>
                  <div className="kv-label">C2PA Provenance</div>
                  <div className="kv-value">
                    {record.report.provenance.verified_ai_provenance
                      ? `Verified AI (${record.report.provenance.digital_source_type ?? "asserted"}, ${record.report.provenance.claim_generator ?? "signed"})`
                      : record.report.provenance.c2pa_tampered
                        ? "Tampered C2PA hash mismatch"
                        : "None embedded"}
                  </div>
                </>
              )}
              {record.report.signals && (
                <>
                  <div className="kv-label">Signal Breakdown</div>
                  <div className="kv-value mono" style={{ fontSize: 12 }}>
                    CommFor {((record.report.signals.commfor_frontier_2026_08_prob ?? 0) * 100).toFixed(2)}% · RAIW{" "}
                    {((record.report.signals.raiw_v10_synthetic_prob ?? 0) * 100).toFixed(2)}%
                    {record.report.signals.raiw_v10_provider ? ` (${record.report.signals.raiw_v10_provider})` : ""}
                  </div>
                </>
              )}
              {record.report.warnings && record.report.warnings.length > 0 && (
                <>
                  <div className="kv-label">Warnings</div>
                  <div className="kv-value mono" style={{ fontSize: 12 }}>
                    {record.report.warnings.join(", ")}
                  </div>
                </>
              )}
              <div className="kv-label">Model Manifest</div>
              <div className="kv-value">
                <HashCell value={record.report.model_checksum_sha256} />
              </div>
              <div className="kv-label">Signature Alg</div>
              <div className="kv-value mono">{record.report.signature_alg}</div>
              <div className="kv-label">Signing Cert Serial</div>
              <div className="kv-value mono">{record.report.signing_cert_serial}</div>
              <div className="kv-label">Cert Fingerprint</div>
              <div className="kv-value">
                <HashCell value={record.report.signing_cert_fingerprint_sha256} />
              </div>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
