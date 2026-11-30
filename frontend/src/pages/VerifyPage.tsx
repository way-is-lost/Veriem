import { CheckCircle2, FileCheck2, XCircle } from "lucide-react";
import { FormEvent, useState } from "react";
import { api, ApiError } from "../api/client";
import type { VerifyCheckItem, VerifyReportResponse } from "../api/types";
import { IntegrityStatus } from "../components/IntegrityStatus";

function CheckRow({ title, check }: { title: string; check: VerifyCheckItem | null }) {
  if (!check) {
    return (
      <tr>
        <td style={{ fontWeight: 600 }}>{title}</td>
        <td>
          <span className="badge">Not Checked</span>
        </td>
        <td style={{ color: "var(--text-muted)" }}>No image file submitted for hash comparison.</td>
      </tr>
    );
  }
  return (
    <tr>
      <td style={{ fontWeight: 600 }}>{title}</td>
      <td>
        {check.passed ? (
          <span className="badge badge-ok">
            <CheckCircle2 size={12} /> PASS
          </span>
        ) : (
          <span className="badge badge-danger">
            <XCircle size={12} /> FAIL
          </span>
        )}
      </td>
      <td>{check.reason}</td>
    </tr>
  );
}

export function VerifyPage() {
  const [jsonText, setJsonText] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<VerifyReportResponse | null>(null);

  const onJsonFile = async (file: File | null) => {
    if (!file) return;
    setJsonText(await file.text());
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setVerifying(true);
    try {
      const res = await api.verifyReport(jsonText, imageFile);
      setResult(res);
    } catch (err) {
      setResult(null);
      setError(err instanceof ApiError ? err.message : "Verification request failed.");
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="split-grid">
      <form className="panel" onSubmit={onSubmit}>
        <div className="panel-header">
          <span className="panel-title">Submit Signed Report JSON & Optional Image</span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div className="field">
            <label className="field-label" htmlFor="verify-json-file">
              Load Signed Report (.json)
            </label>
            <input
              id="verify-json-file"
              type="file"
              accept="application/json,.json"
              className="input"
              onChange={(e) => void onJsonFile(e.target.files?.[0] ?? null)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor="verify-json-text">
              Signed Report JSON Payload
            </label>
            <textarea
              id="verify-json-text"
              className="textarea"
              rows={11}
              required
              placeholder='{"schema_version":"1.0","payload":{...},"signature":{...}}'
              value={jsonText}
              onChange={(e) => setJsonText(e.target.value)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor="verify-image-file">
              Original Image (optional, verifies SHA-256 match)
            </label>
            <input
              id="verify-image-file"
              type="file"
              accept="image/jpeg,image/png,image/webp"
              className="input"
              onChange={(e) => setImageFile(e.target.files?.[0] ?? null)}
            />
          </div>

          {error && <IntegrityStatus status="fail" message={error} />}

          <button type="submit" className="btn btn-primary" disabled={verifying || !jsonText.trim()}>
            <FileCheck2 size={14} /> {verifying ? "Verifying..." : "Verify Cryptographic Integrity"}
          </button>
        </div>
      </form>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Verification Result</span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {!result ? (
            <p style={{ color: "var(--text-muted)" }}>
              Submit a signed Varmint JSON report to verify CA chain & dedicated signing EKU, canonical signature
              integrity, and optional image SHA-256 digest.
            </p>
          ) : (
            <>
              <IntegrityStatus
                status={result.overall_valid ? "pass" : "fail"}
                message={
                  result.overall_valid
                    ? "VERIFIED: Report is authentic, untampered, and validly signed by the internal CA."
                    : "VERIFICATION FAILED: One or more cryptographic integrity checks failed."
                }
              />

              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Check</th>
                      <th>Status</th>
                      <th>Detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    <CheckRow title="CA Chain & Signing EKU" check={result.ca_chain} />
                    <CheckRow title="Canonical Signature" check={result.signature} />
                    <CheckRow title="Image SHA-256 Match" check={result.image_hash} />
                  </tbody>
                </table>
              </div>

              <div className="kv-grid">
                <div className="kv-label">Report ID</div>
                <div className="kv-value mono">{result.report_id ?? "—"}</div>
                <div className="kv-label">Signer Subject</div>
                <div className="kv-value mono">{result.signer_subject ?? "—"}</div>
                <div className="kv-label">Signer Serial</div>
                <div className="kv-value mono">{result.signer_serial_hex ?? "—"}</div>
                <div className="kv-label">Local DB Cross-Check</div>
                <div className="kv-value">
                  {result.local_record_match === null
                    ? "N/A (external or non-owned record)"
                    : result.local_record_match
                      ? "Matches stored local report"
                      : "Mismatch against local report"}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
