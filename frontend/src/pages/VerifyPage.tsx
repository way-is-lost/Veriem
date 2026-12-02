import { CheckCircle2, FileCheck2, X, XCircle } from "lucide-react";
import { FormEvent, useState } from "react";
import { api, ApiError } from "../api/client";
import type { VerifyCheckItem, VerifyReportResponse } from "../api/types";
import { FileDropzone } from "../components/FileDropzone";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { formatBytes } from "../utils/format";

function CheckRow({ title, check }: { title: string; check: VerifyCheckItem | null }) {
  if (!check) {
    return (
      <tr>
        <td style={{ fontWeight: 600 }}>{title}</td>
        <td>
          <span className="status-quiet">
            <span className="status-dot muted" />
            Not Checked
          </span>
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
  const [jsonFileName, setJsonFileName] = useState<string | null>(null);
  const [jsonText, setJsonText] = useState("");
  const [imageFile, setImageFile] = useState<File | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<VerifyReportResponse | null>(null);

  const onJsonFiles = async (files: File[]) => {
    const file = files[0];
    if (!file) return;
    setJsonFileName(file.name);
    setJsonText(await file.text());
  };

  const onImageFiles = (files: File[]) => {
    const file = files[0];
    if (file) setImageFile(file);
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
          <span className="panel-title">Report & Image Input</span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="field">
            <span className="field-label">Signed Report (.json)</span>
            <FileDropzone
              accept="application/json,.json"
              compact
              title={jsonFileName ? `Loaded: ${jsonFileName}` : "Drop signed report JSON or click to select"}
              rightMeta="Choose JSON"
              onFiles={(files) => void onJsonFiles(files)}
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor="verify-json-text">
              Signed Report JSON Payload
            </label>
            <textarea
              id="verify-json-text"
              className="textarea"
              rows={10}
              required
              placeholder="Paste a signed Veriem JSON report or drop a .json file above"
              value={jsonText}
              onChange={(e) => setJsonText(e.target.value)}
            />
          </div>

          <div className="field">
            <span className="field-label">Original Image (optional, checks SHA-256 match)</span>
            <FileDropzone
              accept="image/jpeg,image/png,image/webp"
              compact
              title={imageFile ? `${imageFile.name} (${formatBytes(imageFile.size)})` : "Drop original image to compare SHA-256"}
              rightMeta="Choose Image"
              onFiles={onImageFiles}
            />
            {imageFile && (
              <div>
                <span className="file-chip">
                  <span className="mono">{imageFile.name}</span>
                  <button
                    type="button"
                    className="icon-btn"
                    onClick={() => setImageFile(null)}
                    aria-label="Remove selected image"
                  >
                    <X size={12} />
                  </button>
                </span>
              </div>
            )}
          </div>

          {error && <IntegrityStatus status="fail" message={error} />}

          <div>
            <button type="submit" className="btn btn-primary" disabled={verifying || !jsonText.trim()}>
              <FileCheck2 size={14} /> {verifying ? "Verifying..." : "Verify Integrity"}
            </button>
          </div>
        </div>
      </form>

      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Verification Breakdown</span>
        </div>
        <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {!result ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              <p style={{ color: "var(--text-secondary)", fontSize: 12.5 }}>
                Independent checks performed when you run verification:
              </p>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Check</th>
                      <th>Expected Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td style={{ fontWeight: 500 }}>CA Chain & Signing EKU</td>
                      <td style={{ color: "var(--text-muted)" }}>
                        Cert chains to Internal Root CA with Report-Signing EKU (rejects TLS certs)
                      </td>
                    </tr>
                    <tr>
                      <td style={{ fontWeight: 500 }}>Canonical Signature</td>
                      <td style={{ color: "var(--text-muted)" }}>
                        ECDSA-P256-SHA256 matches RFC 8785 canonical JSON payload
                      </td>
                    </tr>
                    <tr>
                      <td style={{ fontWeight: 500 }}>Image SHA-256 Match</td>
                      <td style={{ color: "var(--text-muted)" }}>
                        Optional image digest matches signed payload record
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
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
