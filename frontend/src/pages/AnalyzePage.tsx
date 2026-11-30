import { Download, FileJson, FileText, Upload } from "lucide-react";
import { DragEvent, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { AdvisoryNotice } from "../components/AdvisoryNotice";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { VerdictBadge } from "../components/VerdictBadge";

export function AnalyzePage() {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UploadRecordItem | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const handleFile = async (file: File) => {
    setError(null);
    setUploading(true);
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    const localUrl = URL.createObjectURL(file);
    setPreviewUrl(localUrl);
    try {
      const record = await api.uploadImage(file);
      setResult(record);
    } catch (err) {
      setResult(null);
      setError(err instanceof ApiError ? err.message : "Upload or detection failed.");
    } finally {
      setUploading(false);
    }
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files?.[0];
    if (f) void handleFile(f);
  };

  return (
    <>
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Submit Image for Local AI-Generation Detection</span>
          <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
            JPEG / PNG / WebP · max 15 MB · max 40 MP
          </span>
        </div>
        <div className="panel-body">
          <div
            className={`dropzone ${dragging ? "dragging" : ""}`}
            onClick={() => inputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={onDrop}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") inputRef.current?.click();
            }}
          >
            <input
              ref={inputRef}
              type="file"
              accept="image/jpeg,image/png,image/webp"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handleFile(f);
                e.target.value = "";
              }}
            />
            <Upload size={20} style={{ color: "var(--accent)", marginBottom: 6 }} />
            <div style={{ fontWeight: 600 }}>
              {uploading ? "Running local Smaug detector & encrypting..." : "Drop an image here or click to select"}
            </div>
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>
              Processed in memory, encrypted at rest with AES-256-GCM, and signed via local PKI.
            </div>
          </div>

          {error && (
            <div style={{ marginTop: 12 }}>
              <IntegrityStatus status="fail" message={error} />
            </div>
          )}
        </div>
      </div>

      {result && (
        <div className="split-grid">
          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Submitted Image Preview</span>
              <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                {result.width_px}x{result.height_px} · {result.detected_mime}
              </span>
            </div>
            <div className="panel-body">
              <div className="image-preview-frame">
                {previewUrl && <img src={previewUrl} alt={result.original_filename} />}
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Detection Verdict & Cryptographic Receipt</span>
              <Link className="btn btn-sm" to={`/records/${result.id}`}>
                Open Full Record
              </Link>
            </div>
            <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <VerdictBadge
                percentage={result.report.ai_percentage}
                label={result.report.verdict_label}
                showBar
              />

              <AdvisoryNotice text={result.report.advisory_notice} />

              <div className="kv-grid">
                <div className="kv-label">Filename</div>
                <div className="kv-value">{result.original_filename}</div>
                <div className="kv-label">Image SHA-256</div>
                <div className="kv-value">
                  <HashCell value={result.sha256_hex} />
                </div>
                <div className="kv-label">Report ID</div>
                <div className="kv-value mono">{result.report.id}</div>
                <div className="kv-label">Model Checksum</div>
                <div className="kv-value">
                  <HashCell value={result.report.model_checksum_sha256} />
                </div>
                <div className="kv-label">Signing Cert Serial</div>
                <div className="kv-value mono">{result.report.signing_cert_serial}</div>
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                <a
                  className="btn btn-primary"
                  href={`/api/v1/reports/${result.report.id}/download/json`}
                  download
                >
                  <FileJson size={14} /> Download Signed JSON
                </a>
                <a className="btn" href={`/api/v1/reports/${result.report.id}/download/pdf`} download>
                  <FileText size={14} /> <Download size={13} /> PDF Report
                </a>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
