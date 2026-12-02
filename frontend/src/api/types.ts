export type UserRole = "staff" | "admin";

export interface UserSummary {
  id: string;
  username: string;
  display_name: string;
  role: UserRole;
  is_active: boolean;
  must_change_password: boolean;
  created_at: string;
}

export interface AuthMeResponse {
  user: UserSummary;
  csrf_token: string;
  session_expires_at: string;
  session_idle_ttl_seconds: number;
  root_ca_fingerprint_sha256: string | null;
}

export interface ReportSummary {
  id: string;
  ai_probability: number;
  ai_percentage: number;
  verdict_label: string;
  thresholds_json: Record<string, number>;
  advisory_notice: string;
  model_name: string;
  model_version: string;
  model_checksum_sha256: string;
  signature_alg: string;
  signature_b64: string;
  signing_cert_serial: string;
  signing_cert_fingerprint_sha256: string;
  created_at: string;
  content_domain?: string | null;
  provenance?: {
    c2pa_present?: boolean;
    c2pa_signature_valid?: boolean;
    c2pa_hash_valid?: boolean;
    c2pa_tampered?: boolean;
    c2pa_ai_asserted?: boolean;
    verified_ai_provenance?: boolean;
    digital_source_type?: string | null;
    claim_generator?: string | null;
    validation_errors?: string[];
    raw_ai_markers?: string[];
    exif_camera?: string | null;
    watermark_truth?: string;
  } | null;
  signals?: {
    commfor_frontier_2026_08_prob?: number;
    raiw_v10_synthetic_prob?: number;
    raiw_v10_provider?: string | null;
    raiw_v10_provider_confidence?: number | null;
    pixel_fusion_prob?: number;
    models_agreed_ai?: boolean;
    domain_metrics?: Record<string, unknown>;
  } | null;
  warnings?: string[];
}

export interface UploadRecordItem {
  id: string;
  owner_id: string;
  owner_username: string;
  owner_display_name: string;
  original_filename: string;
  detected_mime: string;
  byte_size: number;
  width_px: number;
  height_px: number;
  sha256_hex: string;
  enc_alg: string;
  created_at: string;
  report: ReportSummary;
}

export interface UploadListResponse {
  items: UploadRecordItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface VerifyCheckItem {
  passed: boolean;
  reason: string;
}

export interface VerifyReportResponse {
  overall_valid: boolean;
  ca_chain: VerifyCheckItem;
  signature: VerifyCheckItem;
  image_hash: VerifyCheckItem | null;
  report_id: string | null;
  upload_id: string | null;
  signer_subject: string | null;
  signer_serial_hex: string | null;
  signer_fingerprint_sha256: string | null;
  local_record_match: boolean | null;
  parsed_payload: Record<string, unknown> | null;
}

export interface AdminUserListItem extends UserSummary {
  failed_login_count: number;
  locked_until: string | null;
  upload_count: number;
  active_session_count: number;
}

export interface AuditLogItem {
  seq: number;
  event_id: string;
  occurred_at: string;
  event_type: string;
  actor_user_id: string | null;
  actor_username: string | null;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  outcome: string;
  details_json: Record<string, unknown>;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditLogListResponse {
  items: AuditLogItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditChainVerifyResponse {
  valid: boolean;
  checked_count: number;
  broken_seq: number | null;
}
