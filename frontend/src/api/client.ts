import type {
  AdminUserListItem,
  AuditChainVerifyResponse,
  AuditLogListResponse,
  AuthMeResponse,
  UploadListResponse,
  UploadRecordItem,
  UserRole,
  UserSummary,
  VerifyReportResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

let csrfTokenMemory: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfTokenMemory = token;
}

export function getCsrfToken(): string | null {
  return csrfTokenMemory;
}

async function requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const method = (init.method ?? "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && csrfTokenMemory) {
    headers.set("X-CSRF-Token", csrfTokenMemory);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers,
    credentials: "include",
  });

  if (!res.ok) {
    let code = "request_failed";
    let detail = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      if (data?.code) code = String(data.code);
      if (data?.detail) detail = String(data.detail);
    } catch {
      // keep fallback
    }
    throw new ApiError(res.status, code, detail);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export const api = {
  login(username: string, password: string): Promise<AuthMeResponse> {
    return requestJson<AuthMeResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
  },
  logout(): Promise<void> {
    return requestJson<void>("/auth/logout", { method: "POST" });
  },
  me(): Promise<AuthMeResponse> {
    return requestJson<AuthMeResponse>("/auth/me");
  },
  changePassword(current_password: string, new_password: string): Promise<void> {
    return requestJson<void>("/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    });
  },
  uploadImage(file: File): Promise<UploadRecordItem> {
    const form = new FormData();
    form.append("file", file);
    return requestJson<UploadRecordItem>("/uploads", { method: "POST", body: form });
  },
  listUploads(params: { limit?: number; offset?: number; search?: string; verdict?: string }): Promise<UploadListResponse> {
    const qs = new URLSearchParams();
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    if (params.search) qs.set("search", params.search);
    if (params.verdict) qs.set("verdict", params.verdict);
    return requestJson<UploadListResponse>(`/uploads?${qs.toString()}`);
  },
  getUpload(id: string): Promise<UploadRecordItem> {
    return requestJson<UploadRecordItem>(`/uploads/${id}`);
  },
  verifyReport(reportJsonText: string, imageFile: File | null): Promise<VerifyReportResponse> {
    const form = new FormData();
    form.append("report_json", new Blob([reportJsonText], { type: "application/json" }), "report.json");
    if (imageFile) {
      form.append("image", imageFile);
    }
    return requestJson<VerifyReportResponse>("/verify", { method: "POST", body: form });
  },
  adminListUsers(): Promise<AdminUserListItem[]> {
    return requestJson<AdminUserListItem[]>("/admin/users");
  },
  adminCreateUser(payload: {
    username: string;
    display_name: string;
    password: string;
    role: UserRole;
    must_change_password: boolean;
  }): Promise<UserSummary> {
    return requestJson<UserSummary>("/admin/users", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  adminUpdateUser(id: string, payload: { is_active?: boolean; role?: UserRole; display_name?: string }): Promise<UserSummary> {
    return requestJson<UserSummary>(`/admin/users/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
  },
  adminResetPassword(id: string, new_password: string, must_change_password: boolean): Promise<void> {
    return requestJson<void>(`/admin/users/${id}/reset-password`, {
      method: "POST",
      body: JSON.stringify({ new_password, must_change_password }),
    });
  },
  adminListAuditLogs(params: {
    limit?: number;
    offset?: number;
    event_type?: string;
    outcome?: string;
    actor?: string;
  }): Promise<AuditLogListResponse> {
    const qs = new URLSearchParams();
    if (params.limit) qs.set("limit", String(params.limit));
    if (params.offset !== undefined) qs.set("offset", String(params.offset));
    if (params.event_type) qs.set("event_type", params.event_type);
    if (params.outcome) qs.set("outcome", params.outcome);
    if (params.actor) qs.set("actor", params.actor);
    return requestJson<AuditLogListResponse>(`/admin/audit-logs?${qs.toString()}`);
  },
  adminVerifyAuditChain(): Promise<AuditChainVerifyResponse> {
    return requestJson<AuditChainVerifyResponse>("/admin/audit-logs/verify-chain");
  },
};
