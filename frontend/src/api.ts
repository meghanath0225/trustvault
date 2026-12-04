import type {
  AuditLogEntry,
  AuditVerifyResult,
  DocumentShare,
  OwnedDocument,
  PermissionLevel,
  SharedDocument,
  User,
} from "./types";

let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    credentials: "include",
    ...init,
  });
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/auth/login") && !path.startsWith("/api/auth/signup") && !path.startsWith("/api/auth/me")) {
      unauthorizedHandler?.();
    }
    const detail =
      typeof data === "object" && data !== null && "detail" in data
        ? String((data as { detail: unknown }).detail)
        : `Request failed (${res.status})`;
    throw new Error(detail);
  }
  return data as T;
}

export const api = {
  me: () => apiFetch<User>("/api/auth/me"),

  signup: (email: string, full_name: string, password: string) =>
    apiFetch<User>("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, full_name, password }),
    }),

  login: (email: string, password: string) =>
    apiFetch<User>("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    }),

  logout: () =>
    apiFetch<void>("/api/auth/logout", {
      method: "POST",
    }),

  listOwned: () => apiFetch<OwnedDocument[]>("/api/documents/owned"),

  listShared: () => apiFetch<SharedDocument[]>("/api/documents/shared"),

  uploadDocument: (file: File, title?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (title && title.trim()) {
      form.append("title", title.trim());
    }
    return apiFetch<OwnedDocument>("/api/documents", {
      method: "POST",
      body: form,
    });
  },

  deleteDocument: (documentId: string) =>
    apiFetch<void>(`/api/documents/${documentId}`, {
      method: "DELETE",
    }),

  listShares: (documentId: string) =>
    apiFetch<DocumentShare[]>(`/api/documents/${documentId}/shares`),

  shareDocument: (documentId: string, email: string, permission: PermissionLevel) =>
    apiFetch<DocumentShare>(`/api/documents/${documentId}/shares`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, permission }),
    }),

  revokeShare: (documentId: string, targetUserId: string) =>
    apiFetch<void>(`/api/documents/${documentId}/shares/${targetUserId}`, {
      method: "DELETE",
    }),

  fetchViewBlob: async (documentId: string): Promise<{ blob: Blob; contentType: string }> => {
    const res = await fetch(`/api/documents/${documentId}/view`, {
      credentials: "include",
    });
    if (!res.ok) {
      let msg = `Failed to load document (${res.status})`;
      try {
        const j = await res.json();
        if (j?.detail) msg = String(j.detail);
      } catch {
        // ignore parse errors
      }
      throw new Error(msg);
    }
    const contentType = res.headers.get("Content-Type") || "application/octet-stream";
    const blob = await res.blob();
    return { blob, contentType };
  },

  listAuditLogs: (action?: string) => {
    const params = new URLSearchParams();
    if (action) params.set("action", action);
    const qs = params.toString();
    return apiFetch<AuditLogEntry[]>(`/api/audit-logs${qs ? `?${qs}` : ""}`);
  },

  getDocumentAudit: (documentId: string) =>
    apiFetch<AuditLogEntry[]>(`/api/documents/${documentId}/audit`),

  verifyAuditChain: () => apiFetch<AuditVerifyResult>("/api/audit-logs/verify"),
};
