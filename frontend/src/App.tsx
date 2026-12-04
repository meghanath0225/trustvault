import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, setUnauthorizedHandler } from "./api";
import type {
  AuditLogEntry,
  AuditVerifyResult,
  DocumentShare,
  OwnedDocument,
  PermissionLevel,
  SharedDocument,
  User,
} from "./types";

type Tab = "owned" | "shared" | "audit";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function actionBadgeClass(action: string): string {
  if (action === "upload" || action === "share" || action === "login") return "badge-green";
  if (action === "revoke" || action === "delete") return "badge-amber";
  if (action === "access_denied" || action === "login_failed") return "badge-red";
  if (action === "view" || action === "download") return "badge-blue";
  return "badge-slate";
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authMode, setAuthMode] = useState<"login" | "signup">("login");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);

  const [tab, setTab] = useState<Tab>("owned");
  const [ownedDocs, setOwnedDocs] = useState<OwnedDocument[]>([]);
  const [sharedDocs, setSharedDocs] = useState<SharedDocument[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditFilter, setAuditFilter] = useState("");
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  const [bannerError, setBannerError] = useState<string | null>(null);
  const [bannerSuccess, setBannerSuccess] = useState<string | null>(null);

  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadTitle, setUploadTitle] = useState("");
  const [uploading, setUploading] = useState(false);

  // Share modal state
  const [shareDoc, setShareDoc] = useState<OwnedDocument | null>(null);
  const [shares, setShares] = useState<DocumentShare[]>([]);
  const [shareEmail, setShareEmail] = useState("");
  const [sharePermission, setSharePermission] = useState<PermissionLevel>("view");
  const [lastShareInfo, setLastShareInfo] = useState<{
    token: string;
    permission: PermissionLevel;
  } | null>(null);
  const [shareModalError, setShareModalError] = useState<string | null>(null);

  // Document audit modal state
  const [docAuditTarget, setDocAuditTarget] = useState<OwnedDocument | null>(null);
  const [docAuditRows, setDocAuditRows] = useState<AuditLogEntry[]>([]);

  // Secure preview modal state
  const [previewDoc, setPreviewDoc] = useState<{
    title: string;
    contentType: string;
    text?: string;
    objectUrl?: string;
  } | null>(null);

  const loadSession = useCallback(async () => {
    try {
      const me = await api.me();
      setUser(me);
    } catch {
      setUser(null);
    } finally {
      setAuthLoading(false);
    }
  }, []);

  const refreshData = useCallback(async () => {
    if (!user) return;
    try {
      const [owned, shared] = await Promise.all([api.listOwned(), api.listShared()]);
      setOwnedDocs(owned);
      setSharedDocs(shared);
      if (tab === "audit") {
        const logs = await api.listAuditLogs(auditFilter || undefined);
        setAuditLogs(logs);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load documents");
    }
  }, [user, tab, auditFilter]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setShareDoc(null);
      setDocAuditTarget(null);
      setPreviewDoc((prev) => {
        if (prev?.objectUrl) URL.revokeObjectURL(prev.objectUrl);
        return null;
      });
      setAuthError("Your session ended or changed in another tab. Please sign in again.");
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    loadSession();
  }, [loadSession]);

  useEffect(() => {
    const onFocus = () => {
      if (user) {
        api.me().then((me) => {
          if (me.id !== user.id) {
            setUser(me);
          }
        }).catch(() => {
          setUser(null);
          setShareDoc(null);
          setDocAuditTarget(null);
        });
      }
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [user]);

  useEffect(() => {
    refreshData();
  }, [refreshData]);

  useEffect(() => {
    return () => {
      if (previewDoc?.objectUrl) {
        URL.revokeObjectURL(previewDoc.objectUrl);
      }
    };
  }, [previewDoc]);

  const handleAuthSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const loggedIn =
        authMode === "login"
          ? await api.login(email, password)
          : await api.signup(email, fullName, password);
      setUser(loggedIn);
      setPassword("");
      setBannerError(null);
      setBannerSuccess(null);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
    }
  };

  const handleLogout = async () => {
    await api.logout();
    setUser(null);
    setOwnedDocs([]);
    setSharedDocs([]);
    setAuditLogs([]);
    setVerifyResult(null);
  };

  const handleUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!uploadFile) return;
    setUploading(true);
    setBannerError(null);
    setBannerSuccess(null);
    try {
      const created = await api.uploadDocument(uploadFile, uploadTitle);
      setUploadFile(null);
      setUploadTitle("");
      const fileInput = document.getElementById("upload-file-input") as HTMLInputElement | null;
      if (fileInput) fileInput.value = "";
      setBannerSuccess(`Uploaded "${created.title}" privately.`);
      await refreshData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  const handleDeleteDoc = async (doc: OwnedDocument) => {
    if (!window.confirm(`Delete "${doc.title}"? All active shares will be revoked immediately.`)) {
      return;
    }
    setBannerError(null);
    setBannerSuccess(null);
    try {
      await api.deleteDocument(doc.id);
      setBannerSuccess(`Deleted "${doc.title}". Audit trail retained.`);
      await refreshData();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const openShareModal = async (doc: OwnedDocument) => {
    setShareDoc(doc);
    setShareEmail("");
    setSharePermission("view");
    setLastShareInfo(null);
    setShareModalError(null);
    setBannerError(null);
    try {
      const list = await api.listShares(doc.id);
      setShares(list);
    } catch (err) {
      setShareModalError(err instanceof Error ? err.message : "Failed to load shares");
    }
  };

  const handleGrantShare = async (e: FormEvent) => {
    e.preventDefault();
    if (!shareDoc) return;
    setShareModalError(null);
    setBannerError(null);
    setBannerSuccess(null);
    try {
      const created = await api.shareDocument(shareDoc.id, shareEmail, sharePermission);
      setShareEmail("");
      setLastShareInfo(
        created.share_token
          ? { token: created.share_token, permission: created.permission }
          : null
      );
      const list = await api.listShares(shareDoc.id);
      setShares(list);
      await refreshData();
    } catch (err) {
      setShareModalError(err instanceof Error ? err.message : "Failed to share document");
    }
  };

  const handleRevokeShare = async (targetUserId: string, targetEmail: string) => {
    if (!shareDoc) return;
    setShareModalError(null);
    setBannerError(null);
    try {
      await api.revokeShare(shareDoc.id, targetUserId);
      setLastShareInfo(null);
      setBannerSuccess(`Revoked access for ${targetEmail} immediately.`);
      const list = await api.listShares(shareDoc.id);
      setShares(list);
      await refreshData();
    } catch (err) {
      setShareModalError(err instanceof Error ? err.message : "Failed to revoke access");
    }
  };

  const openDocAudit = async (doc: OwnedDocument) => {
    setDocAuditTarget(doc);
    try {
      const rows = await api.getDocumentAudit(doc.id);
      setDocAuditRows(rows);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to load document audit");
    }
  };

  const handlePreview = async (docId: string, title: string) => {
    setBannerError(null);
    try {
      const { blob, contentType } = await api.fetchViewBlob(docId);
      if (contentType.startsWith("text/") || contentType === "application/json") {
        const text = await blob.text();
        setPreviewDoc({ title, contentType, text });
      } else {
        const objectUrl = URL.createObjectURL(blob);
        setPreviewDoc({ title, contentType, objectUrl });
      }
      if (tab === "audit") {
        const logs = await api.listAuditLogs(auditFilter || undefined);
        setAuditLogs(logs);
      }
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Cannot view document");
    }
  };

  const closePreview = () => {
    if (previewDoc?.objectUrl) {
      URL.revokeObjectURL(previewDoc.objectUrl);
    }
    setPreviewDoc(null);
  };

  const handleVerifyChain = async () => {
    setBannerError(null);
    try {
      const res = await api.verifyAuditChain();
      setVerifyResult(res);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Verification failed");
    }
  };

  if (authLoading) {
    return <div className="auth-shell">Loading TrustVault…</div>;
  }

  if (!user) {
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <div className="brand-row">
            <div className="brand-icon">TV</div>
            <div className="brand-title">TrustVault</div>
          </div>
          <p className="subtitle">
            Zero-trust confidential document sharing with server-enforced access control and a tamper-evident audit trail.
          </p>

          <div className="tab-strip">
            <button
              type="button"
              className={`tab-btn ${authMode === "login" ? "active" : ""}`}
              onClick={() => {
                setAuthMode("login");
                setAuthError(null);
              }}
            >
              Sign In
            </button>
            <button
              type="button"
              className={`tab-btn ${authMode === "signup" ? "active" : ""}`}
              onClick={() => {
                setAuthMode("signup");
                setAuthError(null);
              }}
            >
              Create Account
            </button>
          </div>

          {authError && <div className="alert alert-error">{authError}</div>}

          <form onSubmit={handleAuthSubmit}>
            {authMode === "signup" && (
              <div className="field">
                <label htmlFor="full-name">Full Name</label>
                <input
                  id="full-name"
                  className="input"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                  placeholder="Alice Chen"
                />
              </div>
            )}
            <div className="field">
              <label htmlFor="email">Email</label>
              <input
                id="email"
                type="email"
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                placeholder="alice@company.com"
              />
            </div>
            <div className="field">
              <label htmlFor="password">Password</label>
              <input
                id="password"
                type="password"
                className="input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={authMode === "signup" ? 8 : 1}
                placeholder={authMode === "signup" ? "At least 8 characters" : "••••••••"}
              />
            </div>
            <button type="submit" className="btn btn-primary w-full">
              {authMode === "login" ? "Sign In" : "Create Account"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-row" style={{ marginBottom: 0 }}>
          <div className="brand-icon">TV</div>
          <div>
            <div className="brand-title">TrustVault</div>
            <div style={{ fontSize: "0.78rem", color: "var(--muted)" }}>
              Private-by-default document vault
            </div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <div className="user-pill">
            <span>{user.full_name}</span>
            <span style={{ color: "var(--muted)" }}>({user.email})</span>
            <span className="badge badge-blue">{user.role}</span>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
            Log out
          </button>
        </div>
      </header>

      {bannerError && <div className="alert alert-error">{bannerError}</div>}
      {bannerSuccess && <div className="alert alert-success">{bannerSuccess}</div>}

      <nav className="nav-tabs">
        <button
          type="button"
          className={`nav-tab ${tab === "owned" ? "active" : ""}`}
          onClick={() => {
            setTab("owned");
            setBannerError(null);
            setBannerSuccess(null);
          }}
        >
          My Documents ({ownedDocs.length})
        </button>
        <button
          type="button"
          className={`nav-tab ${tab === "shared" ? "active" : ""}`}
          onClick={() => {
            setTab("shared");
            setBannerError(null);
            setBannerSuccess(null);
          }}
        >
          Shared With Me ({sharedDocs.length})
        </button>
        <button
          type="button"
          className={`nav-tab ${tab === "audit" ? "active" : ""}`}
          onClick={() => {
            setTab("audit");
            setBannerError(null);
            setBannerSuccess(null);
          }}
        >
          Audit Trail
        </button>
      </nav>

      {tab === "owned" && (
        <>
          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Upload Confidential Document</h2>
              <span className="badge badge-slate">Private by default</span>
            </div>
            <form onSubmit={handleUpload} className="upload-row">
              <div>
                <label style={{ display: "block", fontSize: "0.82rem", color: "var(--muted)", marginBottom: 6 }}>
                  File (max 10 MB)
                </label>
                <input
                  id="upload-file-input"
                  type="file"
                  className="input"
                  onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                  required
                />
              </div>
              <div>
                <label style={{ display: "block", fontSize: "0.82rem", color: "var(--muted)", marginBottom: 6 }}>
                  Document Title (optional)
                </label>
                <input
                  type="text"
                  className="input"
                  placeholder="Q4 Board Memo"
                  value={uploadTitle}
                  onChange={(e) => setUploadTitle(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={uploading || !uploadFile}>
                {uploading ? "Uploading…" : "Upload"}
              </button>
            </form>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2 className="panel-title">Owned by Me</h2>
            </div>
            {ownedDocs.length === 0 ? (
              <div className="empty-state">No documents uploaded yet. Files you upload are private until shared.</div>
            ) : (
              <div className="doc-list">
                {ownedDocs.map((doc) => (
                  <div key={doc.id} className="doc-card">
                    <div className="doc-meta">
                      <div className="doc-name">{doc.title}</div>
                      <div className="doc-sub">
                        <span>{doc.original_filename}</span>
                        <span>{formatBytes(doc.size_bytes)}</span>
                        <span className="mono">sha256:{doc.sha256.slice(0, 12)}…</span>
                        {doc.active_share_count === 0 ? (
                          <span className="badge badge-slate">Private</span>
                        ) : (
                          <span className="badge badge-green">
                            Shared ({doc.active_share_count})
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="doc-actions">
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => handlePreview(doc.id, doc.title)}
                      >
                        View
                      </button>
                      <a
                        className="btn btn-secondary btn-sm"
                        href={`/api/documents/${doc.id}/download`}
                      >
                        Download
                      </a>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => openShareModal(doc)}
                      >
                        Share / Revoke
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => openDocAudit(doc)}
                      >
                        Audit
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => handleDeleteDoc(doc)}
                      >
                        Delete
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}

      {tab === "shared" && (
        <section className="panel">
          <div className="panel-header">
            <h2 className="panel-title">Shared With Me</h2>
          </div>
          {sharedDocs.length === 0 ? (
            <div className="empty-state">No documents have been shared with your account.</div>
          ) : (
            <div className="doc-list">
              {sharedDocs.map((doc) => (
                <div key={doc.id} className="doc-card">
                  <div className="doc-meta">
                    <div className="doc-name">{doc.title}</div>
                    <div className="doc-sub">
                      <span>Owner: {doc.owner_name} ({doc.owner_email})</span>
                      <span>{formatBytes(doc.size_bytes)}</span>
                      <span
                        className={`badge ${
                          doc.permission === "download" ? "badge-green" : "badge-amber"
                        }`}
                      >
                        {doc.permission === "download" ? "Can Download" : "View Only"}
                      </span>
                    </div>
                  </div>
                  <div className="doc-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => handlePreview(doc.id, doc.title)}
                    >
                      View
                    </button>
                    {doc.permission === "download" && (
                      <a
                        className="btn btn-primary btn-sm"
                        href={`/api/documents/${doc.id}/download`}
                      >
                        Download
                      </a>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {tab === "audit" && (
        <section className="panel">
          <div className="panel-header">
            <div>
              <h2 className="panel-title">Append-Only Audit Trail</h2>
              <div style={{ fontSize: "0.82rem", color: "var(--muted)", marginTop: 4 }}>
                {user.role === "admin"
                  ? "Admin view: showing all recorded security events"
                  : "Showing immutable events for your documents and account sign-ins"}
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              <select
                className="select"
                style={{ width: "auto" }}
                value={auditFilter}
                onChange={(e) => setAuditFilter(e.target.value)}
              >
                <option value="">All actions</option>
                <option value="upload">upload</option>
                <option value="share">share</option>
                <option value="revoke">revoke</option>
                <option value="view">view</option>
                <option value="download">download</option>
                <option value="delete">delete</option>
                <option value="access_denied">access_denied</option>
                <option value="login">login</option>
                <option value="signup">signup</option>
                <option value="logout">logout</option>
              </select>
              <button type="button" className="btn btn-primary btn-sm" onClick={handleVerifyChain}>
                Verify Hash Chain
              </button>
            </div>
          </div>

          {verifyResult && (
            <div className={`alert ${verifyResult.valid ? "alert-success" : "alert-error"}`}>
              {verifyResult.valid
                ? `Hash chain intact: verified ${verifyResult.checked_entries}/${verifyResult.total_entries} entries.`
                : `Tampering detected at seq #${verifyResult.broken_at_seq}: ${verifyResult.reason}`}
            </div>
          )}

          {auditLogs.length === 0 ? (
            <div className="empty-state">No audit entries recorded yet for your documents.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Timestamp (UTC)</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Document</th>
                    <th>Target / Permission</th>
                    <th>Entry Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.map((row) => (
                    <tr key={row.id}>
                      <td className="mono">#{row.seq}</td>
                      <td className="mono">{row.created_at_iso}</td>
                      <td>{row.actor_email}</td>
                      <td>
                        <span className={`badge ${actionBadgeClass(row.action)}`}>
                          {row.action}
                        </span>
                      </td>
                      <td>
                        {row.document_title || "—"}
                        {row.document_id && (
                          <div className="mono" style={{ color: "var(--muted)" }}>
                            {row.document_id.slice(0, 8)}…
                          </div>
                        )}
                      </td>
                      <td>
                        {row.target_email || "—"}
                        {row.permission && (
                          <span className="badge badge-slate" style={{ marginLeft: 6 }}>
                            {row.permission}
                          </span>
                        )}
                      </td>
                      <td className="mono" title={row.entry_hash}>
                        {row.entry_hash.slice(0, 14)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {shareDoc && (
        <div className="modal-backdrop" onClick={() => setShareDoc(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">Share Access — {shareDoc.title}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShareDoc(null)}>
                Close
              </button>
            </div>

            {shareModalError && <div className="alert alert-error">{shareModalError}</div>}

            <form onSubmit={handleGrantShare} style={{ display: "grid", gridTemplateColumns: "1fr auto auto", gap: 8, marginBottom: 16 }}>
              <input
                type="email"
                className="input"
                placeholder="colleague@company.com"
                value={shareEmail}
                onChange={(e) => setShareEmail(e.target.value)}
                required
              />
              <select
                className="select"
                value={sharePermission}
                onChange={(e) => setSharePermission(e.target.value as PermissionLevel)}
              >
                <option value="view">View only</option>
                <option value="download">View & Download</option>
              </select>
              <button type="submit" className="btn btn-primary">
                Grant
              </button>
            </form>

            {lastShareInfo && (
              <div className="alert alert-success">
                User-bound share link created (enforces login & instant revocation):
                <div className="mono" style={{ marginTop: 6, wordBreak: "break-all" }}>
                  {window.location.origin}/api/shares/{lastShareInfo.token}/
                  {lastShareInfo.permission === "download" ? "download" : "view"}
                </div>
              </div>
            )}

            <h4 style={{ margin: "12px 0 8px", fontSize: "0.92rem", color: "var(--muted)" }}>
              Active Shares ({shares.length})
            </h4>
            {shares.length === 0 ? (
              <div className="empty-state">No active shares. This document is currently private.</div>
            ) : (
              <div className="doc-list">
                {shares.map((s) => (
                  <div key={s.id} className="doc-card" style={{ padding: 10 }}>
                    <div>
                      <div style={{ fontWeight: 600 }}>{s.shared_with_name}</div>
                      <div className="doc-sub">
                        <span>{s.shared_with_email}</span>
                        <span className={`badge ${s.permission === "download" ? "badge-green" : "badge-amber"}`}>
                          {s.permission}
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleRevokeShare(s.shared_with_user_id, s.shared_with_email)}
                    >
                      Revoke
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {docAuditTarget && (
        <div className="modal-backdrop" onClick={() => setDocAuditTarget(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <h3 className="panel-title">Audit Trail — {docAuditTarget.title}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setDocAuditTarget(null)}>
                Close
              </button>
            </div>
            {docAuditRows.length === 0 ? (
              <div className="empty-state">No entries found.</div>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>When</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Target</th>
                    </tr>
                  </thead>
                  <tbody>
                    {docAuditRows.map((row) => (
                      <tr key={row.id}>
                        <td className="mono">#{row.seq}</td>
                        <td className="mono">{row.created_at_iso}</td>
                        <td>{row.actor_email}</td>
                        <td>
                          <span className={`badge ${actionBadgeClass(row.action)}`}>{row.action}</span>
                        </td>
                        <td>
                          {row.target_email || "—"}
                          {row.permission ? ` (${row.permission})` : ""}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {previewDoc && (
        <div className="modal-backdrop" onClick={closePreview}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="panel-header">
              <div>
                <h3 className="panel-title">{previewDoc.title}</h3>
                <div className="mono" style={{ color: "var(--muted)", marginTop: 2 }}>
                  Served safely as {previewDoc.contentType}
                </div>
              </div>
              <button type="button" className="btn btn-secondary btn-sm" onClick={closePreview}>
                Close
              </button>
            </div>
            <div className="preview-box">
              {previewDoc.text !== undefined ? (
                <pre className="preview-pre">{previewDoc.text}</pre>
              ) : previewDoc.contentType.startsWith("image/") && previewDoc.objectUrl ? (
                <img className="preview-img" src={previewDoc.objectUrl} alt={previewDoc.title} />
              ) : previewDoc.contentType === "application/pdf" && previewDoc.objectUrl ? (
                <iframe className="preview-frame" src={previewDoc.objectUrl} title={previewDoc.title} />
              ) : (
                <div className="empty-state">
                  Binary preview is disabled for <span className="mono">{previewDoc.contentType}</span> to prevent unsafe execution.
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
