export type PermissionLevel = "view" | "download";

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  created_at: string;
}

export interface OwnedDocument {
  id: string;
  title: string;
  original_filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
  active_share_count: number;
}

export interface SharedDocument {
  id: string;
  title: string;
  original_filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  created_at: string;
  owner_email: string;
  owner_name: string;
  permission: PermissionLevel;
  shared_at: string;
}

export interface DocumentShare {
  id: string;
  document_id: string;
  shared_with_user_id: string;
  shared_with_email: string;
  shared_with_name: string;
  permission: PermissionLevel;
  created_at: string;
  updated_at: string;
  share_token?: string;
}

export interface AuditLogEntry {
  seq: number;
  id: string;
  actor_id: string | null;
  actor_email: string;
  action: string;
  document_id: string | null;
  document_title: string | null;
  target_user_id: string | null;
  target_email: string | null;
  permission: string | null;
  details: string | null;
  created_at: string;
  created_at_iso: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  checked_entries: number;
  broken_at_seq: number | null;
  reason: string | null;
}
