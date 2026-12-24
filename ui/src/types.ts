export type Priority = "P0" | "P1" | "P2";
export type Status = "nouvelle" | "en_cours" | "patchee" | "ignoree";

export interface VersionVerdict {
  installed: string;
  state: "affected" | "safe" | "unknown" | "none";
  fix: string | null;
}

export interface CveBrief {
  id: string;
  title: string | null;
  cvss: number | null;
  epss: number | null;
  reasons: string[];
  fixed_versions: string[];
  priority: Priority;
  kev: boolean;
  escalated: boolean;
  version?: VersionVerdict;
  status: Status;
  note: string | null;
  updated_by: string | null;
  updated_at: string | null;
}

export interface AlertGroup {
  techno: string;
  priority: Priority;
  date: string;
  count: number;
  max_cvss: number | null;
  headline: string;
  cves: CveBrief[];
}

export interface RunRow {
  id: number;
  started_at: string | null;
  finished_at: string | null;
  stats: {
    candidates?: number;
    P0?: number;
    P1?: number;
    created?: number;
    groups?: number;
    held?: number;
    pushed?: number;
    error?: string;
    source_errors?: Record<string, string>;
    receipts?: { channel: string; ok: boolean; detail: string }[];
  };
}

export interface Family {
  key: string;
  label: string;
  category: string;
  count: number;
  vendors: string[];
  watched: boolean;
}

export interface FamilyPage {
  total: number;
  families: Family[];
  categories: { key: string; label: string; description: string; count: number }[];
}

export interface InventoryItem {
  techno: string;
  label: string;
  version: string | null;
}

export interface SourceState {
  name: string;
  label: string;
  state: "ok" | "stale" | "error" | "never";
  last_ok: string | null;
  items: number | null;
  error: string | null;
}

export interface Overview {
  scope: number;
  catalog: number;
  sources: SourceState[];
  channels: string[];
  dry_run: boolean;
  window_days: number;
  held: number;
  last_run: string | null;
  last_error: string | null;
}

export interface CveDetail {
  id: string;
  title: string | null;
  description: string | null;
  published: string | null;
  cvss: number | null;
  severity: string | null;
  epss: number | null;
  kev: number;
  kev_date: string | null;
  affected_json: string | null;
  products: { vendor_n: string; product_n: string; source: string }[];
  alert: {
    priority: Priority;
    reasons: string[];
    technos: string[];
    status: Status;
    note: string | null;
    updated_by: string | null;
    fixed_versions: string[];
    versions: (VersionVerdict & { techno: string })[];
  } | null;
  history: { at: string; by: string | null; action: string; note: string | null }[];
}

export interface User {
  username: string;
  name: string;
  role: "admin" | "member";
}
