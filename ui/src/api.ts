import type { Severity } from "./format";
import type {
  AlertGroup, CveDetail, FamilyPage, InventoryItem, Overview, RunRow, SourceState, Status, User,
} from "./types";

/** Ouvre la fenêtre de connexion. Répond vrai si l'utilisateur s'est connecté. */
let askLogin: () => Promise<boolean> = async () => false;
export const onLoginNeeded = (handler: () => Promise<boolean>) => {
  askLogin = handler;
};

async function request<T>(path: string, method = "GET", body?: unknown, retry = true): Promise<T> {
  const res = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Une action sans session ouvre la connexion, puis reprend là où on en était.
  if (res.status === 401 && retry && path !== "/login" && path !== "/signup" && (await askLogin())) {
    return request<T>(path, method, body, false);
  }
  if (!res.ok) {
    const detail = await res.json().then((b) => b?.detail, () => null);
    throw new Error(typeof detail === "string" ? detail : `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

// --- session --------------------------------------------------------------

export type Provider = "entra" | "google";
export interface Me {
  user: User | null;
  public_read: boolean;
  writable: boolean;
  sso: Provider[];
}
export const getMe = () => request<Me>("/me");
export const login = (username: string, password: string) =>
  request<{ user: User }>("/login", "POST", { username, password });
export const signup = (request_: { username: string; display_name: string; password: string }) =>
  request("/signup", "POST", request_);
export const logout = () => request("/logout", "POST");

export interface Account {
  username: string;
  display_name: string;
  role: string;
  created_at: string;
  source: Provider | "local";
}
export const getUsers = () => request<{ users: Account[] }>("/users");
export const createUser = (user: { username: string; display_name: string; password: string; role: string }) =>
  request("/users", "POST", user);
export const updateUser = (username: string, change: { role?: string; password?: string }) =>
  request(`/users/${encodeURIComponent(username)}`, "PATCH", change);
export const deleteUser = (username: string) => request(`/users/${encodeURIComponent(username)}`, "DELETE");

// --- alertes --------------------------------------------------------------

export const getOverview = () => request<Overview>("/overview");
export const getAlertGroups = (status: "open" | "closed") =>
  request<{ groups: AlertGroup[]; total: number }>(`/alerts?grouped=1&limit=500&status=${status}`);
export const setAlertStatus = (cve_ids: string[], status: Status, note = "", undo = false) =>
  request("/alerts/status", "POST", { cve_ids, status, note, undo });
export const assignAlerts = (cve_ids: string[], to: string) =>
  request("/alerts/assign", "POST", { cve_ids, to });
export const getCve = (id: string) => request<CveDetail>(`/api/cve/${encodeURIComponent(id)}`);

// --- administration -------------------------------------------------------

export interface AdminOverview {
  todo: { level: "bad" | "warn" | "info"; text: string; to: string; go: string }[];
  alerts: { open: number; free: number; severity: Partial<Record<Severity, number>> };
  median_take_hours: number | null;
  patched: number;
  ignored: number;
  days: number;
  people: { name: string; role: string | null; open: number; done: number; last_at: string | null }[];
  channels: Channel[];
  sources: SourceState[];
  last_run: string | null;
  running: boolean;
  sessions: number;
  activity: { at: string; by: string | null; action: string; cve_id: string | null; note: string | null }[];
}
export const getAdminOverview = () => request<AdminOverview>("/api/admin/overview");

// --- périmètre ------------------------------------------------------------

export const getFamilies = (q = "") => request<FamilyPage>(`/families?q=${encodeURIComponent(q)}`);
export const toggleFamily = (key: string, watch: boolean) =>
  request<{ watched: boolean }>(`/families/${encodeURIComponent(key)}`, "POST", { watch });
export const getInventory = () => request<{ items: InventoryItem[] }>("/inventory");
export const addEntries = (items: { entry: string; version?: string | null }[]) =>
  request<{ added: number }>("/inventory/items", "POST", { items });
export const removeEntries = (entries: string[]) => request("/inventory/remove", "POST", { entries });
export const setEntryVersion = (entry: string, version: string) =>
  request("/inventory/version", "POST", { entry, version });
export const convertInventory = () =>
  request<{ families: string[]; replaced: number; kept: number }>("/inventory/convert", "POST");

export interface Watchable {
  entry: string | null;
  label: string;
  version: string | null;
  kind: "package" | "family" | "product";
  reason: string | null;
}
export const detectInventory = (filename: string, content: string) =>
  request<{ ecosystem: string; items: Watchable[]; error?: string }>(
    "/inventory/detect", "POST", { filename, content });

// --- canaux, cycle, réglages ----------------------------------------------

export interface Channel {
  key: string;
  label: string;
  kind: string;
  hint: string;
  linked: boolean;
  active: boolean;
  broken: boolean;
  source: string | null;
}
export const getChannels = () => request<{ channels: Channel[] }>("/channels");
export const setChannel = (key: string, webhook: string) => request(`/channels/${key}`, "POST", { webhook });
export const clearChannel = (key: string) => request(`/channels/${key}`, "DELETE");
export const testChannel = (key: string) =>
  request<{ receipts: { channel: string; ok: boolean; detail: string }[] }>(`/channels/${key}/test`, "POST");

export interface CycleStatus {
  schedule: string;
  schedules: { key: string; label: string; minutes: number }[];
  running: boolean;
  sources: SourceState[];
  last_run: { started_at: string; stats: RunRow["stats"] } | null;
}
export const getCycle = () => request<CycleStatus>("/cycle");
export const setSchedule = (schedule: string) => request("/cycle/schedule", "POST", { schedule });
export const runCycleNow = () => request("/cycle/run", "POST");
export const getRuns = () => request<{ items: RunRow[] }>("/runs?limit=30");

export type Settings = Record<string, string | number | boolean>;
export const getSettings = () => request<{ values: Settings }>("/settings");
export const saveSettings = (values: Settings) => request<{ values: Settings }>("/settings", "PUT", values);
export const previewSettings = (values: Settings) =>
  request<{ P0: number; P1: number; days: number }>("/settings/preview", "POST", values);

// --- avis éditeurs --------------------------------------------------------

export interface Advisory {
  id: string;
  source: string;
  title: string;
  url: string;
  published: string | null;
  technos: string[];
}
export const getAdvisories = () => request<{ items: Advisory[] }>("/advisories?limit=100");
export const refreshAdvisories = () =>
  request<{ totals: Record<string, number> }>("/advisories/refresh", "POST");
