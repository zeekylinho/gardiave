import type { SourceState, Status } from "./types";

export const STATUS_LABEL: Record<Status, string> = {
  nouvelle: "nouvelle", en_cours: "en cours", patchee: "patchée", ignoree: "ignorée",
};

export const SOURCE_LABEL: Record<SourceState["state"], string> = {
  ok: "à jour", stale: "périmée", error: "en panne", never: "jamais chargée",
};

export const plural = (n: number, word: string) => `${n} ${word}${n > 1 ? "s" : ""}`;

export function formatDate(raw: string | null | undefined, time = false): string {
  const parsed = raw ? new Date(raw) : null;
  if (!parsed || Number.isNaN(parsed.getTime())) return "date inconnue";
  return parsed.toLocaleString("fr-FR", {
    day: "2-digit", month: "short", year: "numeric",
    ...(time ? { hour: "2-digit", minute: "2-digit" } : {}),
  });
}

export type Severity = "critical" | "high" | "medium" | "low" | "none";

/** Les paliers officiels du CVSS. Ce sont eux qui colorent les cartes, ici et dans Teams. */
export function severity(cvss: number | null): Severity {
  if (cvss === null) return "none";
  return cvss >= 9 ? "critical" : cvss >= 7 ? "high" : cvss >= 4 ? "medium" : "low";
}
