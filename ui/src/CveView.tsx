import { useCallback, useEffect, useState } from "react";
import { getCve, setAlertStatus } from "./api";
import { STATUS_LABEL, formatDate } from "./format";
import type { CveDetail, Status } from "./types";

function affectedRanges(raw: string | null): string[] {
  const out = new Set<string>();
  try {
    for (const entry of raw ? JSON.parse(raw) : []) {
      for (const v of entry.versions || []) {
        if (v.status && v.status !== "affected") continue;
        const from = v.version && !["0", "*", "unspecified", "n/a"].includes(v.version) ? v.version : "";
        const to = v.lessThan ? `< ${v.lessThan}` : v.lessThanOrEqual ? `≤ ${v.lessThanOrEqual}` : "";
        out.add([entry.product, from && to ? `≥ ${from} et ${to}` : from || to].filter(Boolean).join(" "));
      }
    }
  } catch {
    /* champ illisible : on n'affiche pas de versions */
  }
  return Array.from(out);
}

export function CveView({ cveId }: { cveId: string }) {
  const [cve, setCve] = useState<CveDetail | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const load = useCallback(() =>
    getCve(cveId).then(setCve).catch((e: Error) => setError(e.message)), [cveId]);
  useEffect(() => { load(); }, [load]);

  const change = async (status: Status) => {
    setError("");
    try {
      await setAlertStatus([cveId], status, note.trim());
      setNote("");
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  if (!cve) return <p className={`cve-page ${error ? "error" : "muted"}`}>{error || "Chargement…"}</p>;
  const ranges = affectedRanges(cve.affected_json);
  const alert = cve.alert;

  return (
    <div className="cve-page">
      <header>
        <button className="link back" onClick={() => window.history.back()}>← retour</button>
        <h2 className="mono">{cve.id}</h2>
        {alert && <span className={`prio ${alert.priority.toLowerCase()}`}>{alert.priority}</span>}
        {cve.severity && <span className={cve.severity === "CRITICAL" ? "sev crit" : "sev"}>{cve.severity}</span>}
      </header>
      {error && <p className="error" role="alert">{error}</p>}

      <div className="cve-grid">
        <div>
          {cve.title && <h3>{cve.title}</h3>}

          {alert && (
            <section className="panel-2 decision">
              <h4>Pourquoi cette priorité</h4>
              <ul className="plain">{alert.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
              <h4>Quoi faire</h4>
              <ul className="plain">
                {alert.versions.map((v) => (
                  <li key={v.techno}>
                    {v.state === "affected" && <><strong>{v.techno} {v.installed} est touchée</strong>{v.fix ? `, passe en ${v.fix}.` : "."}</>}
                    {v.state === "safe" && <>{v.techno} {v.installed} n'est pas touchée.</>}
                    {v.state === "unknown" && <>{v.techno} {v.installed} : version à vérifier à la main.</>}
                  </li>
                ))}
                {alert.versions.length === 0 && (
                  <li>{alert.fixed_versions.length
                    ? `Mettre à jour ${alert.technos.join(", ")} vers ${alert.fixed_versions.join(" / ")}.`
                    : "Pas de version corrigée publiée. Voir les sources pour un contournement."}</li>
                )}
              </ul>
              <h4>Suivi : {STATUS_LABEL[alert.status]}</h4>
              <input type="text" value={note} onChange={(e) => setNote(e.target.value)}
                placeholder="Note (obligatoire pour ignorer)" aria-label="Note" />
              <div className="act">
                {(["en_cours", "patchee", "ignoree", "nouvelle"] as Status[]).filter((s) => s !== alert.status).map((s) => (
                  <button key={s} disabled={s === "ignoree" && !note.trim()} onClick={() => change(s)}>
                    {{ en_cours: "Prendre en charge", patchee: "Patchée", ignoree: "Ignorer", nouvelle: "Rouvrir" }[s]}
                  </button>
                ))}
              </div>
            </section>
          )}

          <dl className="cve-meta">
            <dt>CVSS</dt><dd className="mono">{cve.cvss?.toFixed(1) ?? "non évalué"}</dd>
            <dt>EPSS</dt><dd className="mono">{cve.epss !== null ? `${(cve.epss * 100).toFixed(1)} %` : "non évalué"}</dd>
            <dt>Publiée</dt><dd className="mono">{formatDate(cve.published)}</dd>
            <dt>KEV</dt><dd>{cve.kev ? `exploitée, listée le ${formatDate(cve.kev_date)}` : "non listée"}</dd>
          </dl>
          <p className="cve-desc">{cve.description ?? "Pas de description en base."}</p>

          {cve.history.length > 0 && (
            <>
              <h4 className="side-title">Historique</h4>
              <ul className="history">
                {cve.history.map((e) => (
                  <li key={e.at + e.action}>
                    <span className="mono muted">{formatDate(e.at, true)}</span>
                    <span>{e.action}{e.by && `, ${e.by}`}{e.note && <em>{e.note}</em>}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>

        <aside>
          <h4>Versions affectées</h4>
          {ranges.length ? (
            <ul className="version-list">{ranges.slice(0, 20).map((v) => <li key={v} className="mono">{v}</li>)}</ul>
          ) : <p className="muted">Pas de plage de versions dans l'enregistrement.</p>}
          <h4>Sources</h4>
          <ul className="source-list">
            {cve.id.startsWith("CVE-") ? (
              <>
                <li><a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" rel="noreferrer">NVD</a></li>
                <li><a href={`https://www.cve.org/CVERecord?id=${cve.id}`} target="_blank" rel="noreferrer">CVE.org</a></li>
              </>
            ) : <li><a href={`https://osv.dev/vulnerability/${cve.id}`} target="_blank" rel="noreferrer">OSV</a></li>}
            {cve.kev > 0 && <li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">CISA KEV</a></li>}
          </ul>
          {cve.products.length > 0 && <h4>Produits concernés</h4>}
          <ul className="source-list">
            {Array.from(new Set(cve.products.map((p) => `${p.vendor_n}:${p.product_n}`))).slice(0, 15).map((p) => (
              <li key={p} className="mono">{p}</li>
            ))}
          </ul>
        </aside>
      </div>
    </div>
  );
}
