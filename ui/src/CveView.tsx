import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { assignAlerts, getCve, setAlertStatus } from "./api";
import { formatDate, plural } from "./format";
import { AssignForm, IgnoreForm, Menu, Score } from "./parts";
import { Link } from "./router";
import type { CveDetail, Status } from "./types";

interface Range { products: string[]; touched: string; fix: string }

/** Les plages de la CVE, une ligne par plage : les produits qui la partagent sont regroupés. */
function affectedRanges(raw: string | null): Range[] {
  const rows = new Map<string, Range>();
  try {
    for (const entry of raw ? JSON.parse(raw) : []) {
      for (const v of entry.versions || []) {
        if (v.status && v.status !== "affected") continue;
        // Un hash git (noyau Linux) n'aide personne à savoir s'il est touché.
        if (/^[0-9a-f]{40}$/.test(v.version ?? "")) continue;
        const from = v.version && !["0", "*", "unspecified", "n/a"].includes(v.version) ? v.version : "";
        const open = v.lessThan === "*" || v.lessThanOrEqual === "*";
        const fix = v.lessThan && !open ? v.lessThan : "";
        const to = v.lessThanOrEqual && !open ? `jusqu'à ${v.lessThanOrEqual}` : fix ? `avant ${fix}` : "";
        const touched = from && to ? `${from}, ${to}` : from && open ? `${from} et plus` : from || to || "toutes";
        const row: Range = rows.get(touched) ?? { products: [], touched, fix };
        if (entry.product && !row.products.includes(entry.product)) row.products.push(entry.product);
        rows.set(touched, row);
      }
    }
  } catch {
    /* champ illisible : on n'affiche pas de versions */
  }
  return Array.from(rows.values());
}

/** Les descriptions arrivent coupées à 70 colonnes : on rend ses lignes au texte, pas ses listes. */
const unwrap = (text: string) => text.replace(/(\S) ?\n(?=[\p{L}(])/gu, "$1 ");

const FOLLOW: Record<Status, string> = {
  nouvelle: "Sans responsable", en_cours: "En cours", patchee: "Patchée", ignoree: "Ignorée",
};

export function CveView({ cveId, admin }: { cveId: string; admin: boolean }) {
  const [cve, setCve] = useState<CveDetail | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [asking, setAsking] = useState<"ignore" | "assign" | null>(null);
  const [all, setAll] = useState(false);

  const load = useCallback(() =>
    getCve(cveId).then(setCve).catch((e: Error) => setError(e.message)), [cveId]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { document.title = `${cveId}, Gardiave`; }, [cveId]);

  const change = async (status: Status, why = "") => {
    setError("");
    setAsking(null);
    try {
      await setAlertStatus([cveId], status, why);
      setNote("");
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const assign = (to: string) => {
    setAsking(null);
    assignAlerts([cveId], to).then(load).catch((e: Error) => setError(e.message));
  };

  if (!cve) return <div className="page"><p className={error ? "error" : "dim"}>{error || "Chargement…"}</p></div>;
  const ranges = affectedRanges(cve.affected_json);
  const alert = cve.alert;
  const done = alert?.status === "patchee" || alert?.status === "ignoree";
  const products = Array.from(new Set(cve.products.map((p) => `${p.vendor_n}:${p.product_n}`)));
  const by = alert?.updated_by;

  return (
    <div className="page">
      <Link className="back" to="/alertes" onClick={(e) => {
        // « Retour » rend la liste avec ses filtres quand on en vient.
        if (window.history.length > 1) { e.preventDefault(); window.history.back(); }
      }}>Retour aux alertes</Link>
      {error && <p className="error" role="alert">{error}</p>}

      <section className="hero">
        <Score big cvss={cve.cvss} priority={alert?.priority ?? "P2"} kev={cve.kev > 0} done={done} />
        <div className="hero-body">
          <div>
            <p className="dim">{cve.id}, publiée le {formatDate(cve.published)}</p>
            <h1>{alert?.technos.join(", ") || cve.id}</h1>
            <p className="lead">{cve.title ?? "Sans titre"}</p>
          </div>
          {alert ? (
            <>
              <div className="todo">
                {alert.versions.map((v) => (
                  <p key={v.techno}>
                    {v.state === "affected" && <>Ta version {v.installed} est touchée{v.fix ? <>. Passe en <strong>{v.fix}</strong></> : ", sans correctif publié."}</>}
                    {v.state === "safe" && <>Ta version {v.installed} de {v.techno} n'est pas touchée.</>}
                    {v.state === "unknown" && <>Ta version {v.installed} de {v.techno} est à vérifier à la main.</>}
                  </p>
                ))}
                {alert.versions.length === 0 && (alert.fixed_versions.length
                  ? <p>Selon ta branche, passe en <strong>{alert.fixed_versions.join("  /  ")}</strong></p>
                  : <p>Pas de version corrigée dans la fiche. Vois les sources pour un contournement.</p>)}
              </div>
              {asking === "ignore" ? <IgnoreForm onIgnore={(why) => change("ignoree", why)} onCancel={() => setAsking(null)} />
                : asking === "assign" ? <AssignForm onAssign={assign} onCancel={() => setAsking(null)} /> : (
                <div className="act">
                  {done ? <button onClick={() => change("nouvelle")}>Rouvrir</button> : (
                    <>
                      {alert.status === "nouvelle"
                        ? <button className="primary" onClick={() => change("en_cours")}>Prendre en charge</button>
                        : <button className="primary" onClick={() => change("patchee")}>Marquer patchée</button>}
                      <Menu label="Autres actions">
                        {alert.status === "nouvelle" && <button onClick={() => change("patchee")}>Déjà patchée</button>}
                        {admin && <button onClick={() => setAsking("assign")}>Confier à…</button>}
                        <button onClick={() => setAsking("ignore")}>Ignorer</button>
                        {alert.status === "en_cours" && <button onClick={() => change("nouvelle")}>Rendre l'alerte</button>}
                      </Menu>
                    </>
                  )}
                  <span className="dim">{FOLLOW[alert.status]}{alert.status !== "nouvelle" && by && `, ${by}`}</span>
                </div>
              )}
            </>
          ) : <p className="dim">Aucune alerte levée pour cette faille dans ton périmètre.</p>}
        </div>
      </section>

      <div className="columns">
        <div>
          <section className="panel">
            <h2>Versions touchées</h2>
            {ranges.length ? (
              <table>
                <thead><tr><th>Produit</th><th>Versions touchées</th><th>Corrigé en</th></tr></thead>
                <tbody>
                  {ranges.slice(0, all ? undefined : 8).map((r) => (
                    <tr key={r.touched}><td>{r.products.join(", ") || "non précisé"}</td><td>{r.touched}</td>
                      <td>{r.fix ? <strong className="good">{r.fix}</strong> : <span className="dim">non publié</span>}</td></tr>
                  ))}
                </tbody>
              </table>
            ) : <p className="dim">Pas de plage de versions dans l'enregistrement.</p>}
            {!all && ranges.length > 8 && <button className="link" onClick={() => setAll(true)}>Voir les {ranges.length} plages</button>}
          </section>
          <section className="panel">
            <h2>La faille</h2>
            <p className="prose">{cve.description ? unwrap(cve.description) : "Pas de description en base."}</p>
            <p className="row">
              {cve.id.startsWith("CVE-") ? (
                <>
                  <a href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" rel="noreferrer">Voir sur NVD</a>
                  <a href={`https://www.cve.org/CVERecord?id=${cve.id}`} target="_blank" rel="noreferrer">Voir sur CVE.org</a>
                </>
              ) : <a href={`https://osv.dev/vulnerability/${cve.id}`} target="_blank" rel="noreferrer">Voir sur OSV</a>}
              {cve.kev > 0 && <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noreferrer">Catalogue KEV</a>}
            </p>
            {products.length > 0 && (
              <details>
                <summary>{plural(products.length, "produit")} dans le catalogue</summary>
                <p className="dim">{products.slice(0, 40).join(", ")}</p>
              </details>
            )}
          </section>
        </div>
        <aside>
          <section className="panel">
            <h2>{alert ? `Pourquoi ${alert.priority}` : "Le risque"}</h2>
            {alert && <ul>{alert.reasons.map((r) => <li key={r}>{r}</li>)}</ul>}
            <dl>
              <dt>Gravité CVSS</dt><dd>{cve.cvss?.toFixed(1) ?? "non évaluée"}</dd>
              <dt>Risque EPSS à 30 jours</dt><dd>{cve.epss !== null ? `${(cve.epss * 100).toLocaleString("fr-FR", { maximumFractionDigits: 1 })} %` : "non évalué"}</dd>
              <dt>Liste KEV</dt><dd>{cve.kev ? `depuis le ${formatDate(cve.kev_date)}` : "absente"}</dd>
            </dl>
          </section>
          {alert && (
            <section className="panel">
              <h2>Suivi</h2>
              <form className="note" onSubmit={(e: FormEvent) => { e.preventDefault(); change(alert.status, note.trim()); }}>
                <input type="text" value={note} onChange={(e) => setNote(e.target.value)}
                  placeholder="Ticket, contexte…" aria-label="Note" />
                <button disabled={!note.trim()}>Noter</button>
              </form>
              {cve.history.length > 0 && (
                <ul className="history">
                  {cve.history.map((e) => (
                    <li key={e.at + e.action}>
                      <span>{e.action}{e.by && `, ${e.by}`}</span>
                      {e.note && <q>{e.note}</q>}
                      <time>{formatDate(e.at, true)}</time>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
        </aside>
      </div>
    </div>
  );
}
