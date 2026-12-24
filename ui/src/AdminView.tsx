import { useCallback, useEffect, useState } from "react";
import { getAdminOverview, runCycleNow, testChannel } from "./api";
import type { AdminOverview } from "./api";
import { SOURCE_LABEL, formatDate, plural } from "./format";
import type { Severity } from "./format";
import { PageHead } from "./parts";
import { Link } from "./router";

const LEVELS: [Severity, string][] = [
  ["critical", "critiques"], ["high", "élevées"], ["medium", "moyennes"], ["low", "faibles"], ["none", "sans score"],
];

const delay = (hours: number | null) =>
  hours === null ? "aucune" : hours < 1 ? "moins de 1 h" : hours < 48 ? `${Math.round(hours)} h` : `${Math.round(hours / 24)} jours`;

/** L'écran de l'administrateur : ce qui bloque d'abord, puis l'équipe, puis la machine. */
export function AdminView() {
  const [data, setData] = useState<AdminOverview | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [testing, setTesting] = useState("");

  const load = useCallback(() =>
    getAdminOverview().then((d) => { setData(d); setError(""); }).catch((e: Error) => setError(e.message)), []);
  useEffect(() => {
    load();
    const timer = setInterval(load, 30_000);
    return () => clearInterval(timer);
  }, [load]);

  if (!data) return <div className="page"><p className={error ? "error" : "dim"}>{error || "Chargement…"}</p></div>;

  const run = () => runCycleNow().then(() => { setNote("Cycle lancé."); setTimeout(load, 3000); })
    .catch((e: Error) => setError(e.message));
  const test = async (key: string, label: string) => {
    setTesting(key);
    setNote("");
    setError("");
    try {
      const { receipts } = await testChannel(key);
      const failed = receipts.find((r) => !r.ok);
      if (failed) setError(`${label} : ${failed.detail}`);
      else setNote(`Test envoyé sur ${label}, vérifie le canal.`);
    } catch (e) {
      setError(`${label} : ${(e as Error).message}`);
    }
    setTesting("");
  };
  const treated = data.patched + data.ignored;

  return (
    <div className="page">
      <PageHead title="Administration" actions={
        <button className="primary" disabled={data.running} onClick={run}>{data.running ? "Cycle en cours…" : "Lancer un cycle"}</button>
      }>
        {data.last_run ? `Dernier cycle le ${formatDate(data.last_run, true)}.` : "Aucun cycle pour l'instant."}
      </PageHead>
      {error && <p className="error" role="alert">{error}</p>}
      {note && <p className="good" role="status">{note}</p>}

      <section className="panel">
        <h2>{data.todo.length ? "À régler" : "Rien à régler"}</h2>
        {data.todo.length ? (
          <ul className="todo-list">
            {data.todo.map((t) => (
              <li key={t.text}>
                <span className={`level ${t.level}`}>{{ bad: "Bloquant", warn: "À corriger", info: "Conseil" }[t.level]}</span>
                <span>{t.text}</span>
                <Link className="btn" to={t.to}>{t.go}</Link>
              </li>
            ))}
          </ul>
        ) : <p className="dim">Sources à jour, canaux reliés, aucune alerte urgente oubliée.</p>}
      </section>

      <div className="tiles">
        <section className="panel wide">
          <h2>Failles ouvertes</h2>
          <p className="figure">{data.alerts.open}</p>
          <ul className="levels">
            {LEVELS.filter(([key]) => data.alerts.severity[key]).map(([key, label]) => (
              <li key={key}><span className={`score ${key}`}>{data.alerts.severity[key]}</span>{label}</li>
            ))}
          </ul>
        </section>
        <section className="panel">
          <h2>Sans responsable</h2>
          <p className="figure">{data.alerts.free}</p>
          <Link to="/alertes?suivi=a-prendre">Les répartir</Link>
        </section>
        <section className="panel">
          <h2>Prise en charge</h2>
          <p className={data.median_take_hours === null ? "figure dim" : "figure"}>{delay(data.median_take_hours)}</p>
          <span className="dim">délai médian sur {data.days} jours</span>
        </section>
        <section className="panel">
          <h2>Traitées</h2>
          <p className="figure">{treated}</p>
          <span className="dim">{plural(data.patched, "patchée")}, {plural(data.ignored, "ignorée")} en {data.days} jours</span>
        </section>
      </div>

      <div className="columns">
        <div>
          <section className="panel scroll-panel">
            <div className="row between"><h2>Équipe</h2><Link to="/admin/comptes">Gérer les comptes</Link></div>
            <table>
              <thead><tr><th>Nom</th><th>Rôle</th><th>En cours</th><th>Traitées</th><th>Dernière action</th></tr></thead>
              <tbody>
                {data.people.map((p) => (
                  <tr key={p.name}>
                    <td><strong>{p.name}</strong></td>
                    <td>{p.role === "admin" ? "Administrateur" : p.role ? "Membre" : "Compte supprimé"}</td>
                    <td>{p.open}</td><td>{p.done}</td>
                    <td>{p.last_at ? formatDate(p.last_at, true) : <span className="dim">aucune</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="dim">{plural(data.sessions, "compte")} avec une session ouverte.</p>
          </section>
          <section className="panel">
            <h2>Activité récente</h2>
            {data.activity.length ? (
              <ul className="activity">
                {data.activity.map((a, i) => (
                  <li key={i}>
                    <time>{formatDate(a.at, true)}</time>
                    <span>
                      <strong>{a.by || "Gardiave"}</strong> :{" "}
                      {a.cve_id && <><Link to={`/cve/${a.cve_id}`}>{a.cve_id}</Link>{" "}</>}{a.action}
                      {a.note && <span className="dim"> ({a.note})</span>}
                    </span>
                  </li>
                ))}
              </ul>
            ) : <p className="dim">Rien pour l'instant.</p>}
          </section>
        </div>
        <aside>
          <section className="panel">
            <div className="row between"><h2>Canaux</h2><Link to="/admin/canaux">Régler</Link></div>
            <ul className="status">
              {data.channels.map((c) => (
                <li key={c.key}>
                  <strong>{c.label}</strong>
                  {c.active ? <button disabled={testing !== ""} onClick={() => test(c.key, c.label)}>{testing === c.key ? "Envoi…" : "Tester"}</button>
                    : <span className="dim">{c.linked ? "en pause" : "non relié"}</span>}
                </li>
              ))}
            </ul>
          </section>
          <section className="panel">
            <div className="row between"><h2>Sources</h2><Link to="/admin/cycle">Régler</Link></div>
            <ul className="status">
              {data.sources.map((s) => (
                <li key={s.name} title={s.error ?? undefined}>
                  <strong>{s.label}</strong>
                  <span className={s.state === "ok" ? "tag" : "tag hot"}>{SOURCE_LABEL[s.state]}</span>
                </li>
              ))}
            </ul>
          </section>
        </aside>
      </div>
    </div>
  );
}
