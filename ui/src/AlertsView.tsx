import { useCallback, useEffect, useMemo, useState } from "react";
import { getAlertGroups, getOverview, runCycleNow, setAlertStatus } from "./api";
import { SOURCE_LABEL, STATUS_LABEL, formatDate, plural } from "./format";
import { Link } from "./router";
import type { AlertGroup, CveBrief, Overview, Status } from "./types";

type Act = (cves: CveBrief[], status: Status, note?: string) => Promise<void>;

/** Ce que la version déclarée permet de dire, en trois mots. */
function VersionTag({ cve }: { cve: CveBrief }) {
  if (!cve.version || cve.version.state === "none") return null;
  const { installed, state } = cve.version;
  const text = { affected: `${installed} touchée`, safe: `${installed} non touchée`,
    unknown: `${installed} à vérifier` }[state as "affected" | "safe" | "unknown"];
  return <span className={`tag ${state === "affected" ? "bad" : state === "safe" ? "good" : ""}`}>{text}</span>;
}

function Actions({ cves, act }: { cves: CveBrief[]; act: Act }) {
  const [ignoring, setIgnoring] = useState(false);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  const go = async (status: Status, why = "") => {
    setBusy(true);
    await act(cves, status, why);
    setBusy(false);
    setIgnoring(false);
  };

  if (cves.every((c) => c.status === "patchee" || c.status === "ignoree")) {
    return (
      <div className="act">
        <button className="ghost" disabled={busy} onClick={() => go("nouvelle")}>Rouvrir</button>
      </div>
    );
  }
  if (ignoring) {
    return (
      <form className="act ignore" onSubmit={(e) => { e.preventDefault(); go("ignoree", note.trim()); }}>
        <input type="text" autoFocus value={note} onChange={(e) => setNote(e.target.value)}
          placeholder="Pourquoi ? ex. non exposé" aria-label="Motif" />
        <button disabled={busy || !note.trim()}>Ignorer</button>
        <button type="button" className="ghost" onClick={() => setIgnoring(false)}>Annuler</button>
      </form>
    );
  }
  return (
    <div className="act">
      {cves.some((c) => c.status === "nouvelle") && (
        <button disabled={busy} onClick={() => go("en_cours")}>Prendre en charge</button>
      )}
      <button disabled={busy} onClick={() => go("patchee")}>Patchée</button>
      <button disabled={busy} className="ghost" onClick={() => setIgnoring(true)}>Ignorer</button>
    </div>
  );
}

function CveRow({ cve, act, alone }: { cve: CveBrief; act: Act; alone: boolean }) {
  return (
    <li>
      <Link className="cve-id" to={`/cve/${cve.id}`}>{cve.id}</Link>
      <div className="cve-main">
        <span className="cve-title">{cve.title ?? "Sans titre"}</span>
        <span className="cve-tags">
          {cve.kev && <span className="tag bad">exploitée</span>}
          {cve.escalated && <span className="tag warn">aggravée</span>}
          <VersionTag cve={cve} />
          {cve.status !== "nouvelle" && (
            <span className="tag">
              {STATUS_LABEL[cve.status]}{cve.updated_by && ` · ${cve.updated_by}`}
            </span>
          )}
          {cve.note && <span className="cve-note">{cve.note}</span>}
        </span>
      </div>
      <span className="cve-scores">
        {cve.cvss !== null && <span className={cve.cvss >= 9 ? "crit" : ""}>CVSS {cve.cvss.toFixed(1)}</span>}
        {cve.epss !== null && <span>EPSS {Math.round(cve.epss * 100)} %</span>}
      </span>
      {!alone && <Actions cves={[cve]} act={act} />}
    </li>
  );
}

function Group({ group, act }: { group: AlertGroup; act: Act }) {
  const [open, setOpen] = useState(group.count <= 5);
  const fixes = Array.from(new Set(group.cves.flatMap((c) => c.fixed_versions))).slice(0, 3);
  const id = `g-${group.techno}-${group.date}`.replace(/[^\w-]/g, "_");
  return (
    <article className={`alert-row ${group.priority.toLowerCase()}`}>
      <div className="alert-head">
        <button className="alert-toggle" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
          <span className={`prio ${group.priority.toLowerCase()}`}>{group.priority}</span>
          <span className="alert-title">{group.techno}</span>
          <span className="alert-count">{plural(group.count, "faille")}</span>
          <span className="alert-date">{formatDate(group.date)}</span>
        </button>
        {fixes.length > 0 && <span className="alert-fix">corrigé en {fixes.join(" / ")}</span>}
        <Actions cves={group.cves} act={act} />
      </div>
      {open && (
        <ul className="alert-cves" id={id}>
          {group.cves.map((c) => <CveRow key={c.id} cve={c} act={act} alone={group.count === 1} />)}
        </ul>
      )}
    </article>
  );
}

/** Un écran vide ne rassure que si le périmètre, la collecte et les sources vont bien. */
function Empty({ info, onRun }: { info: Overview; onRun: () => void }) {
  const steps = [
    { done: info.scope > 0, text: "Choisir ce que tu utilises", to: "/perimetre", go: "Ouvrir le périmètre" },
    { done: info.channels.length > 0, text: "Relier un canal pour être prévenu", to: "/reglages", go: "Ouvrir les canaux" },
    { done: info.last_run !== null, text: "Lancer un premier cycle", to: null, go: "Lancer un cycle" },
  ];
  if (info.scope === 0 || info.last_run === null) {
    return (
      <section className="empty">
        <h2>Pas encore de surveillance</h2>
        <p>L'absence d'alerte ne veut rien dire tant que ces étapes ne sont pas faites.</p>
        <ol className="steps">
          {steps.map((s, i) => (
            <li key={s.text} className={s.done ? "done" : ""}>
              <span className="tuto-num">{s.done ? "✓" : i + 1}</span>
              <span>{s.text}</span>
              {!s.done && (s.to
                ? <Link className="btn" to={s.to}>{s.go}</Link>
                : <button disabled={info.scope === 0} onClick={onRun}>{s.go}</button>)}
            </li>
          ))}
        </ol>
      </section>
    );
  }
  const bad = info.sources.filter((s) => s.state !== "ok");
  return (
    <section className="empty">
      <h2>{bad.length ? "Impossible de conclure" : "Rien à traiter"}</h2>
      <p>
        {bad.length
          ? "Aucune alerte en base, mais une partie des sources n'est pas à jour."
          : `Dernière vérification le ${formatDate(info.last_run, true)}, sources à jour.`}
      </p>
    </section>
  );
}

function Banners({ info }: { info: Overview }) {
  const bad = info.sources.filter((s) => s.state !== "ok");
  return (
    <>
      {info.last_error && (
        <p className="banner bad">Le dernier cycle a échoué : {info.last_error}. <Link to="/journal/cycles">Voir les cycles</Link></p>
      )}
      {bad.length > 0 && info.last_run && (
        <p className="banner warn">
          Données incomplètes : {bad.map((s) => `${s.label} ${SOURCE_LABEL[s.state]}`).join(", ")}.{" "}
          <Link to="/reglages/cycle">Voir les sources</Link>
        </p>
      )}
      {info.dry_run && <p className="banner warn">Mode simulation : aucun message n'est envoyé (DRY_RUN=1).</p>}
      {!info.dry_run && info.scope > 0 && info.channels.length === 0 && (
        <p className="banner warn">
          Aucun canal relié : les alertes ne sont visibles qu'ici. <Link to="/reglages">Relier un canal</Link>
        </p>
      )}
      {info.held > 0 && (
        <p className="banner">{plural(info.held, "alerte")} P1 en attente de la prochaine plage horaire.</p>
      )}
    </>
  );
}

const params = () => new URLSearchParams(window.location.search);

export function AlertsView() {
  const [tab, setTab] = useState<"open" | "closed">(params().get("etat") === "traitees" ? "closed" : "open");
  const [prio, setPrio] = useState(params().get("priorite") ?? "");
  const [techno, setTechno] = useState(params().get("techno") ?? "");
  const [query, setQuery] = useState(params().get("q") ?? "");
  const [groups, setGroups] = useState<AlertGroup[] | null>(null);
  const [info, setInfo] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  const [last, setLast] = useState<{ ids: string[]; text: string } | null>(null);

  const load = useCallback(async () => {
    try {
      const [alerts, overview] = await Promise.all([getAlertGroups(tab), getOverview()]);
      setGroups(alerts.groups);
      setInfo(overview);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }, [tab]);

  useEffect(() => {
    load();
    const timer = setInterval(load, 60_000);
    return () => clearInterval(timer);
  }, [load]);

  // Les filtres vivent dans l'URL : la vue se partage et survit à F5.
  useEffect(() => {
    const next = new URLSearchParams();
    if (tab === "closed") next.set("etat", "traitees");
    if (prio) next.set("priorite", prio);
    if (techno) next.set("techno", techno);
    if (query) next.set("q", query);
    const search = next.toString();
    window.history.replaceState(null, "", window.location.pathname + (search ? `?${search}` : ""));
  }, [tab, prio, techno, query]);

  const act: Act = async (cves, status, note = "") => {
    const ids = cves.map((c) => c.id);
    try {
      await setAlertStatus(ids, status, note);
      setLast(status === "patchee" || status === "ignoree"
        ? { ids, text: `${ids.length > 1 ? `${ids.length} alertes` : ids[0]} : ${STATUS_LABEL[status]}` } : null);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const undo = async () => {
    if (!last) return;
    try {
      await setAlertStatus(last.ids, "nouvelle");
      setLast(null);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const run = () => runCycleNow().then(() => setTimeout(load, 3000)).catch((e: Error) => setError(e.message));

  const technos = useMemo(() => Array.from(new Set((groups ?? []).map((g) => g.techno))).sort(), [groups]);
  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (groups ?? []).filter((g) => !techno || g.techno === techno).map((g) => {
      const cves = g.cves.filter((c) => (!prio || c.priority === prio) &&
        (!needle || `${g.techno} ${c.id} ${c.title ?? ""}`.toLowerCase().includes(needle)));
      return { ...g, cves, count: cves.length, priority: cves[0] && prio ? cves[0].priority : g.priority };
    }).filter((g) => g.count > 0);
  }, [groups, prio, techno, query]);

  if (!groups || !info) return error ? <p className="alerts error">{error}</p> : <p className="alerts muted">Chargement…</p>;

  // Une CVE peut toucher deux technos : on compte des failles, pas des lignes.
  const all = new Map(groups.flatMap((g) => g.cves).map((c) => [c.id, c]));
  const count = (test: (c: CveBrief) => boolean) => Array.from(all.values()).filter(test).length;

  return (
    <div className="alerts">
      <Banners info={info} />
      {error && <p className="error" role="alert">{error}</p>}
      {last && (
        <p className="banner good" role="status">
          {last.text}. <button className="link" onClick={undo}>Annuler</button>
        </p>
      )}

      {tab === "open" && all.size > 0 && (
        <div className="alerts-summary">
          <div className="sum-item p0"><strong>{count((c) => c.priority === "P0")}</strong><span>à traiter tout de suite</span><em>P0, exploitées ou quasi certaines de l'être</em></div>
          <div className="sum-item p1"><strong>{count((c) => c.priority === "P1")}</strong><span>à planifier</span><em>P1, critiques, sans exploitation connue</em></div>
          <div className="sum-item"><strong>{count((c) => c.status === "nouvelle")}</strong><span>sans responsable</span><em>personne ne les a prises en charge</em></div>
          <div className="sum-item"><strong>{count((c) => c.status === "en_cours")}</strong><span>en cours</span><em>quelqu'un travaille dessus</em></div>
        </div>
      )}

      <div className="filters">
        <div className="seg" role="group" aria-label="État">
          <button aria-pressed={tab === "open"} onClick={() => setTab("open")}>Ouvertes</button>
          <button aria-pressed={tab === "closed"} onClick={() => setTab("closed")}>Traitées</button>
        </div>
        <div className="seg" role="group" aria-label="Priorité">
          {["", "P0", "P1"].map((p) => (
            <button key={p} aria-pressed={prio === p} onClick={() => setPrio(p)}>{p || "Toutes"}</button>
          ))}
        </div>
        <select value={techno} onChange={(e) => setTechno(e.target.value)} aria-label="Techno">
          <option value="">Toutes les technos</option>
          {technos.map((t) => <option key={t}>{t}</option>)}
        </select>
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)}
          placeholder="CVE, titre, techno" aria-label="Rechercher" />
      </div>

      {shown.map((g) => <Group key={`${g.techno}-${g.date}`} group={g} act={act} />)}

      {shown.length === 0 && (groups.length > 0
        ? <p className="muted">Aucune alerte ne correspond à ces filtres.</p>
        : tab === "closed"
          ? <p className="muted">Aucune alerte traitée pour l'instant.</p>
          : <Empty info={info} onRun={run} />)}

      {groups.length > 0 && tab === "open" && (
        <p className="alert-foot">
          Seules les failles des {info.window_days} derniers jours lèvent une alerte, plus celles qui entrent au
          KEV ou dont le risque d'exploitation vient de bondir. Une dépendance importée avec sa version est
          signalée ici même si la faille est ancienne, sans message.
        </p>
      )}
    </div>
  );
}
