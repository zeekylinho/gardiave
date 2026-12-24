import { useCallback, useEffect, useMemo, useState } from "react";
import { assignAlerts, getAlertGroups, getOverview, runCycleNow, setAlertStatus } from "./api";
import { SOURCE_LABEL, STATUS_LABEL, formatDate, plural } from "./format";
import { AssignForm, IgnoreForm, Menu, PageHead, Score } from "./parts";
import { Link } from "./router";
import type { AlertGroup, CveBrief, Overview, Status } from "./types";

type Act = (cves: CveBrief[], status: Status, note?: string) => Promise<void>;
/** Absent quand le compte n'est pas administrateur : lui seul distribue le travail. */
type Assign = ((cves: CveBrief[], to: string) => Promise<void>) | undefined;

const isDone = (c: CveBrief) => c.status === "patchee" || c.status === "ignoree";

/** Ce qu'il faut installer, en une phrase. */
function Fix({ cve }: { cve: CveBrief }) {
  const v = cve.version;
  if (v?.state === "affected") {
    return <p className="fix">Ta version {v.installed} est touchée{v.fix ? `. Passe en ${v.fix}` : ", sans correctif publié"}</p>;
  }
  if (v?.state === "safe") return <p className="fix">Ta version {v.installed} n'est pas touchée</p>;
  const last = cve.fixed_versions.at(-1);
  const list = cve.fixed_versions.length > 1 ? `${cve.fixed_versions.slice(0, -1).join(", ")} ou ${last}` : last;
  return (
    <p className={list ? "fix" : "fix none"}>
      {v?.state === "unknown" && `Ta version ${v.installed} est à vérifier. `}
      {list ? `Passe en ${list}` : "Pas de correctif publié dans la fiche"}
    </p>
  );
}

function Follow({ cve }: { cve: CveBrief }) {
  return (
    <>
      {cve.escalated && <span className="tag">aggravée</span>}
      {cve.status !== "nouvelle" && (
        <span className="tag">{STATUS_LABEL[cve.status]}{cve.updated_by && `, ${cve.updated_by}`}</span>
      )}
      {cve.note && <span className="dim">{cve.note}</span>}
    </>
  );
}

/** Une seule action visible, celle qui suit logiquement. Le reste est dans le menu. */
function Actions({ cves, act, assign, small }: { cves: CveBrief[]; act: Act; assign: Assign; small?: boolean }) {
  const [asking, setAsking] = useState<"ignore" | "assign" | null>(null);
  const [busy, setBusy] = useState(false);
  const go = async (status: Status, why = "") => {
    setBusy(true);
    setAsking(null);
    await act(cves, status, why);
    setBusy(false);
  };

  if (asking === "ignore") return <IgnoreForm onIgnore={(why) => go("ignoree", why)} onCancel={() => setAsking(null)} />;
  if (asking === "assign" && assign) {
    return <AssignForm onAssign={(to) => { setAsking(null); assign(cves, to); }} onCancel={() => setAsking(null)} />;
  }
  const all = cves.length > 1 ? "Tout " : "";
  const text = (t: string) => (all ? all + t.toLowerCase() : t);
  if (cves.every(isDone)) return <div className="act"><button disabled={busy} onClick={() => go("nouvelle")}>{text("Rouvrir")}</button></div>;
  const free = cves.some((c) => c.status === "nouvelle");
  return (
    <div className="act">
      {free
        ? <button className={small ? "" : "primary"} disabled={busy} onClick={() => go("en_cours")}>{text("Prendre en charge")}</button>
        : <button className={small ? "" : "primary"} disabled={busy} onClick={() => go("patchee")}>{text("Marquer patchée")}</button>}
      <Menu label="Autres actions">
        {free && <button onClick={() => go("patchee")}>Déjà patchée</button>}
        {assign && <button onClick={() => setAsking("assign")}>Confier à…</button>}
        <button onClick={() => setAsking("ignore")}>Ignorer</button>
        {!free && <button onClick={() => go("nouvelle")}>Rendre l'alerte</button>}
      </Menu>
    </div>
  );
}

function Group({ group, act, assign }: { group: AlertGroup; act: Act; assign: Assign }) {
  const [open, setOpen] = useState(false);
  const [top] = group.cves;
  const alone = group.count === 1;
  const touched = group.cves.filter((c) => c.version?.state === "affected");
  const id = `g-${group.techno}-${group.date}`.replace(/[^\w-]/g, "_");
  return (
    <article className="alert">
      <Score cvss={group.max_cvss} priority={group.priority} kev={group.cves.some((c) => c.kev)}
        done={group.cves.every(isDone)} />
      <div className="alert-body">
        <p className="alert-meta">
          {alone ? <Link to={`/cve/${top.id}`}>{top.id}</Link> : <span>{plural(group.count, "faille")}</span>}
          <span>{formatDate(group.date)}</span>
          {alone && <Follow cve={top} />}
        </p>
        <h2>{alone ? <Link to={`/cve/${top.id}`}>{group.techno}</Link> : group.techno}</h2>
        <p>{!alone && "La plus grave : "}{top.title ?? "Sans titre"}</p>
        {alone ? <Fix cve={top} /> : touched.length > 0 && (
          <p className="fix">Ta version {touched[0].version!.installed} est touchée par {plural(touched.length, "faille")}</p>
        )}
        {!alone && (
          <button className="link" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)}>
            {open ? "Replier" : `Voir les ${group.count} failles`}
          </button>
        )}
      </div>
      <Actions cves={group.cves} act={act} assign={assign} />
      {open && (
        <ul className="alert-cves" id={id}>
          {group.cves.map((c) => (
            <li key={c.id}>
              <strong>{c.cvss?.toFixed(1) ?? "?"}</strong>
              <div>
                <p className="alert-meta"><Link to={`/cve/${c.id}`}>{c.id}</Link>{c.kev && <span className="tag hot">exploitée</span>}<Follow cve={c} /></p>
                <p>{c.title ?? "Sans titre"}</p>
                <Fix cve={c} />
              </div>
              <Actions cves={[c]} act={act} assign={assign} small />
            </li>
          ))}
        </ul>
      )}
    </article>
  );
}

/** Un écran vide ne rassure que si le périmètre, la collecte et les sources vont bien. */
function Empty({ info, onRun }: { info: Overview; onRun: () => void }) {
  const steps = [
    { done: info.scope > 0, text: "Choisir ce que tu utilises", to: "/perimetre", go: "Ouvrir le périmètre" },
    { done: info.channels.length > 0, text: "Relier un canal pour être prévenu", to: "/admin/canaux", go: "Ouvrir les canaux" },
    { done: info.last_run !== null, text: "Lancer un premier cycle", to: null, go: "Lancer un cycle" },
  ];
  if (info.scope === 0 || info.last_run === null) {
    const next = steps.findIndex((s) => !s.done);
    return (
      <>
        <PageHead title="Trois étapes avant la première alerte">
          Tant qu'elles ne sont pas faites, une liste vide ne veut rien dire.
        </PageHead>
        <ol className="steps">
          {steps.map((s, i) => (
            <li key={s.text} className={s.done ? "done" : i === next ? "next" : ""}>
              <span className="step-num">{s.done ? "✓" : i + 1}</span>
              <span>{s.text}</span>
              {!s.done && (s.to
                ? <Link className={i === next ? "btn primary" : "btn"} to={s.to}>{s.go}</Link>
                : <button className={i === next ? "primary" : ""} disabled={info.scope === 0} onClick={onRun}>{s.go}</button>)}
            </li>
          ))}
        </ol>
      </>
    );
  }
  const bad = info.sources.filter((s) => s.state !== "ok");
  return (
    <PageHead title={bad.length ? "Impossible de conclure" : "Rien à traiter"}>
      {bad.length
        ? "Aucune alerte en base, mais une partie des sources n'est pas à jour."
        : `Dernière vérification le ${formatDate(info.last_run, true)}, sources à jour.`}
    </PageHead>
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
        <p className="banner">
          Données incomplètes : {bad.map((s) => `${s.label} ${SOURCE_LABEL[s.state]}`).join(", ")}.{" "}
          <Link to="/admin/cycle">Voir les sources</Link>
        </p>
      )}
      {info.dry_run && <p className="banner">Mode simulation : aucun message n'est envoyé (DRY_RUN=1).</p>}
      {!info.dry_run && info.scope > 0 && info.last_run && info.channels.length === 0 && (
        <p className="banner">
          Aucun canal relié : les alertes ne sont visibles qu'ici. <Link to="/admin/canaux">Relier un canal</Link>
        </p>
      )}
      {info.held > 0 && (
        <p className="banner">{plural(info.held, "alerte")} P1 en attente de la prochaine plage horaire.</p>
      )}
    </>
  );
}

const params = () => new URLSearchParams(window.location.search);
const FOLLOW: Record<string, Status | ""> = { "a-prendre": "nouvelle", "en-cours": "en_cours" };

export function AlertsView({ admin }: { admin: boolean }) {
  const [tab, setTab] = useState<"open" | "closed">(params().get("etat") === "traitees" ? "closed" : "open");
  const [follow, setFollow] = useState(params().get("suivi") ?? "");
  const [prio, setPrio] = useState(params().get("priorite") ?? "");
  const [techno, setTechno] = useState(params().get("techno") ?? "");
  const [query, setQuery] = useState(params().get("q") ?? "");
  const [groups, setGroups] = useState<AlertGroup[] | null>(null);
  const [info, setInfo] = useState<Overview | null>(null);
  const [error, setError] = useState("");
  const [last, setLast] = useState<{ before: CveBrief[]; text: string } | null>(null);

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
    if (follow) next.set("suivi", follow);
    if (prio) next.set("priorite", prio);
    if (techno) next.set("techno", techno);
    if (query) next.set("q", query);
    const search = next.toString();
    window.history.replaceState(null, "", window.location.pathname + (search ? `?${search}` : ""));
  }, [tab, follow, prio, techno, query]);

  useEffect(() => {
    if (!last) return;
    const timer = setTimeout(() => setLast(null), 10_000);
    return () => clearTimeout(timer);
  }, [last]);

  const act: Act = async (cves, status, note = "") => {
    try {
      await setAlertStatus(cves.map((c) => c.id), status, note);
      setLast({ before: cves, text: `${cves.length > 1 ? `${cves.length} alertes` : cves[0].id} : ${STATUS_LABEL[status]}` });
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const assign = async (cves: CveBrief[], to: string) => {
    try {
      await assignAlerts(cves.map((c) => c.id), to);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const undo = async () => {
    if (!last) return;
    setLast(null);
    try {
      for (const c of last.before) await setAlertStatus([c.id], c.status, c.note ?? "");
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
        (tab === "closed" || !FOLLOW[follow] || c.status === FOLLOW[follow]) &&
        (!needle || `${g.techno} ${c.id} ${c.title ?? ""}`.toLowerCase().includes(needle)));
      return {
        ...g, cves, count: cves.length,
        priority: cves.some((c) => c.priority === "P0") ? "P0" as const : g.priority === "P0" ? "P1" as const : g.priority,
        max_cvss: cves.reduce<number | null>((m, c) => (c.cvss !== null && c.cvss > (m ?? -1) ? c.cvss : m), null),
      };
    }).filter((g) => g.count > 0).sort((a, b) =>
      a.priority.localeCompare(b.priority) || (b.max_cvss ?? 0) - (a.max_cvss ?? 0) || b.date.localeCompare(a.date));
  }, [groups, tab, follow, prio, techno, query]);

  // Une CVE peut toucher deux technos : on compte des failles, pas des lignes.
  const all = useMemo(() =>
    Array.from(new Map((groups ?? []).flatMap((g) => g.cves).map((c) => [c.id, c])).values()), [groups]);
  const p0 = all.filter((c) => c.priority === "P0").length;
  const p1 = all.length - p0;

  useEffect(() => {
    if (tab === "open") document.title = p0 ? `(${p0}) Gardiave` : "Gardiave";
  }, [tab, p0]);

  if (!groups || !info) return <div className="page">{error ? <p className="error">{error}</p> : <p className="dim">Chargement…</p>}</div>;

  const started = info.scope > 0 && info.last_run !== null;
  const clear = () => { setFollow(""); setPrio(""); setTechno(""); setQuery(""); };
  const free = all.filter((c) => c.status === "nouvelle").length;

  return (
    <div className="page">
      <Banners info={info} />
      {error && <p className="error" role="alert">{error}</p>}

      {tab === "closed" ? <PageHead title="Alertes traitées">Patchées, ou ignorées avec leur motif.</PageHead>
        : all.length === 0 ? <Empty info={info} onRun={run} />
        : (
          <PageHead title={p0 ? `${plural(p0, "faille")} à traiter tout de suite` : `${plural(p1, "faille")} à planifier`}
            actions={<Menu label="Télécharger un rapport" text="Exporter">
              <a href="/export.pdf">Rapport PDF</a><a href="/export.md">Rapport Markdown</a>
            </Menu>}>
            {p0 > 0 && p1 > 0 && `${plural(p1, "autre")} à planifier. `}Les plus graves d'abord.
          </PageHead>
        )}

      {(started || groups.length > 0) && (
        <div className="filters">
          <div className="seg" role="group" aria-label="État">
            <button aria-pressed={tab === "open"} onClick={() => setTab("open")}>Ouvertes</button>
            <button aria-pressed={tab === "closed"} onClick={() => setTab("closed")}>Traitées</button>
          </div>
          {groups.length > 0 && (
            <>
              {tab === "open" && (
                <div className="seg" role="group" aria-label="Suivi">
                  {[["", "Toutes", all.length], ["a-prendre", "À prendre", free], ["en-cours", "En cours", all.length - free]].map(([key, label, n]) => (
                    <button key={key} aria-pressed={follow === key} onClick={() => setFollow(String(key))}>{label} <em>{n}</em></button>
                  ))}
                </div>
              )}
              <select value={prio} onChange={(e) => setPrio(e.target.value)} aria-label="Priorité">
                <option value="">P0 et P1</option><option value="P0">P0, tout de suite</option><option value="P1">P1, à planifier</option>
              </select>
              <select value={techno} onChange={(e) => setTechno(e.target.value)} aria-label="Techno">
                <option value="">Toutes les technos</option>
                {technos.map((t) => <option key={t}>{t}</option>)}
              </select>
              <input type="search" value={query} onChange={(e) => setQuery(e.target.value)}
                placeholder="CVE, titre ou techno" aria-label="Rechercher" />
            </>
          )}
        </div>
      )}

      {shown.map((g) => <Group key={`${g.techno}-${g.date}`} group={g} act={act} assign={admin ? assign : undefined} />)}

      {shown.length === 0 && groups.length > 0 && (
        <p className="panel">Aucune alerte ne correspond à ces filtres. <button className="link" onClick={clear}>Tout afficher</button></p>
      )}
      {tab === "closed" && groups.length === 0 && <p className="panel">Aucune alerte traitée pour l'instant.</p>}

      {groups.length > 0 && tab === "open" && (
        <p className="foot">
          Seules les failles des {info.window_days} derniers jours lèvent une alerte, plus celles qui entrent au
          KEV ou dont le risque d'exploitation vient de bondir. Une dépendance importée avec sa version est
          signalée ici même si la faille est ancienne, sans message.
        </p>
      )}

      {last && (
        <p className="toast" role="status">{last.text} <button className="link" onClick={undo}>Annuler</button></p>
      )}
    </div>
  );
}
