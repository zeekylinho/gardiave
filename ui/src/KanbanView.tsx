import { useCallback, useEffect, useMemo, useState } from "react";
import type { DragEvent } from "react";
import { Fix } from "./AlertsView";
import { getAlertGroups } from "./api";
import { formatDate, severity } from "./format";
import { AssignForm, IgnoreForm, Menu, PageHead } from "./parts";
import { Link } from "./router";
import type { CveBrief, Status } from "./types";
import { useTriage } from "./useTriage";

/** Une CVE par carte : c'est elle qui a un état, même quand elle touche plusieurs technos. */
type Card = CveBrief & { technos: string[] };

const COLUMNS: { status: Status; label: string; move: string; empty: string; all: string }[] = [
  { status: "nouvelle", label: "À prendre", move: "Remettre à prendre", empty: "Rien à prendre.", all: "/alertes?suivi=a-prendre" },
  { status: "en_cours", label: "En cours", move: "Prendre en charge", empty: "Personne n'est dessus.", all: "/alertes?suivi=en-cours" },
  { status: "patchee", label: "Patchées", move: "Marquer patchée", empty: "Rien de patché.", all: "/alertes?etat=traitees" },
  { status: "ignoree", label: "Ignorées", move: "Ignorer", empty: "Rien d'ignoré.", all: "/alertes?etat=traitees" },
];
const SHOWN = 20; // par colonne, le reste est dans la liste

type Asking = { id: string; what: "ignore" | "assign" } | null;

export function KanbanView({ admin }: { admin: boolean }) {
  const [cards, setCards] = useState<Card[] | null>(null);
  const [failed, setFailed] = useState("");
  const [techno, setTechno] = useState("");
  const [query, setQuery] = useState("");
  const [dragged, setDragged] = useState<Card | null>(null);
  const [over, setOver] = useState<Status | null>(null);
  const [asking, setAsking] = useState<Asking>(null);

  const load = useCallback(async () => {
    try {
      const pages = await Promise.all([getAlertGroups("open"), getAlertGroups("closed")]);
      const byId = new Map<string, Card>();
      for (const group of pages.flatMap((p) => p.groups)) {
        for (const cve of group.cves) {
          const known = byId.get(cve.id);
          if (known) known.technos.push(group.techno);
          else byId.set(cve.id, { ...cve, technos: [group.techno] });
        }
      }
      setCards([...byId.values()]);
      setFailed("");
    } catch (e) {
      setFailed((e as Error).message);
    }
  }, []);
  const { act, assign, toast, error } = useTriage(load);

  useEffect(() => {
    load();
    const timer = setInterval(load, 60_000);
    return () => clearInterval(timer);
  }, [load]);

  const technos = useMemo(() => Array.from(new Set((cards ?? []).flatMap((c) => c.technos))).sort(), [cards]);
  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (cards ?? []).filter((c) => (!techno || c.technos.includes(techno)) &&
      (!needle || `${c.technos.join(" ")} ${c.id} ${c.title ?? ""} ${c.updated_by ?? ""}`.toLowerCase().includes(needle)));
  }, [cards, techno, query]);

  if (!cards) return <div className="page"><p className={failed ? "error" : "dim"}>{failed || "Chargement…"}</p></div>;

  // Ignorer demande un motif : la carte pose la question avant de bouger.
  const move = (card: Card, to: Status) => {
    if (card.status === to) return;
    if (to === "ignoree") setAsking({ id: card.id, what: "ignore" });
    else act([card], to);
  };
  const drop = (e: DragEvent, to: Status) => {
    e.preventDefault();
    setOver(null);
    if (dragged) move(dragged, to);
    setDragged(null);
  };

  return (
    <div className="page">
      <PageHead title="Kanban">Glisse une carte d'une colonne à l'autre, ou passe par son menu.</PageHead>
      {(error || failed) && <p className="error" role="alert">{error || failed}</p>}
      <div className="filters">
        <select value={techno} onChange={(e) => setTechno(e.target.value)} aria-label="Techno">
          <option value="">Toutes les technos</option>
          {technos.map((t) => <option key={t}>{t}</option>)}
        </select>
        <input type="search" value={query} onChange={(e) => setQuery(e.target.value)}
          placeholder="CVE, titre, techno ou responsable" aria-label="Rechercher" />
      </div>

      <div className="board">
        {COLUMNS.map((col) => {
          const closed = col.status === "patchee" || col.status === "ignoree";
          const list = shown.filter((c) => c.status === col.status).sort((a, b) => closed
            ? (b.updated_at ?? "").localeCompare(a.updated_at ?? "")
            : a.priority.localeCompare(b.priority) || (b.cvss ?? 0) - (a.cvss ?? 0));
          return (
            <section key={col.status} aria-label={col.label}
              className={over === col.status && dragged?.status !== col.status ? "lane over" : "lane"}
              onDragOver={(e) => { e.preventDefault(); setOver(col.status); }}
              onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setOver(null); }}
              onDrop={(e) => drop(e, col.status)}>
              <h2>{col.label} <span className="dim">{list.length}</span></h2>
              {list.slice(0, SHOWN).map((c) => (
                <article key={c.id} className={dragged?.id === c.id ? "ticket dragged" : "ticket"} draggable={asking?.id !== c.id}
                  onDragStart={(e) => { e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", c.id); setDragged(c); }}
                  onDragEnd={() => { setDragged(null); setOver(null); }}>
                  <Menu label={`Déplacer ${c.id}`}>
                    {COLUMNS.filter((to) => to.status !== c.status).map((to) => (
                      <button key={to.status} onClick={() => move(c, to.status)}>{to.move}</button>
                    ))}
                    {admin && !closed && <button onClick={() => setAsking({ id: c.id, what: "assign" })}>Confier à…</button>}
                  </Menu>
                  <div className="ticket-body">
                    <h3>
                      <span className={`score mark ${closed ? "done" : severity(c.cvss)}`}
                        aria-label={c.cvss === null ? "CVSS non évalué" : `CVSS ${c.cvss.toFixed(1)}`}>{c.cvss?.toFixed(1) ?? "?"}</span>
                      {c.technos.join(", ")}
                    </h3>
                    <p className="ticket-title">{c.title ?? "Sans titre"}</p>
                    {!closed && <Fix cve={c} />}
                    <p className="alert-meta">
                      <Link to={`/cve/${c.id}`} draggable={false}>{c.id}</Link>
                      {c.kev && !closed && <span>exploitée</span>}
                      {c.escalated && <span>aggravée</span>}
                      {c.status !== "nouvelle" && c.updated_by && <span className="who-is">{c.updated_by}</span>}
                      {closed && <span>{formatDate(c.updated_at)}</span>}
                    </p>
                    {c.note && <p className="dim">{c.note}</p>}
                    {asking?.id === c.id && (asking.what === "ignore"
                      ? <IgnoreForm onIgnore={(why) => { setAsking(null); act([c], "ignoree", why); }} onCancel={() => setAsking(null)} />
                      : <AssignForm onAssign={(to) => { setAsking(null); assign([c], to); }} onCancel={() => setAsking(null)} />)}
                  </div>
                </article>
              ))}
              {list.length === 0 && <p className="dim">{techno || query ? "Rien avec ces filtres." : col.empty}</p>}
              {list.length > SHOWN && <Link to={col.all}>Voir les {list.length} dans la liste</Link>}
            </section>
          );
        })}
      </div>
      {toast}
    </div>
  );
}
