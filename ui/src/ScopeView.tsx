import { useMemo, useState } from "react";
import { convertInventory } from "./api";
import { plural } from "./format";
import { PageHead } from "./parts";
import { Link } from "./router";
import type { Family, InventoryItem } from "./types";
import { useFamilyPicker } from "./useFamilyPicker";
import type { PickerState } from "./useFamilyPicker";

const SHOWN = 80; // par catégorie, les plus touchées d'abord
const isPackage = (item: InventoryItem) => /^[a-z.]+:.+@/.test(item.techno);

/** Une entrée surveillée, avec sa version si on la connaît. */
function Watched({ item, state }: { item: InventoryItem; state: PickerState }) {
  const [draft, setDraft] = useState<string | null>(null);
  return (
    <li className="watched">
      <strong>{item.label}</strong>
      {!isPackage(item) && (draft === null ? (
        <button className="link" onClick={() => setDraft(item.version ?? "")}
          title="Avec la version installée, Gardiave écarte les failles qui ne la touchent pas">
          {item.version ?? "Préciser la version"}
        </button>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); state.setVersion(item.techno, draft.trim()); setDraft(null); }}>
          <input type="text" autoFocus value={draft} placeholder="8.3.30" aria-label={`Version de ${item.label}`}
            onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setDraft(null)} />
          <button className="link">OK</button>
        </form>
      ))}
      <button className="remove" aria-label={`Retirer ${item.label}`} title="Retirer du périmètre"
        disabled={state.busy === item.techno} onClick={() => state.remove([item.techno])}>×</button>
    </li>
  );
}

/** Éditeurs entiers cochés par les versions d'avant : larges, et invisibles dans la grille. */
function Legacy({ items, state }: { items: InventoryItem[]; state: PickerState }) {
  const [result, setResult] = useState("");
  const convert = () => state.run("convert", async () => {
    const res = await convertInventory();
    setResult(res.families.length
      ? `${plural(res.replaced, "éditeur")} remplacé${res.replaced > 1 ? "s" : ""} par : ${res.families.join(", ")}.`
      : "Aucune famille reconnue, rien n'a changé.");
  });
  return (
    <section className="panel">
      <h2>Éditeurs entiers</h2>
      <p className="prose">
        Surveillés pour tous leurs produits. S'ils viennent d'une ancienne version de Gardiave, tu peux les
        remplacer par les familles que tu avais cochées, plus précises.
      </p>
      <ul className="watched-list">{items.map((i) => <Watched key={i.techno} item={i} state={state} />)}</ul>
      <div className="row">
        <button disabled={state.busy !== null} onClick={convert}>Convertir en familles</button>
        {result && <span className="good">{result}</span>}
      </div>
    </section>
  );
}

export function ScopeView({ onChange }: { onChange: () => void }) {
  const state = useFamilyPicker(onChange);
  const packages = state.items.filter(isPackage);
  const legacy = state.items.filter((i) => !i.techno.includes(":"));
  const chosen = state.items.filter((i) => !packages.includes(i) && !legacy.includes(i))
    .sort((a, b) => a.label.localeCompare(b.label));

  const grouped = useMemo(() => {
    const map: Record<string, Family[]> = {};
    for (const family of state.families) (map[family.category] ||= []).push(family);
    for (const list of Object.values(map)) {
      list.sort((a, b) => Number(b.watched) - Number(a.watched) || b.count - a.count);
    }
    return map;
  }, [state.families]);

  return (
    <div className="page">
      <PageHead title={state.items.length ? `${plural(state.items.length, "techno")} surveillée${state.items.length > 1 ? "s" : ""}` : "Que faut-il surveiller ?"}
        actions={<Link className="btn" to="/perimetre/import">Importer un fichier</Link>}>
        Coche ce que tu utilises. Avec la version installée, les failles qui ne te touchent pas sont écartées.
      </PageHead>
      {state.error && <p className="error" role="alert">{state.error}</p>}

      {chosen.length > 0 && (
        <ul className="watched-list">{chosen.map((i) => <Watched key={i.techno} item={i} state={state} />)}</ul>
      )}
      {packages.length > 0 && (
        <details className="panel">
          <summary>{plural(packages.length, "dépendance")} suivie{packages.length > 1 ? "s" : ""} par version</summary>
          <ul className="watched-list">{packages.map((i) => <Watched key={i.techno} item={i} state={state} />)}</ul>
        </details>
      )}
      {legacy.length > 0 && <Legacy items={legacy} state={state} />}

      <h2 className="section-title">Ajouter une techno</h2>
      <input className="search-big" type="search" placeholder="Chercher parmi les familles et les éditeurs"
        aria-label="Chercher une famille ou un éditeur" value={state.query} onChange={(e) => state.setQuery(e.target.value)} />

      {state.loading && <p className="dim">Chargement…</p>}
      {!state.loading && state.families.length === 0 && (state.query
        ? <p className="panel">Rien ne correspond à « {state.query} ». Essaie le nom de l'éditeur.</p>
        : <p className="banner">
            Le catalogue est vide. Lance <code>python -m app.cli setup</code> dans le conteneur, puis recharge la page.
          </p>)}

      {state.categories.map((cat) => {
        const items = grouped[cat.key] ?? [];
        if (!items.length) return null;
        const watched = items.filter((f) => f.watched).length;
        return (
          <details key={`${cat.key}-${state.query !== ""}`} className="panel category" open={state.query !== ""}>
            <summary>
              <span><strong>{cat.label}</strong><span className="dim">{cat.description}</span></span>
              <span className="dim">{watched > 0 && `${plural(watched, "cochée")} sur `}{plural(items.length, "famille")}</span>
            </summary>
            <div className="families">
              {items.slice(0, SHOWN).map((f) => (
                <label key={f.key} title={`${plural(f.count, "produit")} : ${f.vendors.slice(0, 6).join(", ")}`}>
                  <input type="checkbox" checked={f.watched} disabled={state.busy === f.key} onChange={() => state.toggle(f)} />
                  <span>{f.label}</span>
                </label>
              ))}
            </div>
            {items.length > SHOWN && (
              <p className="dim">Et {(items.length - SHOWN).toLocaleString("fr-FR")} autres, plus rares : cherche-les par nom.</p>
            )}
          </details>
        );
      })}
    </div>
  );
}
