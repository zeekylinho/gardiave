import { useMemo, useState } from "react";
import { convertInventory } from "./api";
import { plural } from "./format";
import type { Family, InventoryItem } from "./types";
import { useFamilyPicker } from "./useFamilyPicker";
import type { PickerState } from "./useFamilyPicker";

/**
 * VARIANTE B — "densite totale, accordeons"
 *
 * Tout sur une seule page, categories repliables, familles en grille dense
 * sur plusieurs colonnes. Concu pour voir d'un coup d'oeil l'ensemble de son
 * parc et cocher ce qui saute aux yeux, sans navigation.
 */

const LETTER: Record<string, string> = {
  client: "C", langage: "L", serveur: "S", systeme: "O", web: "W",
  reseau: "R", librairie: "B", agent: "A", bureautique_serveur: "M",
  industriel: "I", autre: "?",
};

function Chip({ family, state }: { family: Family; state: PickerState }) {
  const busy = state.busy === family.key;
  return (
    <button
      type="button"
      className={family.watched ? "chip-w checked" : "chip-w"}
      aria-pressed={family.watched}
      onClick={() => state.toggle(family)}
      disabled={busy}
      title={`${family.count.toLocaleString("fr-FR")} technos · ${family.vendors.slice(0, 6).join(", ")}`}
    >
      <span className="chip-w-box">{busy ? "…" : family.watched ? "×" : ""}</span>
      <span className="chip-w-label">{family.label}</span>
      <span className="chip-w-count">{family.count > 999 ? Math.round(family.count / 100) / 10 + "k" : family.count}</span>
    </button>
  );
}

/** Une entrée surveillée, avec sa version si on la connaît. */
function Watched({ item, state }: { item: InventoryItem; state: PickerState }) {
  const [draft, setDraft] = useState<string | null>(null);
  const isPackage = /^[a-z.]+:.+@/.test(item.techno);
  return (
    <span className="b-watched-item">
      <span>{item.label}</span>
      {!isPackage && (draft === null ? (
        <button className="link version" onClick={() => setDraft(item.version ?? "")}
          title="Avec la version installée, Gardiave écarte les failles qui ne la touchent pas">
          {item.version ?? "+ version"}
        </button>
      ) : (
        <form onSubmit={(e) => { e.preventDefault(); state.setVersion(item.techno, draft.trim()); setDraft(null); }}>
          <input type="text" autoFocus value={draft} placeholder="8.3.30" aria-label={`Version de ${item.label}`}
            onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setDraft(null)} />
          <button className="link">ok</button>
        </form>
      ))}
      <button className="link b-watched-x" aria-label={`Retirer ${item.label}`} title="Retirer du périmètre"
        disabled={state.busy === item.techno} onClick={() => state.remove([item.techno])}>×</button>
    </span>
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
    <div className="b-legacy">
      <h3>Éditeurs entiers</h3>
      <p className="muted">
        Surveillés pour tous leurs produits. S'ils viennent d'une ancienne version de Gardiave, tu peux les
        remplacer par les familles que tu avais cochées, plus précises.
      </p>
      <div className="b-watched-list">{items.map((i) => <Watched key={i.techno} item={i} state={state} />)}</div>
      <div className="row-inline">
        <button disabled={state.busy !== null} onClick={convert}>Convertir en familles</button>
        {result && <span className="ok">{result}</span>}
      </div>
    </div>
  );
}

export default function VariantB({ onChange }: { onChange: () => void }) {
  const state = useFamilyPicker(onChange);
  const packages = state.items.filter((i) => /^[a-z.]+:.+@/.test(i.techno));
  const legacy = state.items.filter((i) => !i.techno.includes(":"));
  const chosen = state.items.filter((i) => !packages.includes(i) && !legacy.includes(i));

  const grouped = useMemo(() => {
    const map: Record<string, Family[]> = {};
    for (const family of state.families) {
      (map[family.category] ||= []).push(family);
    }
    for (const key of Object.keys(map)) {
      map[key].sort((a, b) => Number(b.watched) - Number(a.watched) || b.count - a.count);
    }
    return map;
  }, [state.families]);

  return (
    <div className="b-shell">
      <header className="b-head">
        <div className="b-title">
          <h2>Ce que je surveille</h2>
          <p className="b-summary">
            <strong>{state.items.length}</strong> entrée{state.items.length > 1 ? "s" : ""}, sur{" "}
            {state.families.length.toLocaleString("fr-FR")} familles {state.query ? "trouvées" : "connues"}
          </p>
        </div>
        <div className="b-controls">
          <input
            type="search"
            placeholder="Chercher une famille ou un éditeur"
            aria-label="Chercher"
            value={state.query}
            onChange={(e) => state.setQuery(e.target.value)}
          />
        </div>
      </header>

      {state.error && <p className="error">{state.error}</p>}
      {state.loading && <p className="muted">Chargement…</p>}

      {!state.loading && state.families.length === 0 && !state.query && (
        <p className="banner warn">
          Le catalogue est vide. Lance <code>python -m app.cli setup</code> dans le conteneur, puis recharge la page.
        </p>
      )}

      {state.items.length > 0 && (
        <section className="b-watched">
          <h3>Dans le périmètre</h3>
          <div className="b-watched-list">{chosen.map((i) => <Watched key={i.techno} item={i} state={state} />)}</div>
          {packages.length > 0 && (
            <details>
              <summary>{plural(packages.length, "dépendance")} suivie{packages.length > 1 ? "s" : ""} par version</summary>
              <div className="b-watched-list">{packages.map((i) => <Watched key={i.techno} item={i} state={state} />)}</div>
            </details>
          )}
          {legacy.length > 0 && <Legacy items={legacy} state={state} />}
        </section>
      )}

      <div className="b-sections">
        {state.categories.map((cat) => {
          const items = grouped[cat.key] ?? [];
          if (!items.length) return null;
          const watched = items.filter((f) => f.watched).length;
          const full = items.length > 0 && watched === items.length;
          return (
            <details key={cat.key} className="b-section" open={watched > 0 || state.query !== ""}>
              <summary className={full ? "full" : undefined}>
                <span className="b-letter">{LETTER[cat.key] ?? "·"}</span>
                <span className="b-cat">{cat.label}</span>
                <span className="b-cat-meta">
                  {items.length} famille{items.length > 1 ? "s" : ""}
                  {watched > 0 && <em> · {watched} cochée{watched > 1 ? "s" : ""}</em>}
                </span>
              </summary>
              <div className="b-grid">
                {items.slice(0, 400).map((family) => (
                  <Chip key={family.key} family={family} state={state} />
                ))}
              </div>
              {items.length > 400 && (
                <p className="muted b-more">
                  + {(items.length - 400).toLocaleString("fr-FR")} autres, affine la recherche
                </p>
              )}
            </details>
          );
        })}
      </div>
    </div>
  );
}
