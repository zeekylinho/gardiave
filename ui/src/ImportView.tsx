import { useState } from "react";
import { addEntries, detectInventory } from "./api";
import type { Watchable } from "./api";
import { plural } from "./format";
import { Link } from "./router";

const FORMATS = ["requirements.txt", "package.json", "composer.json", "go.mod", "Gemfile", "inventaire.csv"];
const KIND = { package: "dépendance", family: "famille", product: "produit" };

export function ImportView({ onChange }: { onChange: () => void }) {
  const [filename, setFilename] = useState("requirements.txt");
  const [content, setContent] = useState("");
  const [items, setItems] = useState<Watchable[] | null>(null);
  const [skipped, setSkipped] = useState<Set<string>>(new Set());
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await action();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const analyse = () => run(async () => {
    const found = await detectInventory(filename, content);
    if (found.error) throw new Error(found.error);
    setItems(found.items);
    setSkipped(new Set());
  });

  const usable = (items ?? []).filter((i) => i.entry);
  const chosen = usable.filter((i) => !skipped.has(i.entry!));

  const add = () => run(async () => {
    await addEntries(chosen.map((i) => ({ entry: i.entry!, version: i.kind === "package" ? null : i.version })));
    setMessage(`${plural(chosen.length, "entrée")} ajoutée${chosen.length > 1 ? "s" : ""} au périmètre.`);
    setItems(null);
    onChange();
  });

  const toggle = (entry: string) => {
    const next = new Set(skipped);
    if (!next.delete(entry)) next.add(entry);
    setSkipped(next);
  };

  return (
    <div className="import">
      <header className="page-head">
        <div>
          <h2>Importer ce que tu utilises vraiment</h2>
          <p>
            Un fichier de dépendances, ou un CSV de ton parc avec les colonnes <code>techno</code> et{" "}
            <code>version</code>. Rien n'est ajouté avant ta validation.
          </p>
        </div>
      </header>

      <div className="row-inline wrap">
        <label className="file-btn">
          Choisir un fichier
          <input type="file" accept=".txt,.json,.mod,.csv,Gemfile" onChange={async (e) => {
            const file = e.target.files?.[0];
            if (!file) return;
            setFilename(file.name);
            setContent(await file.text());
            setItems(null);
          }} />
        </label>
        <select value={filename} onChange={(e) => setFilename(e.target.value)} aria-label="Format">
          {Array.from(new Set([...FORMATS, filename])).map((f) => <option key={f}>{f}</option>)}
        </select>
        <button className="primary" onClick={analyse} disabled={busy || !content.trim()}>Analyser</button>
      </div>

      <textarea className="manifest" value={content} aria-label="Contenu du fichier"
        placeholder={"django==4.2.1\nrequests>=2.31\npsycopg2-binary==2.9.9"}
        onChange={(e) => { setContent(e.target.value); setItems(null); }} />

      {error && <p className="error" role="alert">{error}</p>}
      {message && <p className="ok" role="status">{message} <Link to="/perimetre">Voir le périmètre</Link></p>}

      {items && (
        <section className="panel-2">
          <h3>{plural(usable.length, "entrée")} surveillable{usable.length > 1 ? "s" : ""} sur {items.length}</h3>
          <ul className="detected">
            {items.map((i) => (
              <li key={i.entry ?? i.label} className={i.entry ? "" : "off"}>
                <label>
                  <input type="checkbox" disabled={!i.entry} checked={!!i.entry && !skipped.has(i.entry)}
                    onChange={() => toggle(i.entry!)} />
                  <span className="mono">{i.label}</span>
                </label>
                <span className="mono muted">{i.version ?? i.reason ?? "toutes versions"}</span>
                <span className="muted">{KIND[i.kind]}</span>
              </li>
            ))}
          </ul>
          <button className="primary" onClick={add} disabled={busy || chosen.length === 0}>
            Ajouter {plural(chosen.length, "entrée")}
          </button>
        </section>
      )}
    </div>
  );
}
