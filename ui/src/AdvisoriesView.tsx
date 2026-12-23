import { useEffect, useState } from "react";
import { getAdvisories, refreshAdvisories } from "./api";
import type { Advisory } from "./api";
import { formatDate } from "./format";

export function AdvisoriesView() {
  const [mine, setMine] = useState(false);
  const [items, setItems] = useState<Advisory[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(true);

  const load = () =>
    getAdvisories()
      .then((d) => setItems(d.items))
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));

  useEffect(() => {
    load();
  }, []);

  const refresh = async () => {
    setNote("rafraîchissement…");
    try {
      const res = await refreshAdvisories();
      const total = Object.values(res.totals).reduce((a, b) => a + b, 0);
      setNote(`${total} avis récupérés`);
      await load();
    } catch (e) {
      setError((e as Error).message);
      setNote("");
    }
  };

  return (
    <div className="advisories">
      <header className="page-head">
        <div>
          <h2>Avis éditeurs</h2>
          <p>
            CERT-FR, distributions et projets, relus à chaque cycle. Ceux qui citent une techno de ton
            périmètre sont signalés, mais n'envoient pas de message.
          </p>
        </div>
        <div className="page-actions">
          <button onClick={refresh}>Rafraîchir les flux</button>
        </div>
      </header>

      {error && <p className="error">{error}</p>}
      {note && <p className="ok">{note}</p>}
      {loading && <p className="muted">Chargement…</p>}

      {!loading && items.length === 0 && (
        <p className="muted">
          Aucun avis pour l'instant. Lance « Rafraîchir les flux » pour la première récupération.
        </p>
      )}

      {items.length > 0 && (
        <div className="filters">
          <div className="seg" role="group" aria-label="Filtre">
            <button aria-pressed={!mine} onClick={() => setMine(false)}>Tous</button>
            <button aria-pressed={mine} onClick={() => setMine(true)}>
              Dans mon périmètre ({items.filter((i) => i.technos.length > 0).length})
            </button>
          </div>
        </div>
      )}
      <ul className="advisory-list">
        {items.filter((i) => !mine || i.technos.length > 0).map((item) => (
          <li key={item.id}>
            <span className="advisory-source">{item.source}</span>
            <span>
              {item.url ? <a href={item.url} target="_blank" rel="noreferrer">{item.title}</a> : item.title}{" "}
              {item.technos.map((t) => <span key={t} className="tag good">{t}</span>)}
            </span>
            <span className="mono muted">{formatDate(item.published)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
