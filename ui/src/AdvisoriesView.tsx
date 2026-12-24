import { useEffect, useState } from "react";
import { getAdvisories, refreshAdvisories } from "./api";
import type { Advisory } from "./api";
import { formatDate } from "./format";
import { PageHead } from "./parts";

export function AdvisoriesView() {
  const [mine, setMine] = useState(false);
  const [items, setItems] = useState<Advisory[]>([]);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(true);

  const load = () =>
    getAdvisories()
      .then((d) => {
        setItems(d.items);
        setMine(d.items.some((i) => i.technos.length > 0));
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));

  useEffect(() => {
    load();
  }, []);

  const refresh = async () => {
    setNote("Rafraîchissement…");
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
    <div className="page">
      <PageHead title="Avis éditeurs" actions={<button onClick={refresh}>Rafraîchir les flux</button>}>
        CERT-FR, distributions et projets, relus à chaque cycle. Ceux qui citent une techno de ton
        périmètre sont signalés, mais n'envoient pas de message.
      </PageHead>

      {error && <p className="error">{error}</p>}
      {note && <p className="good" role="status">{note}</p>}
      {loading && <p className="dim">Chargement…</p>}

      {!loading && items.length === 0 && (
        <p className="panel">
          Aucun avis pour l'instant. Lance « Rafraîchir les flux » pour la première récupération.
        </p>
      )}

      {items.length > 0 && (
        <div className="filters">
          <div className="seg" role="group" aria-label="Filtre">
            <button aria-pressed={mine} onClick={() => setMine(true)}>
              Dans mon périmètre <em>{items.filter((i) => i.technos.length > 0).length}</em>
            </button>
            <button aria-pressed={!mine} onClick={() => setMine(false)}>Tous <em>{items.length}</em></button>
          </div>
        </div>
      )}
      <ul className="advisory-list">
        {items.filter((i) => !mine || i.technos.length > 0).map((item) => (
          <li key={item.id}>
            <span className="dim">{item.source}</span>
            <span>
              {item.url ? <a href={item.url} target="_blank" rel="noreferrer">{item.title}</a> : item.title}{" "}
              {item.technos.map((t) => <span key={t} className="tag">{t}</span>)}
            </span>
            <span className="dim">{formatDate(item.published)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
