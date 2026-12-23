import { useEffect, useState } from "react";
import { getRuns } from "./api";
import { formatDate } from "./format";
import type { RunRow } from "./types";

export function RunsView() {
  const [runs, setRuns] = useState<RunRow[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getRuns()
      .then((d) => setRuns(d.items))
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="runs muted">Chargement…</p>;
  if (error) return <p className="runs error">{error}</p>;
  if (!runs.length) {
    return <p className="runs muted">Aucun cycle enregistré. Lance-en un depuis Réglages, Cycle et horaires.</p>;
  }

  return (
    <div className="runs">
      <table>
        <thead>
          <tr>
            <th>Début</th>
            <th>Candidats</th>
            <th>P0</th>
            <th>P1</th>
            <th>Créées</th>
            <th>Groupes</th>
            <th>En attente</th>
            <th>Résultat</th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => {
            const s = run.stats;
            const problems = [
              s.error,
              ...Object.entries(s.source_errors ?? {}).map(([name, why]) => `${name} : ${why}`),
              ...(s.receipts ?? []).filter((r) => !r.ok).map((r) => `${r.channel} : ${r.detail}`),
            ].filter(Boolean);
            const sent = (s.receipts ?? []).filter((r) => r.ok && r.channel !== "dryrun").map((r) => r.channel);
            return (
              <tr key={run.id}>
                <td>{formatDate(run.started_at, true)}</td>
                <td>{s.candidates ?? 0}</td>
                <td>{s.P0 ?? 0}</td>
                <td>{s.P1 ?? 0}</td>
                <td>{s.created ?? 0}</td>
                <td>{s.groups ?? 0}</td>
                <td>{s.held ?? 0}</td>
                <td className={problems.length ? "error" : ""}>
                  {problems.length ? problems.join(" ; ") : sent.length ? `envoyé : ${sent.join(", ")}`
                    : s.groups ? "aucun canal relié" : "rien à envoyer"}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
