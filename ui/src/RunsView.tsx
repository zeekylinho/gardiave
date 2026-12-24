import { useEffect, useState } from "react";
import { getRuns } from "./api";
import { formatDate } from "./format";
import { PageHead } from "./parts";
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

  if (loading) return <p className="page dim">Chargement…</p>;
  if (error) return <p className="page error">{error}</p>;
  if (!runs.length) {
    return <p className="page dim">Aucun cycle enregistré. Lance-en un depuis Réglages, Cycle et horaires.</p>;
  }

  return (
    <div className="page">
      <PageHead title="Cycles">Les 30 derniers passages de la collecte, du plus récent au plus ancien.</PageHead>
      <div className="panel scroll"><table>
        <thead>
          <tr>
            <th>Début</th>
            <th>Résultat</th>
            <th>CVE évaluées</th>
            <th>P0</th>
            <th>P1</th>
            <th>Nouvelles alertes</th>
            <th>P1 en attente</th>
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
                <td className={problems.length ? "error" : ""}>
                  {problems.length ? problems.join(" ; ") : sent.length ? `Envoyé : ${sent.join(", ")}`
                    : s.groups ? "Aucun canal relié" : "Rien à envoyer"}
                </td>
                <td>{s.candidates ?? 0}</td>
                <td>{s.P0 ?? 0}</td>
                <td>{s.P1 ?? 0}</td>
                <td>{s.created ?? 0}</td>
                <td>{s.held ?? 0}</td>
              </tr>
            );
          })}
        </tbody>
      </table></div>
    </div>
  );
}
