import { useEffect, useState } from "react";
import { assignAlerts, setAlertStatus } from "./api";
import { STATUS_LABEL } from "./format";
import type { CveBrief, Status } from "./types";

/** Changer l'état d'alertes, les confier, annuler. Commun à la liste et au Kanban. */
export function useTriage(reload: () => Promise<void>) {
  const [error, setError] = useState("");
  const [last, setLast] = useState<{ before: CveBrief[]; text: string } | null>(null);

  useEffect(() => {
    if (!last) return;
    const timer = setTimeout(() => setLast(null), 10_000);
    return () => clearTimeout(timer);
  }, [last]);

  const run = async (action: () => Promise<unknown>) => {
    try {
      await action();
      setError("");
      await reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const act = (cves: CveBrief[], status: Status, note = "") => run(async () => {
    await setAlertStatus(cves.map((c) => c.id), status, note);
    setLast({ before: cves, text: `${cves.length > 1 ? `${cves.length} alertes` : cves[0].id} : ${STATUS_LABEL[status]}` });
  });

  const assign = (cves: CveBrief[], to: string) => run(() => assignAlerts(cves.map((c) => c.id), to));

  const undo = () => run(async () => {
    setLast(null);
    for (const c of last?.before ?? []) await setAlertStatus([c.id], c.status, c.note ?? "", true);
  });

  const toast = last && (
    <p className="toast" role="status">{last.text} <button className="link" onClick={undo}>Annuler</button></p>
  );
  return { act, assign, toast, error, setError };
}
