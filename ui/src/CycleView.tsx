import { useEffect, useState } from "react";
import { getCycle, runCycleNow, setSchedule } from "./api";
import type { CycleStatus } from "./api";
import { SOURCE_LABEL, formatDate } from "./format";
import { Field, SaveBar, useSettings } from "./useSettings";

export function CycleView() {
  const form = useSettings();
  const [status, setStatus] = useState<CycleStatus | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const load = () => getCycle().then(setStatus).catch((e: Error) => setError(e.message));
  useEffect(() => {
    load();
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, []);

  const act = async (action: () => Promise<unknown>, message: string) => {
    setError("");
    setNote("");
    try {
      await action();
      setNote(message);
      await load();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const last = status?.last_run;

  return (
    <div className="cycle">
      <header className="page-head">
        <div>
          <h2>Cycle de collecte</h2>
          <p>La collecte tourne jour et nuit. Seuls les messages P1 attendent la plage horaire.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {note && <p className="ok" role="status">{note}</p>}

      <section className="panel-2">
        <h3>Lancer maintenant</h3>
        <div className="row-inline wrap">
          <button className="primary" disabled={!status || status.running}
            onClick={() => act(runCycleNow, "cycle lancé")}>
            {status?.running ? "Cycle en cours…" : "Lancer un cycle"}
          </button>
          {last && (
            <span className={last.stats.error ? "error" : "muted"}>
              Dernier : {formatDate(last.started_at, true)}
              {last.stats.error ? `, en échec : ${last.stats.error}`
                : `, ${last.stats.candidates ?? 0} CVE évaluées, ${last.stats.created ?? 0} nouvelle(s) alerte(s)`}
            </span>
          )}
        </div>
      </section>

      <section className="panel-2">
        <h3>Sources</h3>
        <ul className="sources">
          {status?.sources.map((s) => (
            <li key={s.name}>
              <span>{s.label}</span>
              <span className={`tag ${s.state === "ok" ? "good" : s.state === "never" ? "" : "bad"}`}>{SOURCE_LABEL[s.state]}</span>
              <span className="muted">
                {s.error ?? (s.last_ok ? `${formatDate(s.last_ok, true)}, ${(s.items ?? 0).toLocaleString("fr-FR")} éléments` : "")}
              </span>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel-2">
        <h3>Fréquence</h3>
        <div className="schedule-grid">
          {status?.schedules.map((s) => (
            <button key={s.key} className={status.schedule === s.key ? "schedule on" : "schedule"}
              aria-pressed={status.schedule === s.key}
              onClick={() => act(() => setSchedule(s.key), "fréquence appliquée")}>{s.label}</button>
          ))}
        </div>
      </section>

      <section className="panel-2">
        <h3>Plage horaire des messages P1</h3>
        <div className="fields">
          <Field form={form} name="SCHEDULE_HOURS" label="Heures" hint="8-20 : de 8 h à 20 h, heure de Paris par défaut" />
          <Field form={form} name="SCHEDULE_DAYS" label="Jours" hint="mon-fri, ou une liste : mon,wed,sat" />
          <Field form={form} name="PUBLIC_BASE_URL" label="Adresse de Gardiave" hint="utilisée dans les liens des messages" />
        </div>
        <label className="check">
          <input type="checkbox" checked={form.get("PUSH_P0_ANYTIME") === true}
            onChange={(e) => form.set("PUSH_P0_ANYTIME", e.target.checked)} />
          Envoyer les P0 à toute heure, y compris la nuit et le week-end
        </label>
        <SaveBar form={form} />
      </section>
    </div>
  );
}
