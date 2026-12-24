import { useEffect, useState } from "react";
import { getCycle, runCycleNow, setSchedule } from "./api";
import type { CycleStatus } from "./api";
import { SOURCE_LABEL, formatDate, plural } from "./format";
import { PageHead } from "./parts";
import { Field, SaveBar, useSettings } from "./useSettings";

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
const DAY_LABELS = ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"];

/** `mon-fri` ou `mon,wed` vers des numéros de jour, comme `parse_days` côté serveur. */
function parseDays(value: string): Set<number> {
  const out = new Set<number>();
  for (const part of value.toLowerCase().split(",")) {
    const [first, last = first] = part.trim().split("-").map((d) => DAYS.indexOf(d));
    if (first < 0 || last < 0) continue;
    for (let n = 0; n <= (last - first + 7) % 7; n++) out.add((first + n) % 7);
  }
  return out;
}

/** Quand les P1 partent : on coche des jours, on choisit deux heures. */
function Slot({ form }: { form: ReturnType<typeof useSettings> }) {
  const days = parseDays(String(form.get("SCHEDULE_DAYS")));
  const [from, to] = String(form.get("SCHEDULE_HOURS")).split("-").map(Number);
  const toggle = (day: number) => {
    const next = new Set(days);
    if (!next.delete(day)) next.add(day);
    if (next.size) form.set("SCHEDULE_DAYS", DAYS.filter((_, i) => next.has(i)).join(","));
  };
  const hours = (first: number, last: number) =>
    Array.from({ length: last - first + 1 }, (_, i) => <option key={i} value={first + i}>{first + i} h</option>);
  return (
    <>
      <div className="seg days" role="group" aria-label="Jours">
        {DAY_LABELS.map((label, i) => (
          <button key={label} aria-pressed={days.has(i)} onClick={() => toggle(i)}>{label}</button>
        ))}
      </div>
      <div className="row">
        <span>De</span>
        <select aria-label="Heure de début" value={from} onChange={(e) => form.set("SCHEDULE_HOURS", `${e.target.value}-${to}`)}>{hours(0, to - 1)}</select>
        <span>à</span>
        <select aria-label="Heure de fin" value={to} onChange={(e) => form.set("SCHEDULE_HOURS", `${from}-${e.target.value}`)}>{hours(from + 1, 24)}</select>
      </div>
    </>
  );
}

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
    <div className="page">
      <PageHead title="Cycle et horaires" actions={
        <button className="primary" disabled={!status || status.running} onClick={() => act(runCycleNow, "Cycle lancé.")}>
          {status?.running ? "Cycle en cours…" : "Lancer un cycle"}
        </button>
      }>
        {last && (last.stats.error
          ? <span className="error">Dernier cycle en échec, le {formatDate(last.started_at, true)} : {last.stats.error}</span>
          : `Dernier cycle le ${formatDate(last.started_at, true)} : ${last.stats.candidates ?? 0} CVE évaluées, ${plural(last.stats.created ?? 0, "alerte")} de plus.`)}
      </PageHead>
      {error && <p className="error" role="alert">{error}</p>}
      {note && <p className="good" role="status">{note}</p>}

      <section className="panel">
        <h2>Sources</h2>
        <ul className="sources">
          {status?.sources.map((s) => (
            <li key={s.name}>
              <span>{s.label}</span>
              <span className={s.state === "ok" ? "tag" : "tag hot"}>{SOURCE_LABEL[s.state]}</span>
              <span className="dim">
                {s.error ?? (s.last_ok ? `${formatDate(s.last_ok, true)}, ${(s.items ?? 0).toLocaleString("fr-FR")} éléments` : "")}
              </span>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel">
        <h2>Fréquence</h2>
        <label className="field">
          <span>Collecter</span>
          <select value={status?.schedule ?? ""} onChange={(e) => act(() => setSchedule(e.target.value), "Fréquence appliquée.")}>
            {status?.schedules.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
          <em>La collecte tourne jour et nuit.</em>
        </label>
      </section>

      <section className="panel">
        <h2>Quand envoyer les P1</h2>
        {form.ready && <Slot form={form} />}
        <label className="check">
          <input type="checkbox" checked={form.get("PUSH_P0_ANYTIME") === true}
            onChange={(e) => form.set("PUSH_P0_ANYTIME", e.target.checked)} />
          Envoyer les P0 à toute heure, y compris la nuit et le week-end
        </label>
      </section>

      <section className="panel">
        <h2>Liens des messages</h2>
        <Field form={form} name="PUBLIC_BASE_URL" label="Adresse de Gardiave" hint="celle que tes collègues ouvrent, ex. https://gardiave.interne" />
      </section>
      <SaveBar form={form} />
    </div>
  );
}
