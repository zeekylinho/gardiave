import { useEffect, useState } from "react";
import { previewSettings } from "./api";
import { Field, SaveBar, useSettings } from "./useSettings";

const LIMITS = ["EPSS_P0", "EPSS_P1", "CVSS_P0", "CVSS_P1"];

export function ThresholdsView() {
  const form = useSettings();
  const [preview, setPreview] = useState<{ P0: number; P1: number; days: number } | null>(null);
  const [note, setNote] = useState("");
  const values = JSON.stringify(LIMITS.map((k) => form.draft[k]));

  useEffect(() => setPreview(null), [values]);

  const simulate = async () => {
    setNote("calcul…");
    try {
      setPreview(await previewSettings(Object.fromEntries(LIMITS.map((k) => [k, form.get(k)]))));
      setNote("");
    } catch (e) {
      setNote((e as Error).message);
    }
  };

  return (
    <div className="cycle">
      <header className="page-head">
        <div>
          <h2>Seuils d'alerte</h2>
          <p>Une faille du KEV est toujours P0. Ces seuils décident pour toutes les autres.</p>
        </div>
      </header>

      <section className="panel-2">
        <h3><span className="prio p0">P0</span> envoyée tout de suite</h3>
        <div className="fields">
          <Field form={form} name="EPSS_P0" label="EPSS à partir de" type="number" step="0.05" hint="probabilité d'exploitation, de 0 à 1" />
          <Field form={form} name="CVSS_P0" label="CVSS à partir de" type="number" step="0.1" hint="gravité, de 0 à 10, sur une CVE mûre" />
          <Field form={form} name="CVE_MATURE_HOURS" label="CVE mûre après (heures)" type="number" step="1" hint="laisse le temps aux corrections de score" />
        </div>
      </section>
      <section className="panel-2">
        <h3><span className="prio p1">P1</span> envoyée pendant la plage horaire</h3>
        <div className="fields">
          <Field form={form} name="EPSS_P1" label="EPSS à partir de" type="number" step="0.05" />
          <Field form={form} name="CVSS_P1" label="CVSS à partir de" type="number" step="0.1" />
          <Field form={form} name="NEW_WINDOW_HOURS" label="Nouvelle pendant (heures)" type="number" step="24" hint="720 h = 30 jours, au-delà pas d'alerte" />
        </div>
      </section>

      <section className="panel-2">
        <h3>Essayer avant d'enregistrer</h3>
        <div className="row-inline">
          <button onClick={simulate}>Simuler</button>
          <span className="muted" role="status">
            {preview
              ? <>Sur les {preview.days} derniers jours : <strong className="prio p0">{preview.P0} P0</strong> et{" "}
                <strong className="prio p1">{preview.P1} P1</strong> pour ton périmètre.</>
              : note || "Compte les alertes que ces seuils auraient données."}
          </span>
        </div>
      </section>
      <SaveBar form={form} />
    </div>
  );
}
