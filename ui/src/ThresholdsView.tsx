import { useEffect, useState } from "react";
import { previewSettings } from "./api";
import { PageHead } from "./parts";
import { Field, SaveBar, useSettings } from "./useSettings";

const LIMITS = ["EPSS_P0", "EPSS_P1", "CVSS_P0", "CVSS_P1"];

export function ThresholdsView() {
  const form = useSettings();
  const [preview, setPreview] = useState<{ P0: number; P1: number; days: number } | null>(null);
  const [error, setError] = useState("");
  const values = JSON.stringify(Object.fromEntries(LIMITS.map((k) => [k, form.get(k)])));

  // L'effet des seuils se voit pendant qu'on les règle, avant d'enregistrer.
  useEffect(() => {
    if (!form.ready) return;
    const timer = setTimeout(() => {
      previewSettings(JSON.parse(values)).then((p) => { setPreview(p); setError(""); })
        .catch((e: Error) => { setPreview(null); setError(e.message); });
    }, 400);
    return () => clearTimeout(timer);
  }, [form.ready, values]);

  return (
    <div className="page">
      <PageHead title="Seuils d'alerte">
        Une faille du KEV est toujours P0. Ces seuils décident pour toutes les autres.
      </PageHead>

      <section className="preview" aria-live="polite">
        {preview && <p><strong>{preview.P0}</strong> P0 <strong>{preview.P1}</strong> P1</p>}
        <span>{error || !preview ? error || "Calcul…" : `pour ton périmètre sur les ${preview.days} derniers jours${form.dirty ? ", avec ces nouveaux seuils" : ""}`}</span>
      </section>

      <div className="pair">
        <section className="panel">
          <h2>P0, envoyée tout de suite</h2>
          <Field form={form} name="EPSS_P0" label="Risque EPSS à partir de (%)" type="number" step="5" scale={100} hint="probabilité d'exploitation sous 30 jours" />
          <Field form={form} name="CVSS_P0" label="Gravité CVSS à partir de" type="number" step="0.1" hint="de 0 à 10, sur une CVE mûre" />
          <Field form={form} name="CVE_MATURE_HOURS" label="CVE mûre après (heures)" type="number" step="1" hint="laisse le temps aux corrections de score" />
        </section>
        <section className="panel">
          <h2>P1, envoyée aux heures choisies</h2>
          <Field form={form} name="EPSS_P1" label="Risque EPSS à partir de (%)" type="number" step="5" scale={100} />
          <Field form={form} name="CVSS_P1" label="Gravité CVSS à partir de" type="number" step="0.1" />
          <Field form={form} name="NEW_WINDOW_HOURS" label="Alerter si publiée depuis moins de (jours)" type="number" step="1" scale={1 / 24} hint="au-delà, seul le KEV ou un bond de l'EPSS alerte" />
        </section>
      </div>
      <SaveBar form={form} />
    </div>
  );
}
