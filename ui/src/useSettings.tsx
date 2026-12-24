import { useEffect, useState } from "react";
import { getSettings, saveSettings } from "./api";
import type { Settings } from "./api";

/** Un formulaire de réglages : lit, garde les modifications en attente, enregistre. */
export function useSettings() {
  const [saved, setSaved] = useState<Settings | null>(null);
  const [draft, setDraft] = useState<Settings>({});
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  useEffect(() => {
    getSettings().then((d) => setSaved(d.values)).catch((e: Error) => setError(e.message));
  }, []);

  const save = async () => {
    setError("");
    try {
      setSaved((await saveSettings(draft)).values);
      setDraft({});
      setDone(true);
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  };

  return {
    ready: saved !== null, error, done, save, draft,
    dirty: Object.keys(draft).length > 0,
    get: (key: string) => draft[key] ?? saved?.[key] ?? "",
    set: (key: string, value: string | number | boolean) => {
      setDone(false);
      setDraft((d) => ({ ...d, [key]: value }));
    },
  };
}

type Form = ReturnType<typeof useSettings>;

/** `scale` affiche une autre unité que celle stockée : 0,9 en base se lit et se saisit « 90 % ». */
export function Field({ form, name, label, hint, type = "text", step, scale = 1 }: {
  form: Form; name: string; label: string; hint?: string; type?: string; step?: string; scale?: number;
}) {
  const raw = form.get(name);
  const shown = scale === 1 || raw === "" ? String(raw) : String(+(Number(raw) * scale).toFixed(4));
  return (
    <label className="field">
      <span>{label}</span>
      <input type={type} step={step} value={shown}
        onChange={(e) => form.set(name, scale === 1 || e.target.value === "" ? e.target.value : Number(e.target.value) / scale)}
        autoComplete={type === "password" ? "new-password" : "off"} />
      {hint && <em>{hint}</em>}
    </label>
  );
}

export function SaveBar({ form }: { form: Form }) {
  return (
    <div className={form.dirty ? "savebar dirty" : "savebar"}>
      <button className="primary" disabled={!form.dirty} onClick={form.save}>Enregistrer</button>
      {form.dirty && <span>Modifications non enregistrées</span>}
      {form.done && <span className="good" role="status">Enregistré, appliqué tout de suite</span>}
      {form.error && <span className="error" role="alert">{form.error}</span>}
    </div>
  );
}
