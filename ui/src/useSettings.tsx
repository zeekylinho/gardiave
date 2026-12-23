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

export function Field({ form, name, label, hint, type = "text", step }: {
  form: Form; name: string; label: string; hint?: string; type?: string; step?: string;
}) {
  return (
    <label className="field">
      <span>{label}</span>
      <input type={type} step={step} value={String(form.get(name))} onChange={(e) => form.set(name, e.target.value)}
        autoComplete={type === "password" ? "new-password" : "off"} />
      {hint && <em>{hint}</em>}
    </label>
  );
}

export function SaveBar({ form }: { form: Form }) {
  return (
    <div className="row-inline">
      <button className="primary" disabled={!form.dirty} onClick={form.save}>Enregistrer</button>
      {form.done && <span className="ok" role="status">enregistré, appliqué tout de suite</span>}
      {form.error && <span className="error" role="alert">{form.error}</span>}
    </div>
  );
}
