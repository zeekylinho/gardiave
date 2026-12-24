import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { login } from "./api";
import { Logo } from "./parts";

function LoginForm({ onDone, onCancel }: { onDone: () => void; onCancel?: () => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await login(username, password);
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="login" onSubmit={submit}>
      <h1><Logo />Gardiave</h1>
      <label className="field">
        Identifiant
        <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
      </label>
      <label className="field">
        Mot de passe
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password" autoFocus />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={busy || !password}>Se connecter</button>
        {onCancel && <button type="button" className="link" onClick={onCancel}>Annuler</button>}
      </div>
    </form>
  );
}

/** Pleine page, quand la consultation elle-même est réservée. */
export function LoginPage({ onDone }: { onDone: () => void }) {
  return <main className="login-page"><LoginForm onDone={onDone} /></main>;
}

/** Fenêtre ouverte par une action qui demande une session. */
export function LoginDialog({ onClose }: { onClose: (ok: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} className="login-dialog" onCancel={(e) => { e.preventDefault(); onClose(false); }}>
      <LoginForm onDone={() => onClose(true)} onCancel={() => onClose(false)} />
    </dialog>
  );
}
