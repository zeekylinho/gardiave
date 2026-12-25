import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { login } from "./api";
import { Logo } from "./parts";

/** Pourquoi Microsoft nous a renvoyé quelqu'un sans le connecter. */
export const ENTRA_ERRORS: Record<string, string> = {
  role: "Ton compte Microsoft n'a pas de rôle dans Gardiave. Demande-le à ton service informatique.",
  expiree: "La connexion a pris trop de temps. Recommence.",
  doublon: "Un compte local porte déjà ton identifiant. Un administrateur doit le supprimer dans Admin, Comptes.",
  echec: "La connexion Microsoft a échoué. Réessaie, ou demande à un administrateur de lire les journaux du serveur.",
};

function LoginForm({ entra, onDone, onCancel }: { entra: boolean; onDone: () => void; onCancel?: () => void }) {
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
      {entra && (
        <>
          <a className="btn primary" href={`/auth/entra/login?back=${encodeURIComponent(window.location.pathname + window.location.search)}`}>
            Se connecter avec Microsoft
          </a>
          <p className="or">ou avec un compte Gardiave</p>
        </>
      )}
      <label className="field">
        Identifiant
        <input type="text" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
      </label>
      <label className="field">
        Mot de passe
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
          autoComplete="current-password" autoFocus={!entra} />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className={entra ? "" : "primary"} disabled={busy || !password}>Se connecter</button>
        {onCancel && <button type="button" className="link" onClick={onCancel}>Annuler</button>}
      </div>
    </form>
  );
}

/** Pleine page, quand la consultation elle-même est réservée. */
export function LoginPage({ entra, error, onDone }: { entra: boolean; error: string; onDone: () => void }) {
  return (
    <main className="login-page">
      <div>
        {error && <p className="banner bad" role="alert">{error}</p>}
        <LoginForm entra={entra} onDone={onDone} />
      </div>
    </main>
  );
}

/** Fenêtre ouverte par une action qui demande une session. */
export function LoginDialog({ entra, onClose }: { entra: boolean; onClose: (ok: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} className="login-dialog" onCancel={(e) => { e.preventDefault(); onClose(false); }}>
      <LoginForm entra={entra} onDone={() => onClose(true)} onCancel={() => onClose(false)} />
    </dialog>
  );
}
