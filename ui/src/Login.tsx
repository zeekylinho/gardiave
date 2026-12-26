import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { login, signup } from "./api";
import type { Provider } from "./api";
// Logos officiels, tirés de @lobehub/icons-static-svg (MIT). Les marques interdisent de les recolorer.
import googleLogo from "./assets/google.svg";
import microsoftLogo from "./assets/microsoft.svg";
import { Logo } from "./parts";

/** Pourquoi Microsoft ou Google nous a renvoyé quelqu'un sans le connecter. */
export const SSO_ERRORS: Record<string, string> = {
  attente: "Ta demande est enregistrée. Un administrateur doit l'accepter, puis tu pourras te connecter.",
  role: "Ton compte Microsoft n'a pas de rôle dans Gardiave. Demande-le à ton service informatique.",
  domaine: "Ce compte Google n'appartient pas à ton organisation. Choisis ton adresse professionnelle.",
  expiree: "La connexion a pris trop de temps. Recommence.",
  doublon: "Un autre compte porte déjà ton identifiant. Demande à un administrateur de vérifier dans Admin, Comptes.",
  echec: "La connexion a échoué. Réessaie, ou demande à un administrateur de lire les journaux du serveur.",
};

const PROVIDERS: Record<Provider, { label: string; logo: string }> = {
  entra: { label: "Se connecter avec Microsoft", logo: microsoftLogo },
  google: { label: "Se connecter avec Google", logo: googleLogo },
};

function SignupForm({ onBack }: { onBack: () => void }) {
  const [draft, setDraft] = useState({ display_name: "", username: "", password: "" });
  const [error, setError] = useState("");
  const [sent, setSent] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    try {
      await signup(draft);
      setSent(true);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  if (sent) {
    return (
      <div className="login">
        <h1>Demande envoyée</h1>
        <p>Un administrateur doit l'accepter. Tu pourras ensuite te connecter avec l'identifiant <strong>{draft.username}</strong>.</p>
        <button onClick={onBack}>Retour à la connexion</button>
      </div>
    );
  }
  return (
    <form className="login" onSubmit={submit}>
      <h1>Créer un compte</h1>
      <p className="dim">Un administrateur valide chaque demande avant le premier accès.</p>
      <label className="field">Nom affiché
        <input type="text" required autoFocus value={draft.display_name} autoComplete="name"
          onChange={(e) => setDraft({ ...draft, display_name: e.target.value })} /></label>
      <label className="field">Identifiant
        <input type="text" required value={draft.username} autoComplete="username"
          onChange={(e) => setDraft({ ...draft, username: e.target.value })} /></label>
      <label className="field">Mot de passe, 8 caractères au moins
        <input type="password" required minLength={8} value={draft.password} autoComplete="new-password"
          onChange={(e) => setDraft({ ...draft, password: e.target.value })} /></label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary">Envoyer la demande</button>
        <button type="button" className="link" onClick={onBack}>Retour</button>
      </div>
    </form>
  );
}

function LoginForm({ sso, onDone, onCancel }: { sso: Provider[]; onDone: () => void; onCancel?: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState(false);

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

  if (creating) return <SignupForm onBack={() => setCreating(false)} />;
  const back = encodeURIComponent(window.location.pathname + window.location.search);
  return (
    <form className="login" onSubmit={submit}>
      <h1><Logo />Gardiave</h1>
      {sso.length > 0 && (
        <>
          <div className="providers">
            {sso.map((name) => (
              <a key={name} className="provider" href={`/auth/${name}/login?back=${back}`}>
                <img src={PROVIDERS[name].logo} alt="" width="20" height="20" />{PROVIDERS[name].label}
              </a>
            ))}
          </div>
          <p className="or">ou avec un compte Gardiave</p>
        </>
      )}
      <label className="field">
        Identifiant
        <input type="text" required value={username} onChange={(e) => setUsername(e.target.value)}
          autoComplete="username" autoFocus={!sso.length} />
      </label>
      <label className="field">
        Mot de passe
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
      </label>
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row">
        <button className="primary" disabled={busy || !username || !password}>Se connecter</button>
        {onCancel && <button type="button" className="link" onClick={onCancel}>Annuler</button>}
      </div>
      <p className="dim">Pas encore de compte ? <button type="button" className="link" onClick={() => setCreating(true)}>Créer un compte</button></p>
    </form>
  );
}

/** Pleine page, quand la consultation elle-même est réservée. */
export function LoginPage({ sso, error, onDone }: { sso: Provider[]; error: string; onDone: () => void }) {
  return (
    <main className="login-page">
      <div>
        {error && <p className={error === SSO_ERRORS.attente ? "banner" : "banner bad"} role="alert">{error}</p>}
        <LoginForm sso={sso} onDone={onDone} />
      </div>
    </main>
  );
}

/** Fenêtre ouverte par une action qui demande une session. */
export function LoginDialog({ sso, onClose }: { sso: Provider[]; onClose: (ok: boolean) => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} className="login-dialog" onCancel={(e) => { e.preventDefault(); onClose(false); }}>
      <LoginForm sso={sso} onDone={() => onClose(true)} onCancel={() => onClose(false)} />
    </dialog>
  );
}
