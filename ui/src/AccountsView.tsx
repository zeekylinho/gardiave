import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createUser, deleteUser, getUsers } from "./api";
import type { Account } from "./api";
import { formatDate } from "./format";

const EMPTY = { username: "", display_name: "", password: "", role: "member" };

export function AccountsView() {
  const [accounts, setAccounts] = useState<Account[] | null>(null);
  const [draft, setDraft] = useState(EMPTY);
  const [error, setError] = useState("");

  const load = useCallback(() =>
    getUsers().then((d) => setAccounts(d.users)).catch((e: Error) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  const run = async (action: () => Promise<unknown>) => {
    setError("");
    try {
      await action();
      await load();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (await run(() => createUser(draft))) setDraft(EMPTY);
  };

  return (
    <div className="cycle">
      <header className="page-head">
        <div>
          <h2>Comptes</h2>
          <p>Un membre traite les alertes. Un administrateur règle aussi le périmètre, les canaux et les seuils.</p>
        </div>
      </header>
      {error && <p className="error" role="alert">{error}</p>}
      {accounts && (
        <>
          <ul className="accounts">
            <li><strong>admin</strong><span className="muted">administrateur, mot de passe dans le fichier .env</span></li>
            {accounts.map((a) => (
              <li key={a.username}>
                <strong>{a.display_name}</strong>
                <span className="muted">
                  {a.username}, {a.role === "admin" ? "administrateur" : "membre"}, depuis le {formatDate(a.created_at)}
                </span>
                <button className="ghost danger" onClick={() =>
                  window.confirm(`Supprimer le compte ${a.username} ?`) && run(() => deleteUser(a.username))}>Supprimer</button>
              </li>
            ))}
          </ul>
          <form className="panel-2" onSubmit={submit}>
            <h3>Ajouter un compte</h3>
            <div className="fields">
              <label className="field"><span>Nom affiché</span>
                <input type="text" value={draft.display_name} onChange={(e) => setDraft({ ...draft, display_name: e.target.value })} /></label>
              <label className="field"><span>Identifiant</span>
                <input type="text" required value={draft.username} autoComplete="off" onChange={(e) => setDraft({ ...draft, username: e.target.value })} /></label>
              <label className="field"><span>Mot de passe</span>
                <input type="password" required minLength={8} value={draft.password} autoComplete="new-password"
                  onChange={(e) => setDraft({ ...draft, password: e.target.value })} /><em>8 caractères au moins</em></label>
              <label className="field"><span>Rôle</span>
                <select value={draft.role} onChange={(e) => setDraft({ ...draft, role: e.target.value })}>
                  <option value="member">Membre</option><option value="admin">Administrateur</option>
                </select></label>
            </div>
            <button className="primary">Créer le compte</button>
          </form>
        </>
      )}
    </div>
  );
}
