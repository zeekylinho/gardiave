import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { createUser, deleteUser, getUsers, updateUser } from "./api";
import type { Account } from "./api";
import { formatDate } from "./format";
import { PageHead } from "./parts";

/** Un compte : rôle, mot de passe, suppression. Changer l'un des deux premiers ferme ses sessions. */
function Row({ account, run }: { account: Account; run: (action: () => Promise<unknown>) => Promise<boolean> }) {
  const [password, setPassword] = useState<string | null>(null);
  const { username } = account;
  const remove = () => window.confirm(`Supprimer le compte ${username} ?`) && run(() => deleteUser(username));
  if (account.entra) {
    return (
      <li>
        <span className="who"><strong>{account.display_name}</strong><span className="dim">{username}, depuis le {formatDate(account.created_at)}</span></span>
        <span className="tag">Entra ID, {account.role === "admin" ? "administrateur" : "membre"}</span>
        <button className="danger" title="Il reviendra à sa prochaine connexion s'il garde son rôle chez Microsoft" onClick={remove}>Supprimer</button>
      </li>
    );
  }
  return (
    <li>
      <span className="who"><strong>{account.display_name}</strong><span className="dim">{username}, depuis le {formatDate(account.created_at)}</span></span>
      {password === null ? (
        <>
          <select aria-label={`Rôle de ${username}`} value={account.role}
            onChange={(e) => run(() => updateUser(username, { role: e.target.value }))}>
            <option value="member">Membre</option><option value="admin">Administrateur</option>
          </select>
          <button onClick={() => setPassword("")}>Changer le mot de passe</button>
          <button className="danger" onClick={remove}>Supprimer</button>
        </>
      ) : (
        <form className="row" onSubmit={async (e) => {
          e.preventDefault();
          if (await run(() => updateUser(username, { password }))) setPassword(null);
        }}>
          <input type="password" autoFocus required minLength={8} autoComplete="new-password" value={password}
            placeholder="8 caractères au moins" aria-label={`Nouveau mot de passe de ${username}`}
            onChange={(e) => setPassword(e.target.value)} />
          <button className="primary">Enregistrer</button>
          <button type="button" className="link" onClick={() => setPassword(null)}>Annuler</button>
        </form>
      )}
    </li>
  );
}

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
    <div className="page">
      <PageHead title="Comptes">
        Un membre traite les alertes. Un administrateur les distribue, et règle le périmètre, les canaux et les seuils.
      </PageHead>
      {error && <p className="error" role="alert">{error}</p>}
      {accounts && (
        <>
          <ul className="accounts">
            <li><span className="who"><strong>admin</strong><span className="dim">compte de secours, son mot de passe est dans le fichier .env</span></span></li>
            {accounts.map((a) => <Row key={a.username} account={a} run={run} />)}
          </ul>
          <form className="panel" onSubmit={submit}>
            <h2>Ajouter un compte</h2>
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
