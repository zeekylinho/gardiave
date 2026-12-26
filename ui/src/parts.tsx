import { useEffect, useRef, useState } from "react";
import { getUsers } from "./api";
import type { ReactNode } from "react";
import { severity } from "./format";
import type { Priority } from "./types";

export function Logo() {
  return (
    <svg className="logo" viewBox="0 0 30 36" aria-hidden="true">
      <path d="M15 0 30 10V36H22V21a7 7 0 0 0-14 0V36H0V10Z" />
    </svg>
  );
}

export function PageHead({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {actions && <div className="row">{actions}</div>}
    </header>
  );
}

/** Le bloc plein qui se lit de loin : le score, puis pourquoi ça presse. */
export function Score({ cvss, priority, kev, done, big }: {
  cvss: number | null; priority: Priority; kev: boolean; done?: boolean; big?: boolean;
}) {
  return (
    <div className={`score ${done ? "done" : severity(cvss)}${big ? " big" : ""}`}>
      <strong aria-label={cvss === null ? "CVSS non évalué" : `CVSS ${cvss.toFixed(1)}`}>
        {cvss === null ? "?" : cvss.toFixed(1)}
      </strong>
      <span>{priority}{kev ? ", exploitée" : big && ", pas d'exploitation connue"}{cvss === null && ", sans score"}</span>
    </div>
  );
}

/** Menu déroulant : se ferme au clic dehors, au choix et avec Échap. */
export function Menu({ label, text, children }: { label: string; text?: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (e: PointerEvent) => !ref.current?.contains(e.target as Node) && setOpen(false);
    const escape = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      ref.current?.querySelector("button")?.focus();
    };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);
  return (
    <div className="menu" ref={ref}>
      <button type="button" className={text ? "" : "icon"} aria-label={text ? undefined : label} title={label}
        aria-expanded={open} onClick={() => setOpen(!open)}>
        {text ?? (
          <svg viewBox="0 0 20 6" width="20" height="6" fill="currentColor" aria-hidden="true">
            <circle cx="3" cy="3" r="2.4" /><circle cx="10" cy="3" r="2.4" /><circle cx="17" cy="3" r="2.4" />
          </svg>
        )}
      </button>
      {open && <div className="menu-list" onClick={() => setOpen(false)}>{children}</div>}
    </div>
  );
}

/** Confier une alerte : un bouton par compte. */
export function AssignForm({ onAssign, onCancel }: { onAssign: (username: string) => void; onCancel: () => void }) {
  const [people, setPeople] = useState<{ username: string; name: string }[]>([{ username: "admin", name: "admin" }]);
  const [error, setError] = useState("");
  useEffect(() => {
    getUsers().then((d) => setPeople((admin) =>
      [...d.users.filter((u) => u.role !== "pending").map((u) => ({ username: u.username, name: u.display_name || u.username })), admin[0]]))
      .catch((e: Error) => setError(e.message));
  }, []);
  return (
    <div className="ignore">
      <strong>À qui la confier ?</strong>
      {error && <p className="error">{error}</p>}
      <div className="row">
        {people.map((p) => <button type="button" key={p.username} onClick={() => onAssign(p.username)}>{p.name}</button>)}
        <button type="button" className="link" onClick={onCancel}>Annuler</button>
      </div>
    </div>
  );
}

const REASONS = ["Non exposée", "Produit non utilisé", "Risque accepté"];

/** Ignorer demande un motif : les trois courants en un clic, sinon le sien. */
export function IgnoreForm({ onIgnore, onCancel }: { onIgnore: (why: string) => void; onCancel: () => void }) {
  const [why, setWhy] = useState("");
  return (
    <form className="ignore" onSubmit={(e) => { e.preventDefault(); onIgnore(why.trim()); }}>
      <strong>Pourquoi l'ignorer ?</strong>
      <div className="row">
        {REASONS.map((r) => <button type="button" key={r} onClick={() => onIgnore(r)}>{r}</button>)}
      </div>
      <div className="row">
        <input type="text" autoFocus value={why} onChange={(e) => setWhy(e.target.value)}
          placeholder="Autre motif" aria-label="Motif" />
        <button className="primary" disabled={!why.trim()}>Ignorer</button>
        <button type="button" className="link" onClick={onCancel}>Annuler</button>
      </div>
    </form>
  );
}
