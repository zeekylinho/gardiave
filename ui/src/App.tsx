import { useCallback, useEffect, useRef, useState } from "react";
import { AccountsView } from "./AccountsView";
import { AdminView } from "./AdminView";
import { AdvisoriesView } from "./AdvisoriesView";
import { AlertsView } from "./AlertsView";
import { getInventory, getMe, logout, onLoginNeeded } from "./api";
import type { Me } from "./api";
import { ChannelsView } from "./ChannelsView";
import { CveView } from "./CveView";
import { CycleView } from "./CycleView";
import { plural } from "./format";
import { KanbanView } from "./KanbanView";
import { Logo, Menu, PageHead } from "./parts";
import { ImportView } from "./ImportView";
import { SSO_ERRORS, LoginDialog, LoginPage } from "./Login";
import { Link, usePath } from "./router";
import { RunsView } from "./RunsView";
import { ThresholdsView } from "./ThresholdsView";
import { ScopeView } from "./ScopeView";
import { ThemeButton } from "./theme";

/**
 * Quatre sections, une URL par écran :
 *   Alertes   ce qui est tombé, et ce qu'on en fait
 *   Périmètre ce que je surveille
 *   Journal   ce qui s'est passé
 *   Admin     comment ça tourne et qui y travaille, réservé aux administrateurs
 */
const SECTIONS = [
  { path: "/alertes", label: "Alertes", tabs: [
    { path: "/alertes", label: "Liste" },
    { path: "/alertes/kanban", label: "Kanban" },
  ] },
  { path: "/perimetre", label: "Périmètre", tabs: [
    { path: "/perimetre", label: "Familles" },
    { path: "/perimetre/import", label: "Importer un fichier" },
  ] },
  { path: "/journal", label: "Journal", tabs: [
    { path: "/journal", label: "Avis éditeurs" },
    { path: "/journal/cycles", label: "Cycles" },
  ] },
  { path: "/admin", label: "Admin", tabs: [
    { path: "/admin", label: "Vue d'ensemble" },
    { path: "/admin/comptes", label: "Comptes" },
    { path: "/admin/canaux", label: "Canaux" },
    { path: "/admin/cycle", label: "Cycle et horaires" },
    { path: "/admin/seuils", label: "Seuils" },
  ] },
];

function Screen({ path, admin, onScopeChange }: { path: string; admin: boolean; onScopeChange: () => void }) {
  const cve = path.match(/^\/cve\/([A-Za-z0-9-]+)$/);
  if (cve) return <CveView key={cve[1]} cveId={cve[1]} admin={admin} />;
  switch (path) {
    case "/alertes/kanban": return <KanbanView admin={admin} />;
    case "/perimetre": return <ScopeView onChange={onScopeChange} />;
    case "/perimetre/import": return <ImportView onChange={onScopeChange} />;
    case "/admin": return <AdminView />;
    case "/admin/comptes": return <AccountsView />;
    case "/admin/canaux": return <ChannelsView />;
    case "/admin/cycle": return <CycleView />;
    case "/admin/seuils": return <ThresholdsView />;
    case "/journal": return <AdvisoriesView />;
    case "/journal/cycles": return <RunsView />;
    default: return <AlertsView admin={admin} />;
  }
}

export default function App() {
  const path = usePath().replace(/\/$/, "") || "/alertes";
  const [me, setMe] = useState<Me | null>(null);
  const [scope, setScope] = useState<number | null>(null);
  const [asking, setAsking] = useState(false);
  // Lu une fois : les filtres des alertes réécrivent ensuite l'URL.
  const [refused] = useState(() => SSO_ERRORS[new URLSearchParams(window.location.search).get("connexion") ?? ""] ?? "");
  const answer = useRef<(ok: boolean) => void>(() => {});

  const loadMe = useCallback(() => getMe().then(setMe).catch(() => {}), []);
  const loadScope = useCallback(
    () => void getInventory().then((d) => setScope(d.items.length)).catch(() => setScope(null)), []);

  const openLogin = useCallback(() => {
    answer.current(false);
    setAsking(true);
    return new Promise<boolean>((resolve) => { answer.current = resolve; });
  }, []);

  useEffect(() => {
    onLoginNeeded(openLogin);
    loadMe();
  }, [loadMe, openLogin]);

  useEffect(() => { document.title = "Gardiave"; }, [path]);

  const canRead = me !== null && (me.public_read || me.user !== null);
  useEffect(() => {
    if (canRead) loadScope();
  }, [canRead, loadScope]);

  if (!me) return null;
  if (!canRead) return <LoginPage sso={me.sso} error={refused} onDone={loadMe} />;

  const closeLogin = async (ok: boolean) => {
    setAsking(false);
    if (ok) await loadMe();
    answer.current(ok);
  };
  const section = path.startsWith("/cve/") ? SECTIONS[0]
    : SECTIONS.find((s) => path === s.path || path.startsWith(s.path + "/"));

  const admin = me.user?.role === "admin";
  const locked = section?.path === "/admin" && !admin;
  return (
    <div className="app">
      <header className="topbar">
        <Link className="home" to="/alertes"><Logo />Gardiave</Link>
        <nav className="mainnav" aria-label="Sections">
          {SECTIONS.filter((s) => s.path !== "/admin" || me.user?.role !== "member").map((s) => (
            <Link key={s.path} to={s.path} className={s === section ? "tab active" : "tab"}
              aria-current={s === section ? "page" : undefined}>{s.label}</Link>
          ))}
        </nav>
        <div className="topbar-right">
          {scope !== null && (
            <Link className="scope" to="/perimetre">
              {scope > 0 ? `${plural(scope, "techno")} surveillée${scope > 1 ? "s" : ""}` : "Périmètre vide"}
            </Link>
          )}
          <ThemeButton />
          {me.user ? (
            <Menu label="Mon compte" text={me.user.name}>
              <button onClick={() => logout().then(loadMe)}>Se déconnecter</button>
            </Menu>
          ) : <button onClick={openLogin}>Se connecter</button>}
        </div>
      </header>

      {refused && !me.user && <p className={refused === SSO_ERRORS.attente ? "banner" : "banner bad"} role="alert">{refused}</p>}
      {!me.writable && (
        <p className="banner">
          Lecture seule : définis <code>ADMIN_PASSWORD</code> dans le fichier .env pour pouvoir modifier.
        </p>
      )}

      <main>
        {section && section.tabs.length > 0 && !locked && !path.startsWith("/cve/") && (
          <nav className="subtabs" aria-label={section.label}>
            {section.tabs.map((t) => (
              <Link key={t.path} to={t.path} className={path === t.path ? "subtab on" : "subtab"}
                aria-current={path === t.path ? "page" : undefined}>{t.label}</Link>
            ))}
          </nav>
        )}
        {locked ? (
          <div className="page">
            <PageHead title="Réservé aux administrateurs"
              actions={!me.user && <button className="primary" onClick={openLogin}>Se connecter</button>}>
              {me.user ? "Ton compte traite les alertes. Demande à un administrateur pour le reste." : "Connecte-toi avec un compte administrateur."}
            </PageHead>
          </div>
        ) : <Screen path={path} admin={admin} onScopeChange={loadScope} />}
      </main>
      {asking && <LoginDialog sso={me.sso} onClose={closeLogin} />}
    </div>
  );
}
