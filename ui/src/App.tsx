import { useCallback, useEffect, useRef, useState } from "react";
import { AccountsView } from "./AccountsView";
import { AdvisoriesView } from "./AdvisoriesView";
import { AlertsView } from "./AlertsView";
import { getInventory, getMe, logout, onLoginNeeded } from "./api";
import type { Me } from "./api";
import { ChannelsView } from "./ChannelsView";
import { CveView } from "./CveView";
import { CycleView } from "./CycleView";
import { plural } from "./format";
import { ImportView } from "./ImportView";
import { LoginDialog, LoginPage } from "./Login";
import { Link, usePath } from "./router";
import { RunsView } from "./RunsView";
import { ThresholdsView } from "./ThresholdsView";
import VariantB from "./VariantB";

/**
 * Quatre sections, une URL par écran :
 *   Alertes   ce qui est tombé, et ce qu'on en fait
 *   Périmètre ce que je surveille
 *   Réglages  comment ça tourne
 *   Journal   ce qui s'est passé
 */
const SECTIONS = [
  { path: "/alertes", label: "Alertes", tabs: [] },
  { path: "/perimetre", label: "Périmètre", tabs: [
    { path: "/perimetre", label: "Familles" },
    { path: "/perimetre/import", label: "Importer un manifeste" },
  ] },
  { path: "/reglages", label: "Réglages", tabs: [
    { path: "/reglages", label: "Canaux" },
    { path: "/reglages/cycle", label: "Cycle et horaires" },
    { path: "/reglages/seuils", label: "Seuils" },
    { path: "/reglages/comptes", label: "Comptes" },
  ] },
  { path: "/journal", label: "Journal", tabs: [
    { path: "/journal", label: "Avis éditeurs" },
    { path: "/journal/cycles", label: "Cycles" },
  ] },
];

function Screen({ path, onScopeChange }: { path: string; onScopeChange: () => void }) {
  const cve = path.match(/^\/cve\/([A-Za-z0-9-]+)$/);
  if (cve) return <CveView key={cve[1]} cveId={cve[1]} />;
  switch (path) {
    case "/perimetre": return <VariantB onChange={onScopeChange} />;
    case "/perimetre/import": return <ImportView onChange={onScopeChange} />;
    case "/reglages": return <ChannelsView />;
    case "/reglages/cycle": return <CycleView />;
    case "/reglages/seuils": return <ThresholdsView />;
    case "/reglages/comptes": return <AccountsView />;
    case "/journal": return <AdvisoriesView />;
    case "/journal/cycles": return <RunsView />;
    default: return <AlertsView />;
  }
}

export default function App() {
  const path = usePath().replace(/\/$/, "") || "/alertes";
  const [me, setMe] = useState<Me | null>(null);
  const [scope, setScope] = useState<number | null>(null);
  const [asking, setAsking] = useState(false);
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

  const canRead = me !== null && (me.public_read || me.user !== null);
  useEffect(() => {
    if (canRead) loadScope();
  }, [canRead, loadScope]);

  if (!me) return null;
  if (!canRead) return <LoginPage onDone={loadMe} />;

  const closeLogin = async (ok: boolean) => {
    setAsking(false);
    if (ok) await loadMe();
    answer.current(ok);
  };
  const section = SECTIONS.find((s) => path === s.path || path.startsWith(s.path + "/"));

  return (
    <div className="app">
      <header className="topbar">
        <Link className="brand-link" to="/alertes" aria-label="Gardiave"><span className="caret">&gt;</span><span className="word">gardiave</span></Link>
        <nav className="mainnav" aria-label="Sections">
          {SECTIONS.map((s) => (
            <Link key={s.path} to={s.path} className={s === section ? "tab active" : "tab"}
              aria-current={s === section ? "page" : undefined}>{s.label}</Link>
          ))}
        </nav>
        <div className="topbar-right">
          <a className="export-link" href="/export.md" title="Rapport Markdown">.md</a>
          <a className="export-link" href="/export.pdf" title="Rapport PDF">.pdf</a>
          {scope !== null && (
            <Link className="scope-badge" to="/perimetre">
              {scope > 0 ? `${plural(scope, "techno")} surveillée${scope > 1 ? "s" : ""}` : "périmètre vide"}
            </Link>
          )}
          {me.user ? (
            <button className="ghost session" title="Se déconnecter"
              onClick={() => logout().then(loadMe)}><span className="who">{me.user.name} · </span>quitter</button>
          ) : (
            <button className="ghost session" onClick={openLogin}>Se connecter</button>
          )}
        </div>
      </header>

      {!me.writable && (
        <p className="banner warn">
          Lecture seule : définis <code>ADMIN_PASSWORD</code> dans le fichier .env pour pouvoir modifier.
        </p>
      )}

      <main>
        {section && section.tabs.length > 0 && (
          <nav className="subtabs-bar subtabs" aria-label={section.label}>
            {section.tabs.map((t) => (
              <Link key={t.path} to={t.path} className={path === t.path ? "subtab on" : "subtab"}
                aria-current={path === t.path ? "page" : undefined}>{t.label}</Link>
            ))}
          </nav>
        )}
        <Screen path={path} onScopeChange={loadScope} />
      </main>
      {asking && <LoginDialog onClose={closeLogin} />}
    </div>
  );
}
