import { useEffect, useState } from "react";

const KEY = "gardiave-theme";
const read = () => {
  try {
    return localStorage.getItem(KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark"; // stockage bloqué : le thème vaut pour la session
  }
};
document.documentElement.dataset.theme = read();

/** Bleu nuit par défaut, clair pour ceux qui y passent la journée. Choix gardé par navigateur. */
export function ThemeButton() {
  const [theme, setTheme] = useState(read);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem(KEY, theme);
    } catch {
      /* voir read() */
    }
  }, [theme]);
  const next = theme === "dark" ? "light" : "dark";
  const label = next === "light" ? "Passer en thème clair" : "Passer en thème sombre";
  return (
    <button className="icon" aria-label={label} title={label} onClick={() => setTheme(next)}>
      <svg viewBox="0 0 20 20" width="20" height="20" aria-hidden="true">
        <circle cx="10" cy="10" r="7.5" fill="none" stroke="currentColor" strokeWidth="2" />
        <path d="M10 2.5a7.5 7.5 0 0 1 0 15z" fill="currentColor" />
      </svg>
    </button>
  );
}
