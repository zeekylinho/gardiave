import { useEffect, useState } from "react";
import type { ReactElement } from "react";
import { clearChannel, getChannels, setChannel, testChannel } from "./api";
import type { Channel } from "./api";
import { PageHead } from "./parts";
import { Field, useSettings } from "./useSettings";

/**
 * Logos des plateformes en SVG inline : pas de dependance, pas de requete
 * externe, et chaque marque garde sa couleur d'origine.
 */
const ICONS: Record<string, ReactElement> = {
  teams: (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="brand">
      <circle cx="17.5" cy="6.5" r="2.5" fill="#7b83eb" />
      <path d="M14 10h7v7a3 3 0 0 1-3 3h-4z" fill="#5059c9" />
      <rect x="2" y="6" width="12" height="12" rx="1.5" fill="#4b53bc" />
      <path d="M5 9.5h6v1.6H8.9V16H7.1v-4.9H5z" fill="#fff" />
    </svg>
  ),
  slack: (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="brand">
      <path d="M6 15a2 2 0 1 1-2-2h2z" fill="#e01e5a" />
      <path d="M7 15a2 2 0 0 1 4 0v6a2 2 0 1 1-4 0z" fill="#e01e5a" />
      <path d="M9 6a2 2 0 1 1 2 2H9z" fill="#36c5f0" />
      <path d="M9 7a2 2 0 0 1 0 4H3a2 2 0 1 1 0-4z" fill="#36c5f0" />
      <path d="M18 9a2 2 0 1 1 2 2h-2z" fill="#2eb67d" />
      <path d="M17 9a2 2 0 0 1-4 0V3a2 2 0 1 1 4 0z" fill="#2eb67d" />
      <path d="M15 18a2 2 0 1 1-2-2h2z" fill="#ecb22e" />
      <path d="M15 17a2 2 0 0 1 0-4h6a2 2 0 1 1 0 4z" fill="#ecb22e" />
    </svg>
  ),
  discord: (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="brand">
      <path fill="#5865f2" d="M19.3 5.3A16 16 0 0 0 15.4 4l-.3.6a12 12 0 0 1 3.4 1.7 11 11 0 0 0-9-.9 11 11 0 0 0-1.2.3 12 12 0 0 1 2.6-1.1L10.6 4a16 16 0 0 0-3.9 1.3C4.1 9 3.3 12.7 3.6 16.4a16 16 0 0 0 4.8 2.4l.6-1a12 12 0 0 1-1.9-.9l.5-.3a11 11 0 0 0 8.9 0l.5.3a12 12 0 0 1-1.9.9l.6 1a16 16 0 0 0 4.8-2.4c.4-4.4-.7-8-2.2-11.1zM9.4 14.3c-.9 0-1.7-.9-1.7-2s.8-2 1.7-2 1.7.9 1.7 2-.8 2-1.7 2zm5.2 0c-.9 0-1.7-.9-1.7-2s.8-2 1.7-2 1.7.9 1.7 2-.8 2-1.7 2z" />
    </svg>
  ),
  mail: (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="brand">
      <rect x="2.5" y="5" width="19" height="14" rx="2" fill="none" stroke="currentColor" strokeWidth="1.6" />
      <path d="M3 6.5 12 13l9-6.5" fill="none" stroke="currentColor" strokeWidth="1.6" />
    </svg>
  ),
};

/** Tuto par canal : les etapes reelles, verifiees sur la doc officielle. */
const TUTORIAL: Record<string, { steps: string[]; note?: string }> = {
  teams: {
    steps: [
      "Ouvre le canal Teams qui doit recevoir les alertes.",
      "Clique sur « … » à droite du nom du canal, puis « Workflows ».",
      "Cherche le modèle « Publier dans un canal lorsqu'une demande de webhook est reçue ».",
      "Choisis le canal, donne un nom (Gardiave), puis « Suivant » et « Ajouter un workflow ».",
      "Teams affiche une URL https://prod-XX.westeurope.logic.azure.com/workflows/… Copie-la tout de suite.",
      "Colle-la dans le champ au-dessus, clique « Relier », puis « Tester » : la carte doit arriver dans le canal.",
    ],
    note: "Les anciens webhooks « Office 365 Connector » n'existent plus depuis mai 2026 : c'est bien Workflows, pas un connecteur.",
  },
  slack: {
    steps: [
      "Ouvre https://api.slack.com/apps et crée une app (ou ouvre-en une).",
      "Dans le menu, va sur « Incoming Webhooks » et active l'option.",
      "Clique « Add New Webhook to Workspace », choisis le canal destinataire, autorise.",
      "Slack affiche une URL https://hooks.slack.com/services/T…/B…/xxx. Copie-la.",
      "Colle-la dans le champ au-dessus, clique « Relier », puis « Tester ».",
    ],
    note: "L'URL donne le droit d'écrire dans ce canal : traite-la comme un mot de passe.",
  },
  discord: {
    steps: [
      "Dans Discord, ouvre les paramètres du salon (icône engrenage).",
      "Va dans « Intégrations » puis « Webhooks » et clique « Nouveau webhook ».",
      "Donne-lui un nom (Gardiave), choisis le salon, puis « Copier l'URL du webhook ».",
      "C'est l'option la plus rapide : aucun compte d'entreprise n'est nécessaire.",
      "Colle-la dans le champ au-dessus, clique « Relier », puis « Tester ».",
    ],
    note: "Si tu veux juste prouver que le gateway fonctionne, c'est ce canal qui prend trente secondes.",
  },
  mail: {
    steps: [
      "Choisis un relais SMTP : Brevo (300 mails/jour gratuits) ou Resend.",
      "Copie son serveur, son port, ton identifiant et ton mot de passe dans le formulaire au-dessus.",
      "Renseigne l'expéditeur et les destinataires, puis « Enregistrer » et « Tester ».",
      "Ajoute SPF, DKIM et DMARC sur ton domaine, sinon les mails partent en spam.",
    ],
    note: "Un serveur nu qui envoie du mail direct est presque toujours classé en spam. Le relais n'est pas optionnel.",
  },
};

export function ChannelsView() {
  const smtp = useSettings();
  const [channels, setChannels] = useState<Channel[]>([]);
  const [error, setError] = useState("");
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [messages, setMessages] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");

  const load = () =>
    getChannels()
      .then((d) => setChannels(d.channels))
      .catch((e: Error) => setError(e.message));

  useEffect(() => {
    load();
  }, []);

  const act = async (key: string, action: () => Promise<void>) => {
    setBusy(key);
    setError("");
    try {
      await action();
      await load();
    } catch (e) {
      setMessages((m) => ({ ...m, [key]: `Échec : ${(e as Error).message}` }));
    } finally {
      setBusy("");
    }
  };

  const test = async (key: string) => {
    const receipt = (await testChannel(key)).receipts[0];
    setMessages((m) => ({ ...m, [key]: receipt?.ok ? "Test envoyé, vérifie le canal." : `Échec : ${receipt?.detail}` }));
  };

  return (
    <div className="page">
      <PageHead title="Canaux">
        Un message par techno et par vague. Un canal qui échoue est relancé au cycle suivant. Les URL et les mots
        de passe sont chiffrés en base et jamais réaffichés.
      </PageHead>
      {error && <p className="error">{error}</p>}

      <div>
        {channels.map((channel) => (
          <article key={channel.key} className="panel channel">
            <header>
              <span className="channel-logo">{ICONS[channel.key]}</span>
              <h2>{channel.label}</h2>
              <span className={channel.active ? "tag on" : "tag"}>
                {channel.active ? "actif" : channel.linked ? "relié mais écarté par NOTIFY_CHANNELS" : "non relié"}
                {channel.linked && channel.source === "env" && ", depuis .env"}
              </span>
            </header>
            <p className="dim">{channel.hint}</p>
            {channel.broken && (
              <p className="error">Lien illisible : la clé de chiffrement a changé. Colle à nouveau l'URL.</p>
            )}

            {channel.kind === "webhook" && (
              <div className="row">
                <input
                  type="password"
                  placeholder="https://…"
                  aria-label={`URL du webhook ${channel.label}`}
                  value={drafts[channel.key] ?? ""}
                  onChange={(e) => setDrafts({ ...drafts, [channel.key]: e.target.value })}
                />
                  <button
                    disabled={busy === channel.key || !(drafts[channel.key] ?? "").trim()}
                    onClick={() =>
                      act(channel.key, async () => {
                        await setChannel(channel.key, drafts[channel.key].trim());
                        setDrafts({ ...drafts, [channel.key]: "" });
                        setMessages((m) => ({ ...m, [channel.key]: "Webhook enregistré. Lance un test." }));
                      })
                    }
                  >
                    Relier
                  </button>
                  <button
                    disabled={busy === channel.key || !channel.linked}
                    onClick={() => act(channel.key, () => test(channel.key))}
                  >
                    Tester
                  </button>
                  {channel.linked && channel.source === "ui" && (
                    <button
                      className="danger"
                      disabled={busy === channel.key}
                      onClick={() => act(channel.key, async () => {
                        await clearChannel(channel.key);
                        setMessages((m) => ({ ...m, [channel.key]: "Délié." }));
                      })}
                    >
                      Délier
                    </button>
                  )}
              </div>
            )}

            {channel.kind === "smtp" && (
              <div>
                <div className="fields">
                  <Field form={smtp} name="SMTP_HOST" label="Serveur" hint="ex. smtp-relay.brevo.com" />
                  <Field form={smtp} name="SMTP_PORT" label="Port" type="number" />
                  <Field form={smtp} name="SMTP_USER" label="Identifiant" />
                  <Field form={smtp} name="SMTP_PASSWORD" label="Mot de passe" type="password"
                    hint={smtp.get("SMTP_PASSWORD_SET") ? "déjà enregistré, vide = inchangé" : "stocké chiffré"} />
                  <Field form={smtp} name="MAIL_FROM" label="Expéditeur" />
                  <Field form={smtp} name="MAIL_TO" label="Destinataires" hint="séparés par des virgules" />
                </div>
                <div className="row">
                  <button disabled={!smtp.dirty} onClick={() => smtp.save().then((ok) => { if (ok) load(); })}>Enregistrer</button>
                  <button disabled={busy === "mail" || !channel.linked || smtp.dirty}
                    onClick={() => act("mail", () => test("mail"))}>Tester</button>
                  {smtp.error && <span className="error" role="alert">{smtp.error}</span>}
                </div>
              </div>
            )}

            {messages[channel.key] && (
              <p className={messages[channel.key].startsWith("Échec") ? "error" : "good"} role="status">{messages[channel.key]}</p>
            )}
            {TUTORIAL[channel.key] && (
              <details>
                <summary>Comment relier {channel.label}</summary>
                <ol>{TUTORIAL[channel.key].steps.map((step) => <li key={step}>{step}</li>)}</ol>
                {TUTORIAL[channel.key].note && <p className="dim">{TUTORIAL[channel.key].note}</p>}
              </details>
            )}
          </article>
        ))}
      </div>
    </div>
  );
}
