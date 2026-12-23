"""Canal mail (SMTP). Desactive par defaut : exige un relais et un domaine verifie.

Un VPS nu qui envoie du mail direct finit en spam : il faut SPF + DKIM + DMARC
sur le domaine, et de preference un relais transactionnel (Brevo, Resend).
"""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url

log = logging.getLogger(__name__)


def render_text(groups: list[AlertGroup]) -> str:
    lines = ["Gardiave, veille de failles", ""]
    for group in groups:
        lines.append("%s %s" % (group.priority, group.headline))
        fixes = group.fixes()
        if fixes:
            lines.append("  correctif : %s" % ", ".join(fixes))
        for cve in group.cves:
            cvss = "%.1f" % cve["cvss"] if cve.get("cvss") is not None else "n/a"
            lines.append("  - %s  CVSS %s  %s%s" % (cve["id"], cvss, "[aggravée] " if cve.get("escalated") else "",
                                                    (cve.get("title") or "")[:90]))
            lines.append("    %s" % cve_url(cve["id"]))
        lines.append("")
    lines.append("Traiter les alertes : %s/alertes" % config.PUBLIC_BASE_URL.rstrip("/"))
    return "\n".join(lines)


class MailNotifier(Notifier):
    name = "mail"

    def available(self) -> bool:
        return bool(config.SMTP_HOST and config.MAIL_TO)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        msg = EmailMessage()
        total = sum(g.count for g in groups)
        worst = "P0" if any(g.priority == "P0" for g in groups) else "P1"
        msg["Subject"] = "[Gardiave %s] %d techno(s), %d faille(s)" % (worst, len(groups), total)
        msg["From"] = config.MAIL_FROM
        msg["To"] = config.MAIL_TO
        msg.set_content(render_text(groups))
        try:
            with smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=20) as smtp:
                if config.SMTP_STARTTLS:
                    smtp.starttls()
                if config.SMTP_USER:
                    smtp.login(config.SMTP_USER, config.SMTP_PASSWORD)
                smtp.send_message(msg)
            return Receipt(self.name, True, "envoyé à %s" % config.MAIL_TO)
        except Exception as exc:  # noqa: BLE001
            log.exception("envoi mail en echec")
            return Receipt(self.name, False, repr(exc))
