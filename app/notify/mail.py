"""Canal mail (SMTP). Desactive par defaut : exige un relais et un domaine verifie.

Un VPS nu qui envoie du mail direct finit en spam : il faut SPF + DKIM + DMARC
sur le domaine, et de preference un relais transactionnel (Brevo, Resend).
"""
from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from html import escape

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, wording

log = logging.getLogger(__name__)


def _cve_facts(cve: dict, group: AlertGroup) -> str:
    """Un mail a la place de donner le correctif de chaque CVE d'une vague."""
    fixes = cve.get("fixed_versions") or []
    return ", ".join(wording.facts(cve, group.priority)
                     + (["corrigée en %s" % " ou ".join(fixes[:3])] if fixes and group.count > 1 else []))


def render_text(groups: list[AlertGroup]) -> str:
    """Version sans mise en forme, pour les lecteurs qui n'affichent pas le HTML."""
    lines = ["Gardiave : %s" % wording.headline(groups), ""]
    for group in wording.worst_first(groups):
        lines.append("%s  %s" % (wording.score(group), group.techno.upper()))
        fix = wording.fix(group) or (wording.NO_FIX if group.count == 1 else "")
        if fix:
            lines.append("  %s" % fix)
        for cve in group.cves:
            lines.append("  - %s, %s" % (cve["id"], _cve_facts(cve, group)))
            lines.append("    %s" % (cve.get("title") or "Sans titre")[:120])
            lines.append("    %s" % cve_url(cve["id"]))
        lines.append("")
    lines.append("Traiter les alertes : %s/alertes" % config.PUBLIC_BASE_URL.rstrip("/"))
    return "\n".join(lines)


# Outlook ignore les feuilles de style et la mise en page moderne : tableaux et styles en ligne.
_FONT = "font-family:Montserrat,'Segoe UI',Arial,sans-serif"


def _cve_html(cve: dict, group: AlertGroup) -> str:
    return '<a href="%s" style="color:#0058a8">%s</a>, %s' % (
        escape(cve_url(cve["id"])), escape(cve["id"]), escape(_cve_facts(cve, group)))


def _group_html(group: AlertGroup) -> str:
    color, ink, _label = wording.level(group)
    fix = '<div style="font-weight:700;color:#0058a8">%s</div>' % escape(wording.fix(group)) if wording.fix(group) else \
        '<div style="color:#4c6077">%s</div>' % wording.NO_FIX if group.count == 1 else ""
    return """
<tr><td style="border-top:1px solid #ccd8e5;padding:16px 0"><table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr>
<td width="76" valign="top"><table role="presentation" width="60" cellpadding="0" cellspacing="0"><tr><td align="center" bgcolor="%s" style="background:%s;color:%s;padding:9px 0;font-size:20px;line-height:24px;font-weight:800;%s">%s</td></tr></table></td>
<td valign="top" style="color:#00203f;font-size:14px;line-height:21px;%s">
<div style="font-size:16px;font-weight:700">%s</div><div>%s</div>%s
<div style="color:#4c6077;font-size:13px">%s</div></td></tr></table></td></tr>""" % (
        color, color, ink, _FONT, wording.score(group), _FONT, escape(group.techno), escape(wording.title(group)), fix,
        "<br>".join(_cve_html(cve, group) for cve in group.cves))


def render_html(groups: list[AlertGroup]) -> str:
    return """<!DOCTYPE html><html lang="fr"><body style="margin:0;background:#e8eef5">
<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" bgcolor="#e8eef5"><tr><td align="center">
<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%%">
<tr><td bgcolor="#00203f" style="background:#00203f;border-bottom:4px solid #e1cf17;padding:16px 24px;color:#ffffff;font-size:18px;font-weight:800;%s">GARDIAVE</td></tr>
<tr><td bgcolor="#ffffff" style="background:#ffffff;padding:24px"><table role="presentation" width="100%%" cellpadding="0" cellspacing="0">
<tr><td style="padding:0 0 18px;color:#00203f;font-size:22px;line-height:28px;font-weight:800;%s">%s</td></tr>%s
<tr><td style="border-top:1px solid #ccd8e5;padding:20px 0 4px"><a href="%s/alertes" style="display:inline-block;background:#01315f;color:#ffffff;text-decoration:none;font-size:15px;font-weight:700;padding:13px 22px;%s">Traiter dans Gardiave</a></td></tr></table></td></tr>
</table></td></tr></table></body></html>""" % (
        _FONT, _FONT, escape(wording.headline(groups)), "".join(_group_html(g) for g in wording.worst_first(groups)),
        escape(config.PUBLIC_BASE_URL.rstrip("/")), _FONT)


class MailNotifier(Notifier):
    name = "mail"

    def available(self) -> bool:
        return bool(config.SMTP_HOST and config.MAIL_TO)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        msg = EmailMessage()
        worst = "P0" if any(g.priority == "P0" for g in groups) else "P1"
        msg["Subject"] = "[Gardiave %s] %s" % (worst, wording.headline(groups))
        msg["From"] = config.MAIL_FROM
        msg["To"] = config.MAIL_TO
        msg.set_content(render_text(groups))
        msg.add_alternative(render_html(groups), subtype="html")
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
