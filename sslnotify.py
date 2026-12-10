#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SSL Certificate Notifier — emails sslcheck --json results over SMTP
Copyright (C) 2026 sslcheck contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""

from datetime import datetime, timezone
from email.message import EmailMessage
from html import escape
import argparse
import json
import os
import smtplib
import ssl
import sys


DEFAULT_SMTP_PORT = 587
SMTPS_PORT = 465
SMTP_TIMEOUT = 15

ALERT_STATUSES = ('expiring', 'expired', 'untrusted', 'error')

INDENT = '  '

STRINGS = {
    'en': {
        'subject_one': '⚠ SSL certificate needs attention: {domain} — {when}',
        'subject_many': '⚠ {count} SSL certificates need attention',
        'left': ('{days} day left', '{days} days left'),
        'ago': ('expired {days} day ago', 'expired {days} days ago'),
        'today': 'expires today',
        'unchecked': 'could not be checked',
        'title': 'SSL certificates that need attention',
        'intro': '{count} certificate(s) expiring, expired, untrusted or unreachable.',
        'ok': '{ok} of {total} certificates are fine.',
        'footer': 'Checked by sslcheck on {when}',
        'columns': ('Domain', 'Status', 'Expires', 'Remaining', 'IP', 'Detail'),
        'status': {'expiring': 'EXPIRING', 'expired': 'EXPIRED',
                   'untrusted': 'UNTRUSTED', 'error': 'ERROR'},
    },
    'es': {
        'subject_one': '⚠ ATENCION, PROXIMO DOMINIO A VENCER: {domain} — {when}',
        'subject_many': '⚠ ATENCION, PROXIMOS DOMINIOS A VENCER: {count} certificados SSL requieren atención',
        'left': ('vence en {days} día', 'vence en {days} días'),
        'ago': ('venció hace {days} día', 'venció hace {days} días'),
        'today': 'vence hoy',
        'unchecked': 'no se pudo verificar',
        'title': 'Certificados SSL que requieren atención',
        'intro': '{count} certificado(s) por vencer, vencidos, no confiables o inaccesibles.',
        'ok': '{ok} de {total} certificados están en orden.',
        'footer': 'Revisado por sslcheck el {when}',
        'columns': ('Dominio', 'Estado', 'Vencimiento', 'Restante', 'IP', 'Detalle'),
        'status': {'expiring': 'POR VENCER', 'expired': 'VENCIDO',
                   'untrusted': 'NO CONFIABLE', 'error': 'ERROR'},
    },
}

STATUS_COLOR = {
    'expiring': '#b45309',
    'expired': '#b91c1c',
    'untrusted': '#7c3aed',
    'error': '#b91c1c',
}

CELL = 'padding:8px 12px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top'


def load_results(fh):
    """The rows printed by sslcheck --json.

    Anything else raises ValueError: an empty or garbled pipe (sslcheck
    crashed, wrong flags) must never be mistaken for "nothing to report".
    """
    rows = json.load(fh)
    if not isinstance(rows, list) or not all(
            isinstance(r, dict) and 'domain' in r and 'status' in r for r in rows):
        raise ValueError("expected the JSON array printed by sslcheck --json")
    return rows


def parse_recipients(lines):
    """Addresses from a recipients file: one per line, blank lines and # comments ignored."""
    addresses = (line.split('#', 1)[0].strip() for line in lines)
    return list(dict.fromkeys(a for a in addresses if a))


def select(rows, statuses):
    """Rows whose status should trigger an alert, in sslcheck's order."""
    return [r for r in rows if r['status'] in statuses]


def remaining(days, s):
    if days is None:
        return s['unchecked']
    if days == 0:
        return s['today']
    singular, plural = s['left'] if days > 0 else s['ago']
    return (singular if abs(days) == 1 else plural).format(days=abs(days))


def build_message(alerts, total, lang, checked_at):
    """(subject, text, html) for the alerting rows. No I/O."""
    s = STRINGS[lang]
    if len(alerts) == 1:
        r = alerts[0]
        when = remaining(r.get('days_remaining'), s)
        if r.get('expiry_date'):
            when += f" ({r['expiry_date']})"
        subject = s['subject_one'].format(domain=r['domain'], when=when)
    else:
        subject = s['subject_many'].format(count=len(alerts))

    table = [(
        r['domain'],
        s['status'][r['status']],
        r.get('expiry_date') or '—',
        remaining(r.get('days_remaining'), s) if r.get('expiry_date') else '—',
        r.get('ip') or '—',
        r.get('validation_error') or r.get('error') or '',
    ) for r in alerts]
    intro = s['intro'].format(count=len(alerts))
    ok = s['ok'].format(ok=total - len(alerts), total=total)
    footer = s['footer'].format(when=checked_at)

    widths = [max(len(row[i]) for row in table + [s['columns']]) for i in range(5)]
    lines = [
        '  '.join(cell.ljust(width) for cell, width in zip(row[:5], widths)) + '  ' + row[5]
        for row in [s['columns']] + table
    ]
    text = '\n'.join([s['title'], '', intro, ''] + [line.rstrip() for line in lines]
                     + ['', ok, footer]) + '\n'

    head = ''.join(f'<th style="{CELL};background:#f3f4f6">{escape(c)}</th>' for c in s['columns'])
    body = ''.join(
        '<tr>'
        f'<td style="{CELL};font-weight:600">{escape(row[0])}</td>'
        f'<td style="{CELL};font-weight:700;color:{STATUS_COLOR[r["status"]]}">{escape(row[1])}</td>'
        + ''.join(f'<td style="{CELL}">{escape(cell)}</td>' for cell in row[2:5])
        + f'<td style="{CELL};color:#6b7280;font-size:13px">{escape(row[5])}</td>'
        '</tr>\n'
        for r, row in zip(alerts, table)
    )
    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"></head>
<body style="margin:0;padding:24px;background:#f9fafb;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#111827">
<div style="max-width:760px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:8px;overflow:hidden">
<div style="background:#b91c1c;padding:16px 24px"><h1 style="margin:0;color:#fff;font-size:18px">⚠ {escape(s['title'])}</h1></div>
<div style="padding:24px">
<p style="margin:0 0 16px;font-size:15px">{escape(intro)}</p>
<table style="width:100%;border-collapse:collapse;font-size:14px">
<thead><tr>{head}</tr></thead>
<tbody>
{body}</tbody>
</table>
<p style="margin:20px 0 4px;color:#6b7280;font-size:13px">{escape(ok)}</p>
<p style="margin:0;color:#9ca3af;font-size:12px">{escape(footer)}</p>
</div>
</div>
</body></html>
"""
    return subject, text, html


def compose(subject, text, html, sender, recipients):
    """multipart/alternative: plain text for terminals and filters, HTML for mail clients."""
    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = sender
    msg['To'] = ', '.join(recipients)
    msg.set_content(text)
    msg.add_alternative(html, subtype='html')
    return msg


def send_smtp(msg, host, port, user=None, password=None, starttls=True):
    """Deliver msg. Works with any provider that speaks SMTP.

    Port 465 is SMTPS (TLS from the first byte); every other port starts in
    plain text and upgrades with STARTTLS unless told not to (local relay).
    """
    context = ssl.create_default_context()
    if port == SMTPS_PORT:
        server = smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=context)
    else:
        server = smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT)
    with server:
        if port != SMTPS_PORT and starttls:
            server.starttls(context=context)
        if user:
            server.login(user, password or '')
        server.send_message(msg)


def main():
    parser = argparse.ArgumentParser(
        description="SSL Certificate Notifier — email the certificates sslcheck flags, over any SMTP server",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sslcheck -f domains.txt -a 10 --json | sslnotify --to ops@example.com
  sslcheck -f domains.txt -a 10 --json | sslnotify --to-file recipients.txt
  sslcheck -f domains.txt --json | sslnotify --dry-run
  sslcheck -f domains.txt --json | sslnotify --lang es --on expired,error
  sslnotify -i results.json --to ops@example.com --smtp-host smtp.example.com

The SMTP password is read from SMTP_PASSWORD only.
        """
    )
    parser.add_argument("-i", "--input", help="Read sslcheck --json output from a file instead of stdin")
    parser.add_argument("--to", nargs='+', help="Recipient(s) (env: SSLNOTIFY_TO, comma-separated)")
    parser.add_argument("--to-file", help="File with one recipient per line (env: SSLNOTIFY_TO_FILE)")
    parser.add_argument("--from", dest="sender", help="Sender address (env: SSLNOTIFY_FROM)")
    parser.add_argument("--smtp-host", help="SMTP server (env: SMTP_HOST)")
    parser.add_argument("--smtp-port", type=int,
                        help=f"SMTP port; {SMTPS_PORT} means implicit TLS (env: SMTP_PORT, default: {DEFAULT_SMTP_PORT})")
    parser.add_argument("--smtp-user", help="SMTP login, omit for no auth (env: SMTP_USER)")
    parser.add_argument("--no-starttls", action="store_true",
                        help="Do not upgrade with STARTTLS (local relays on port 25 only)")
    parser.add_argument("--on", default=','.join(ALERT_STATUSES),
                        help=f"Statuses that trigger an alert (default: {','.join(ALERT_STATUSES)})")
    parser.add_argument("--lang", choices=sorted(STRINGS), default='en', help="Message language (default: en)")
    parser.add_argument("--dry-run", action="store_true", help="Print the message instead of sending it")

    args = parser.parse_args()

    statuses = [s.strip() for s in args.on.split(',') if s.strip()]
    unknown = [s for s in statuses if s not in ALERT_STATUSES]
    if unknown or not statuses:
        parser.error(f"--on takes a comma-separated subset of {','.join(ALERT_STATUSES)}")

    to_file = args.to_file or os.environ.get('SSLNOTIFY_TO_FILE')
    if args.to:
        recipients = args.to
    elif to_file:
        try:
            with open(to_file, encoding='utf-8') as fh:
                recipients = parse_recipients(fh)
        except OSError as e:
            parser.error(f"could not read recipients file '{to_file}': {e.strerror or e}")
    else:
        recipients = parse_recipients(os.environ.get('SSLNOTIFY_TO', '').split(','))
    sender = args.sender or os.environ.get('SSLNOTIFY_FROM')
    host = args.smtp_host or os.environ.get('SMTP_HOST')
    user = args.smtp_user or os.environ.get('SMTP_USER')
    # Env only: a password flag would show up in `ps` and in the crontab.
    password = os.environ.get('SMTP_PASSWORD')
    port = args.smtp_port
    if port is None:
        try:
            port = int(os.environ.get('SMTP_PORT') or DEFAULT_SMTP_PORT)
        except ValueError:
            parser.error("SMTP_PORT must be a number")
    if not 1 <= port <= 65535:
        parser.error("--smtp-port must be between 1 and 65535")

    # Checked on every run, not only when there is something to send: a
    # misconfigured cron job should fail today, not on the day a cert expires.
    if not args.dry_run:
        missing = [name for name, value in (("--to / --to-file / SSLNOTIFY_TO", recipients),
                                            ("--from / SSLNOTIFY_FROM", sender),
                                            ("--smtp-host / SMTP_HOST", host)) if not value]
        if missing:
            parser.error(f"missing {', '.join(missing)} (or use --dry-run)")
        if user and not password:
            parser.error("--smtp-user is set but SMTP_PASSWORD is not")

    if not args.input and sys.stdin.isatty():
        parser.error("no input: pipe sslcheck --json into sslnotify, or pass -i FILE")

    try:
        if args.input:
            with open(args.input, encoding='utf-8') as fh:
                results = load_results(fh)
        else:
            results = load_results(sys.stdin)
    except (OSError, ValueError) as e:
        print(f"{INDENT}Error: could not read sslcheck --json output: {e}", file=sys.stderr)
        sys.exit(2)

    alerts = select(results, statuses)
    if not alerts:
        return

    checked_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    subject, text, html = build_message(alerts, len(results), args.lang, checked_at)

    if args.dry_run:
        print(f"Subject: {subject}\n\n{text}", end='')
        return

    try:
        send_smtp(compose(subject, text, html, sender, recipients),
                  host, port, user, password, starttls=not args.no_starttls)
    except (smtplib.SMTPException, OSError) as e:
        print(f"{INDENT}Error: could not send alert via {host}:{port}: {e}", file=sys.stderr)
        sys.exit(1)

    noun = 'certificate' if len(alerts) == 1 else 'certificates'
    print(f"{INDENT}✓ alert sent to {', '.join(recipients)} · {len(alerts)} {noun}")


if __name__ == "__main__":
    main()
