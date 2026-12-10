import io
import json
import os
import smtplib
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import sslnotify


def row(domain, status, days=None, expiry=None, ip='203.0.113.1', validation_error=None, error=None):
    return {'domain': domain, 'port': 443, 'ip': ip, 'status': status,
            'expiry_date': expiry, 'days_remaining': days,
            'verified': not (validation_error or error),
            'validation_error': validation_error, 'error': error}


EXPIRING = row('shop.example.com', 'expiring', 8, '2027-01-17')
EXPIRED = row('old.example.com', 'expired', -3, '2026-12-07')
ERROR = row('gone.example.com', 'error', ip=None, error='[Errno -2] Name or service not known')
VALID = row('example.com', 'valid', 48, '2027-01-27')

SMTP_ENV = {'SSLNOTIFY_TO': 'ops@example.com', 'SSLNOTIFY_FROM': 'sslcheck@example.com',
            'SMTP_HOST': 'smtp.example.com'}


class TestSelect(unittest.TestCase):
    def test_keeps_only_alerting_statuses_in_order(self):
        rows = [EXPIRED, VALID, EXPIRING, ERROR]
        self.assertEqual(sslnotify.select(rows, sslnotify.ALERT_STATUSES), [EXPIRED, EXPIRING, ERROR])

    def test_subset(self):
        self.assertEqual(sslnotify.select([EXPIRED, EXPIRING], ('expired',)), [EXPIRED])


class TestParseRecipients(unittest.TestCase):
    def test_skips_blanks_comments_and_duplicates(self):
        lines = ['# on-call\n', 'ops@example.com\n', '\n', 'dev@example.com  # team lead\n',
                 'ops@example.com\n']
        self.assertEqual(sslnotify.parse_recipients(lines), ['ops@example.com', 'dev@example.com'])


class TestRemaining(unittest.TestCase):
    def test_forms(self):
        en, es = sslnotify.STRINGS['en'], sslnotify.STRINGS['es']
        self.assertEqual(sslnotify.remaining(8, en), '8 days left')
        self.assertEqual(sslnotify.remaining(1, en), '1 day left')
        self.assertEqual(sslnotify.remaining(0, en), 'expires today')
        self.assertEqual(sslnotify.remaining(-1, en), 'expired 1 day ago')
        self.assertEqual(sslnotify.remaining(None, en), 'could not be checked')
        self.assertEqual(sslnotify.remaining(8, es), 'vence en 8 días')
        self.assertEqual(sslnotify.remaining(-3, es), 'venció hace 3 días')


class TestBuildMessage(unittest.TestCase):
    def test_single_subject_es(self):
        subject, _, _ = sslnotify.build_message([EXPIRING], 2, 'es', 'now')
        self.assertEqual(subject, '⚠ ATENCION, PROXIMO DOMINIO A VENCER: shop.example.com — '
                                  'vence en 8 días (2027-01-17)')

    def test_single_subject_en_without_date(self):
        subject, _, _ = sslnotify.build_message([ERROR], 1, 'en', 'now')
        self.assertEqual(subject, '⚠ SSL certificate needs attention: gone.example.com — could not be checked')

    def test_many_subject(self):
        subject, _, _ = sslnotify.build_message([EXPIRED, EXPIRING], 3, 'en', 'now')
        self.assertEqual(subject, '⚠ 2 SSL certificates need attention')

    def test_text_body(self):
        _, text, _ = sslnotify.build_message([EXPIRED, ERROR], 3, 'en', '2026-12-10 08:00 UTC')
        self.assertIn('old.example.com', text)
        self.assertIn('expired 3 days ago', text)
        self.assertIn('Name or service not known', text)
        self.assertIn('1 of 3 certificates are fine.', text)
        self.assertIn('2026-12-10 08:00 UTC', text)

    def test_html_is_escaped(self):
        hostile = row('<b>x.example.com', 'untrusted', 30, '2027-01-09', validation_error='<script>')
        _, _, html = sslnotify.build_message([hostile], 1, 'en', 'now')
        self.assertIn('&lt;b&gt;x.example.com', html)
        self.assertIn('&lt;script&gt;', html)
        self.assertNotIn('<script>', html)


class TestLoadResults(unittest.TestCase):
    def test_accepts_sslcheck_output(self):
        self.assertEqual(sslnotify.load_results(io.StringIO(json.dumps([VALID]))), [VALID])

    def test_rejects_empty_and_foreign_json(self):
        for raw in ('', '{"domain": "x"}', '[{"foo": 1}]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                sslnotify.load_results(io.StringIO(raw))


class TestCompose(unittest.TestCase):
    def test_multipart_alternative(self):
        msg = sslnotify.compose('s', 'text', '<p>html</p>', 'a@example.com', ['b@example.com', 'c@example.com'])
        self.assertEqual(msg.get_content_type(), 'multipart/alternative')
        self.assertEqual(msg['To'], 'b@example.com, c@example.com')
        self.assertEqual([p.get_content_type() for p in msg.iter_parts()], ['text/plain', 'text/html'])


class TestSendSmtp(unittest.TestCase):
    def test_port_465_uses_implicit_tls(self):
        with mock.patch('smtplib.SMTP_SSL') as smtps, mock.patch('smtplib.SMTP') as smtp:
            sslnotify.send_smtp('msg', 'smtp.example.com', 465, 'user', 'pw')
        smtp.assert_not_called()
        server = smtps.return_value
        server.starttls.assert_not_called()
        server.login.assert_called_once_with('user', 'pw')
        server.send_message.assert_called_once_with('msg')

    def test_other_ports_upgrade_with_starttls(self):
        with mock.patch('smtplib.SMTP') as smtp:
            sslnotify.send_smtp('msg', 'smtp.example.com', 587)
        server = smtp.return_value
        server.starttls.assert_called_once()
        server.login.assert_not_called()

    def test_no_starttls(self):
        with mock.patch('smtplib.SMTP') as smtp:
            sslnotify.send_smtp('msg', 'localhost', 25, starttls=False)
        smtp.return_value.starttls.assert_not_called()


class TestMain(unittest.TestCase):
    def run_main(self, argv, rows, env):
        stdin = io.StringIO(rows if isinstance(rows, str) else json.dumps(rows))
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sys, 'argv', ['sslnotify'] + argv), \
                mock.patch.object(sys, 'stdin', stdin), \
                mock.patch.dict(os.environ, env, clear=True), \
                redirect_stdout(out), redirect_stderr(err):
            try:
                sslnotify.main()
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_nothing_to_report_sends_nothing(self):
        with mock.patch('sslnotify.send_smtp') as send:
            code, out, _ = self.run_main([], [VALID], SMTP_ENV)
        self.assertEqual((code, out), (0, ''))
        send.assert_not_called()

    def test_sends_when_a_cert_needs_attention(self):
        with mock.patch('sslnotify.send_smtp') as send:
            code, out, _ = self.run_main([], [VALID, EXPIRING], SMTP_ENV)
        self.assertEqual(code, 0)
        msg, host, port = send.call_args[0][:3]
        self.assertEqual((host, port), ('smtp.example.com', 587))
        self.assertEqual(msg['To'], 'ops@example.com')
        self.assertIn('alert sent to ops@example.com', out)

    def test_recipients_from_file(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as fh:
            fh.write('# alerts\nops@example.com\ndev@example.com\n')
        self.addCleanup(os.unlink, fh.name)
        env = dict(SMTP_ENV, SSLNOTIFY_TO='ignored@example.com')
        with mock.patch('sslnotify.send_smtp') as send:
            code, _, _ = self.run_main(['--to-file', fh.name], [EXPIRING], env)
        self.assertEqual(code, 0)
        self.assertEqual(send.call_args[0][0]['To'], 'ops@example.com, dev@example.com')

    def test_missing_recipients_file(self):
        code, _, err = self.run_main(['--to-file', '/nonexistent/recipients.txt'], [VALID], SMTP_ENV)
        self.assertEqual(code, 2)
        self.assertIn('recipients file', err)

    def test_dry_run_needs_no_smtp_config(self):
        code, out, _ = self.run_main(['--dry-run', '--lang', 'es'], [EXPIRING], {})
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith('Subject: ⚠ ATENCION, PROXIMO DOMINIO A VENCER'))

    def test_missing_config_fails_even_with_nothing_to_send(self):
        code, _, err = self.run_main([], [VALID], {})
        self.assertEqual(code, 2)
        self.assertIn('SMTP_HOST', err)

    def test_user_without_password_is_an_error(self):
        code, _, err = self.run_main(['--smtp-user', 'resend'], [VALID], SMTP_ENV)
        self.assertEqual(code, 2)
        self.assertIn('SMTP_PASSWORD', err)

    def test_empty_input_is_an_error(self):
        code, _, err = self.run_main([], '', SMTP_ENV)
        self.assertEqual(code, 2)
        self.assertIn('sslcheck --json', err)

    def test_unknown_status_in_on(self):
        code, _, _ = self.run_main(['--on', 'expired,valid'], [VALID], SMTP_ENV)
        self.assertEqual(code, 2)

    def test_send_failure_exits_1(self):
        with mock.patch('sslnotify.send_smtp', side_effect=smtplib.SMTPAuthenticationError(535, b'bad')):
            code, _, err = self.run_main([], [EXPIRED], SMTP_ENV)
        self.assertEqual(code, 1)
        self.assertIn('could not send alert', err)


if __name__ == '__main__':
    unittest.main()
