#!/usr/bin/env python3
"""Tests for sslcheck. Stdlib only: python3 -m unittest -v test_sslcheck"""

import argparse
import io
import os
import tempfile
import unittest
import unittest.mock
from datetime import date

import sslcheck
from sslcheck import classify, summarize, exit_code, load_domains, _extract_not_after


# --- DER construction, so the ASN.1 parser is tested without a network or openssl ---

def der_len(n):
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(body)]) + body


def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body


def make_cert(not_after=b'261027120000Z', time_tag=0x17, with_version=True, issuer_pad=0):
    """A certificate skeleton: only the fields _extract_not_after walks."""
    version = tlv(0xA0, tlv(0x02, b'\x02')) if with_version else b''
    serial = tlv(0x02, b'\x01\x23\x45')
    sig_algid = tlv(0x30, tlv(0x06, b'\x2a\x86\x48'))
    issuer = tlv(0x30, tlv(0x13, b'X' * issuer_pad) if issuer_pad else b'')
    validity = tlv(0x30, tlv(0x17, b'250101000000Z') + tlv(time_tag, not_after))
    subject = tlv(0x30, b'')
    spki = tlv(0x30, b'')
    tbs = tlv(0x30, version + serial + sig_algid + issuer + validity + subject + spki)
    return tlv(0x30, tbs + tlv(0x30, b'') + tlv(0x03, b'\x00'))


def result(domain='example.com', days=100, error=None, validation_error=None, ip=None):
    return {'domain': domain, 'port': 443, 'days_remaining': days, 'ip': ip,
            'expiry_date': date(2026, 10, 27) if days is not None else None,
            'error': error, 'validation_error': validation_error}


class TestExtractNotAfter(unittest.TestCase):
    def test_utctime(self):
        self.assertEqual(_extract_not_after(make_cert(b'261027120000Z')), date(2026, 10, 27))

    def test_generalizedtime(self):
        cert = make_cert(b'20481027120000Z', time_tag=0x18)
        self.assertEqual(_extract_not_after(cert), date(2048, 10, 27))

    def test_version_field_is_optional(self):
        cert = make_cert(b'261027120000Z', with_version=False)
        self.assertEqual(_extract_not_after(cert), date(2026, 10, 27))

    def test_multibyte_lengths(self):
        """An issuer over 127 bytes forces long-form lengths through every skip."""
        cert = make_cert(b'261027120000Z', issuer_pad=500)
        self.assertEqual(_extract_not_after(cert), date(2026, 10, 27))

    def test_utctime_pivots_on_50(self):
        self.assertEqual(_extract_not_after(make_cert(b'490101000000Z')), date(2049, 1, 1))
        self.assertEqual(_extract_not_after(make_cert(b'500101000000Z')), date(1950, 1, 1))

    def test_rejects_unknown_time_tag(self):
        with self.assertRaises(ValueError):
            _extract_not_after(make_cert(b'261027120000Z', time_tag=0x16))

    def test_rejects_non_sequence(self):
        with self.assertRaises(ValueError):
            _extract_not_after(b'\x02\x01\x05')

    def test_truncated_input_raises_rather_than_returning_garbage(self):
        cert = make_cert()
        with self.assertRaises((IndexError, ValueError)):
            _extract_not_after(cert[:len(cert) // 2])

    def test_malformed_time_string(self):
        with self.assertRaises(ValueError):
            _extract_not_after(make_cert(b'not-a-date!!!'))


class TestClassify(unittest.TestCase):
    def test_statuses(self):
        self.assertEqual(classify(100, None, None, 15), 'valid')
        self.assertEqual(classify(10, None, None, 15), 'expiring')
        self.assertEqual(classify(15, None, None, 15), 'expiring')
        self.assertEqual(classify(0, None, None, 15), 'expired')
        self.assertEqual(classify(-5, None, None, 15), 'expired')
        self.assertEqual(classify(None, 'timed out', None, 15), 'error')

    def test_failed_validation_is_never_valid(self):
        self.assertEqual(classify(100, None, 'self-signed certificate', 15), 'untrusted')
        self.assertEqual(classify(10, None, 'self-signed certificate', 15), 'untrusted')

    def test_allow_untrusted_downgrades_to_the_date_based_status(self):
        self.assertEqual(classify(100, None, 'self-signed certificate', 15, True), 'valid')
        self.assertEqual(classify(10, None, 'self-signed certificate', 15, True), 'expiring')

    def test_allow_untrusted_never_masks_expiry(self):
        self.assertEqual(classify(-1, None, 'self-signed certificate', 15, True), 'expired')

    def test_unreachable_outranks_everything(self):
        self.assertEqual(classify(None, 'timed out', 'self-signed certificate', 15, True), 'error')


class TestSummarize(unittest.TestCase):
    def test_counts_and_assigns_status(self):
        results = [result(days=100), result(days=5), result(days=-1),
                   result(days=None, error='timed out'),
                   result(days=50, validation_error='self-signed certificate')]
        counts = summarize(results, 15)
        self.assertEqual(counts['valid'], 1)
        self.assertEqual(counts['expiring'], 1)
        self.assertEqual(counts['expired'], 1)
        self.assertEqual(counts['error'], 1)
        self.assertEqual(counts['untrusted'], 1)
        self.assertEqual([r['status'] for r in results],
                         ['valid', 'expiring', 'expired', 'error', 'untrusted'])

    def test_unverified_is_zero_without_allow_untrusted(self):
        counts = summarize([result(validation_error='self-signed certificate')], 15)
        self.assertEqual(counts['unverified'], 0)
        self.assertEqual(counts['untrusted'], 1)

    def test_unverified_counts_certs_reported_valid_despite_a_bad_chain(self):
        results = [result(days=100, validation_error='self-signed certificate'),
                   result(days=5, validation_error='hostname mismatch'),
                   result(days=-1, validation_error='certificate has expired'),
                   result(days=100)]
        counts = summarize(results, 15, allow_untrusted=True)
        self.assertEqual(counts['unverified'], 2)   # the valid one and the expiring one
        self.assertEqual(counts['expired'], 1)      # never masked
        self.assertEqual(counts['valid'], 2)

    def test_empty(self):
        self.assertEqual(summarize([], 15)['unverified'], 0)


class TestExitCode(unittest.TestCase):
    def test_clean_run_exits_zero(self):
        self.assertEqual(exit_code(summarize([result(days=100), result(days=5)], 15)), 0)

    def test_unverified_alone_exits_zero(self):
        counts = summarize([result(validation_error='self-signed certificate')], 15,
                           allow_untrusted=True)
        self.assertEqual(exit_code(counts), 0)

    def test_each_problem_exits_one(self):
        for r in (result(days=-1),
                  result(days=None, error='timed out'),
                  result(validation_error='self-signed certificate')):
            self.assertEqual(exit_code(summarize([r], 15)), 1)


class TestLoadDomains(unittest.TestCase):
    def _args(self, **kw):
        fields = {'domains': None, 'file': None}
        fields.update(kw)
        return argparse.Namespace(**fields)

    def test_deduplicates_preserving_order(self):
        args = self._args()
        args.domains = ['b.com', 'a.com', 'b.com', 'a.com', 'c.com']
        self.assertEqual(load_domains(args, None), ['b.com', 'a.com', 'c.com'])

    def test_reads_file_skipping_blanks_and_deduplicating(self):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as fh:
            fh.write("a.com\n\n  b.com  \na.com\n\n")
            path = fh.name
        try:
            self.assertEqual(load_domains(self._args(file=path), None), ['a.com', 'b.com'])
        finally:
            os.unlink(path)

    def test_missing_file_exits_two(self):
        with self.assertRaises(SystemExit) as cm:
            load_domains(self._args(file='/nonexistent/domains.txt'), None)
        self.assertEqual(cm.exception.code, 1)

    def test_no_domains_anywhere_exits_two(self):
        with self.assertRaises(SystemExit) as cm:
            load_domains(self._args(), None)
        self.assertEqual(cm.exception.code, 1)


class TestResolveTargets(unittest.TestCase):
    def test_without_all_ips_one_target_per_domain_and_no_dns(self):
        self.assertEqual(sslcheck.resolve_targets(['a.com', 'b.com'], 443),
                         [('a.com', None, 'a.com'), ('b.com', None, 'b.com')])

    def test_all_ips_expands_each_record_into_its_own_target(self):
        infos = [(2, 1, 6, '', ('203.0.113.1', 443)),
                 (2, 1, 6, '', ('203.0.113.2', 443)),
                 (2, 1, 6, '', ('203.0.113.1', 443))]   # duplicate record
        with unittest.mock.patch.object(sslcheck.socket, 'getaddrinfo', return_value=infos):
            targets = sslcheck.resolve_targets(['a.com'], 443, all_ips=True)
        self.assertEqual(targets, [('a.com', '203.0.113.1', 'a.com 203.0.113.1'),
                                   ('a.com', '203.0.113.2', 'a.com 203.0.113.2')])

    def test_resolution_failure_falls_back_to_one_unpinned_target(self):
        with unittest.mock.patch.object(sslcheck.socket, 'getaddrinfo',
                                        side_effect=OSError('Name or service not known')):
            targets = sslcheck.resolve_targets(['a.com'], 443, all_ips=True)
        self.assertEqual(targets, [('a.com', None, 'a.com')])


class TestRendering(unittest.TestCase):
    """Rendering must not crash and must say the right thing; layout is not asserted."""

    def setUp(self):
        sslcheck.Colors.disable()

    def _render(self, results, threshold=15, allow_untrusted=False):
        counts = summarize(results, threshold, allow_untrusted)
        out = io.StringIO()
        sslcheck.render_results(results, counts, 1.5, out=out)
        return out.getvalue()

    def test_healthy_run(self):
        text = self._render([result(days=100)])
        self.assertIn('all certificates valid', text)
        self.assertIn('Done in 1.5s', text)

    def test_untrusted_row_shows_the_reason(self):
        text = self._render([result(days=100, validation_error='self-signed certificate')])
        self.assertIn('untrusted', text)
        self.assertIn('self-signed certificate', text)
        self.assertIn('1 domain needs attention', text)

    def test_allow_untrusted_warns_without_demanding_attention(self):
        text = self._render([result(days=100, validation_error='self-signed certificate')],
                            allow_untrusted=True)
        self.assertIn('⚠', text)
        self.assertIn('1 unverified', text)
        self.assertIn('monitoring needed', text)
        self.assertNotIn('attention', text)

    def test_plural_agreement(self):
        self.assertIn('1 domain needs attention', self._render([result(days=-1)]))
        self.assertIn('2 domains need attention',
                      self._render([result('a.com', days=-1), result('b.com', days=-2)]))

    def test_error_row_renders_without_a_date(self):
        text = self._render([result(days=None, error='[Errno -2] Name or service not known')])
        self.assertIn('error', text)
        self.assertIn('Name or service not known', text)

    def test_long_domain_does_not_break_the_column(self):
        text = self._render([result('a' * 60 + '.com', days=100), result('b.com', days=100)])
        widths = [line.index('valid') for line in text.splitlines() if 'valid' in line and '●' in line]
        self.assertEqual(len(set(widths)), 1, "status column must stay aligned")

    def test_ip_column_appears_only_when_an_address_is_known(self):
        self.assertNotIn('203.0.113', self._render([result(days=100)]))
        text = self._render([result(days=100, ip='203.0.113.1')])
        self.assertIn('203.0.113.1', text)

    def test_split_rotation_renders_one_row_per_node(self):
        """The track.roundler.com.br case: same domain, one good node, one bad."""
        text = self._render([
            result('track.example.com', days=60, ip='203.0.113.1'),
            result('track.example.com', days=60, ip='203.0.113.2',
                   validation_error='unable to get local issuer certificate'),
        ])
        self.assertIn('203.0.113.1', text)
        self.assertIn('203.0.113.2', text)
        self.assertIn('1 valid', text)
        self.assertIn('1 untrusted', text)

    def test_json_payload_always_carries_the_verification_verdict(self):
        import json as _json
        results = [result(days=100, validation_error='self-signed certificate')]
        summarize(results, 15, allow_untrusted=True)
        out = io.StringIO()
        sslcheck.render_json(results, out=out)
        payload = _json.loads(out.getvalue())
        self.assertEqual(payload[0]['status'], 'valid')
        self.assertIs(payload[0]['verified'], False)
        self.assertEqual(payload[0]['validation_error'], 'self-signed certificate')


if __name__ == '__main__':
    unittest.main()
