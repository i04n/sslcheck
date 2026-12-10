# sslcheck

Single-file, zero-dependency SSL/TLS certificate expiry monitor. Optional email alerts over any SMTP provider with its companion, [`sslnotify`](#email-alerts).

```bash
sslcheck -d example.com
```

```
  sslcheck 5 domains · port 443 · threshold 30d

  ● old.example.com    expired    2015-04-12  4168d ago
  ● vpn.example.com    untrusted  2028-09-07  729d left  self-signed certificate
  ● shop.example.com   expiring   2026-09-18  9d left
  ● example.com        valid      2026-10-27  48d left
  ● gone.example.com   error                             [Errno -2] Name or service not known

  1 valid · 1 expiring · 1 untrusted · 1 expired · 1 error
  ✗ 3 domains need attention
  Done in 1.3s
```

## Install

One file, Python stdlib only.

```bash
curl -O https://raw.githubusercontent.com/i04n/sslcheck/main/sslcheck.py
chmod +x sslcheck.py
sudo mv sslcheck.py /usr/local/bin/sslcheck
```

Requires Python 3.6+. Nothing else.

## Usage

```bash
# one or more domains
sslcheck -d example.com google.com github.com

# from file (one per line)
sslcheck -f domains.txt

# custom warning threshold (days)
sslcheck -d example.com -a 30

# JSON output for pipes and monitoring
sslcheck -f domains.txt --json | jq '.[] | select(.days_remaining < 30)'

# cron-friendly with log file
sslcheck -f /etc/domains.txt --log-file /var/log/sslcheck.log

# internal PKI: trust your own CA so validation really passes
sslcheck -f internal.txt --ca-file /etc/pki/internal-ca.pem

# appliances you can't re-issue: report expiry, warn instead of failing
sslcheck -f appliances.txt --allow-untrusted

# check every node behind a DNS rotation, not just whichever one you land on
sslcheck -d track.example.com --all-ips
```

Create a sample file to get started:

```bash
sslcheck --create-sample
```

## Flags

| Flag | Description |
|------|-------------|
| `-d, --domains` | Domains to check (space-separated) |
| `-f, --file` | File with one domain per line |
| `-c, --config` | Path to config file |
| `-t, --threshold`, `-a, --alert` | Days before expiry to warn (default `15`) |
| `-p, --port` | TLS port (default `443`) |
| `-w, --workers` | Concurrent workers (default `10`) |
| `--json` | Emit JSON instead of human-readable output |
| `--ca-file` | Extra CA bundle (PEM) to trust, on top of the system store |
| `--ca-path` | Directory of extra trusted CAs (OpenSSL hashed dir) |
| `--all-ips` | Check every A/AAAA record separately instead of one node |
| `--allow-untrusted` | Report validation failures as `valid` + warning instead of `untrusted` |
| `--no-color` | Disable colors |
| `--log-file` | Append results to a log file |
| `--create-sample` | Write `domains.txt` with example domains |

## Config file

`sslcheck` looks for `sslcheck.conf` in `./` then `~/` — the local file wins. Passing `-c <path>` replaces that search entirely: the named file is the only one read, and a missing path is an error rather than a silent fallback.

```ini
[DEFAULT]
domains = example.com, google.com, github.com
alert_days = 30
```

Priority: CLI flags → file (`-f`) → config.

## Output modes

**Interactive TTY** — live per-domain spinner with elapsed time, updating in place.

**Piped / redirected** — animation auto-disables, one line per completed domain, then the summary. Safe for `tee`, log files, and cron.

**`--json`** — array of `{domain, port, ip, status, expiry_date, days_remaining, verified, validation_error, error}`. Nothing else on stdout. `verified` is `false` whenever the chain failed validation, regardless of `status` or exit code, so a monitoring system can pick its own severity.

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | All certificates valid (including "expiring soon", and "unverified" under `--allow-untrusted`) |
| `1`  | At least one expired, untrusted, or unreachable cert, or invalid invocation |

## Cron

```cron
0 2 * * * /usr/local/bin/sslcheck -f /etc/domains.txt -a 30 --log-file /var/log/sslcheck.log
```

When stdout isn't a TTY, colors and animation are off automatically — no ANSI codes end up in your log.

## Email alerts

`sslnotify` turns a `--json` run into an email, over any SMTP server. It is a separate file so `sslcheck` stays single-file and dependency-free; it is stdlib-only too.

```bash
curl -O https://raw.githubusercontent.com/i04n/sslcheck/main/sslnotify.py
chmod +x sslnotify.py
sudo mv sslnotify.py /usr/local/bin/sslnotify
```

```bash
# email if anything needs attention, stay silent otherwise
sslcheck -f domains.txt -a 10 --json | sslnotify --to ops@example.com

# recipients from a file, one per line
sslcheck -f domains.txt -a 10 --json | sslnotify --to-file recipients.txt

# see the message without sending it
sslcheck -f domains.txt --json | sslnotify --dry-run

# Spanish subject and body, only for certs that are already broken
sslcheck -f domains.txt --json | sslnotify --lang es --on expired,error
```

The threshold is `sslcheck`'s: `sslnotify` reads `status` from the JSON and never recomputes days. One email lists every certificate that triggered it — domain, status, expiry date, days left, IP and error — as plain text and HTML. When nothing needs attention, nothing is sent and nothing is printed.

```
$ sslcheck -f domains.txt -a 10 --json | sslnotify --dry-run
Subject: ⚠ 3 SSL certificates need attention

SSL certificates that need attention

3 certificate(s) expiring, expired, untrusted or unreachable.

Domain            Status    Expires     Remaining           IP           Detail
old.example.com   EXPIRED   2026-12-07  expired 3 days ago  203.0.113.4
shop.example.com  EXPIRING  2026-12-18  8 days left         203.0.113.7
gone.example.com  ERROR     —           —                   —            [Errno -2] Name or service not known

0 of 3 certificates are fine.
Checked by sslcheck on 2026-12-10 08:00 UTC
```

| Flag | Description |
|------|-------------|
| `--to` | Recipient(s), space-separated |
| `--to-file` | File with one recipient per line; blank lines and `#` comments ignored |
| `--from` | Sender address |
| `--smtp-host` | SMTP server |
| `--smtp-port` | SMTP port (default `587`); `465` means implicit TLS |
| `--smtp-user` | SMTP login; omit for servers without auth |
| `--no-starttls` | Do not upgrade to TLS — local relays on port 25 only |
| `--on` | Statuses that trigger an alert (default `expiring,expired,untrusted,error`) |
| `--lang` | `en` (default) or `es` |
| `--dry-run` | Print the message instead of sending it |
| `-i, --input` | Read the JSON from a file instead of stdin |

Addresses, server and credentials can also come from the environment, so a cron line holds no addresses or secrets:

| Variable | Same as |
|----------|---------|
| `SSLNOTIFY_TO` | `--to`, comma-separated |
| `SSLNOTIFY_TO_FILE` | `--to-file` |
| `SSLNOTIFY_FROM` | `--from` |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` | `--smtp-host` / `--smtp-port` / `--smtp-user` |
| `SMTP_PASSWORD` | *no flag* — a password on the command line shows up in `ps` and in the crontab |

Recipients are resolved as `--to` → `--to-file` → `SSLNOTIFY_TO_FILE` → `SSLNOTIFY_TO`. A recipients file looks like [`example-recipients.txt`](example-recipients.txt):

```
# One address per line. Blank lines and # comments are ignored.
ops@example.com
oncall@example.com  # pager inbox
```

Everyone on the list gets the same email with every certificate that needs attention, and sees the other recipients in `To:`.

**Providers** — anything that speaks SMTP works. The sender must be on a domain the provider has verified.

| Provider | `SMTP_HOST` | `SMTP_PORT` | `SMTP_USER` | `SMTP_PASSWORD` |
|----------|-------------|-------------|-------------|-----------------|
| Resend | `smtp.resend.com` | `465` | `resend` | API key |
| Gmail / Google Workspace | `smtp.gmail.com` | `587` | full address | app password |
| Microsoft 365 | `smtp.office365.com` | `587` | full address | account password |
| Amazon SES | `email-smtp.<region>.amazonaws.com` | `587` | SMTP username | SMTP password |
| Mailgun | `smtp.mailgun.org` | `587` | SMTP login | SMTP password |
| Local relay (Postfix) | `localhost` | `25` | — | — (add `--no-starttls`) |

**Cron** — keep the settings in a file only you can read:

```bash
cat > ~/.sslcheck.env <<'EOF'
export SMTP_HOST=smtp.resend.com
export SMTP_PORT=465
export SMTP_USER=resend
export SMTP_PASSWORD=re_xxx
export SSLNOTIFY_FROM="SSL Check <ssl@example.com>"
export SSLNOTIFY_TO_FILE=/etc/sslcheck/recipients.txt
EOF
chmod 600 ~/.sslcheck.env
```

```cron
0 8 * * * . $HOME/.sslcheck.env && /usr/local/bin/sslcheck -f /etc/domains.txt -a 10 --json | /usr/local/bin/sslnotify
```

The SMTP settings are checked on every run, even when there is nothing to send: a broken setup fails the day you install it, not the day a certificate expires.

**From a clone** — the repo's `.gitignore` already covers `domains.txt`, `recipients.txt` and `.sslcheck.env`, so the real inventory, addresses and key can live next to the code without ever being committed:

```bash
git clone https://github.com/i04n/sslcheck.git && cd sslcheck
cp example-domains.txt domains.txt          # then edit
cp example-recipients.txt recipients.txt    # then edit
# create .sslcheck.env as above, with SSLNOTIFY_TO_FILE=recipients.txt
chmod 600 .sslcheck.env
```

```cron
0 8 * * * cd /path/to/sslcheck && . ./.sslcheck.env && python3 sslcheck.py -f domains.txt -a 10 --json | python3 sslnotify.py
```

**Test the setup** — before trusting the cron job, check both halves:

```bash
. ./.sslcheck.env

# 1. the message, nothing sent, no SMTP settings needed
python3 sslcheck.py -f domains.txt -a 10 --json | python3 sslnotify.py --dry-run

# 2. a real delivery: a huge threshold turns every valid cert into "expiring"
python3 sslcheck.py -f domains.txt -a 400 --json | python3 sslnotify.py
```

The second command should print `✓ alert sent to …` and the email should arrive. Then go back to your real threshold.

**Troubleshooting**

| Symptom | Likely cause |
|---------|--------------|
| `error: missing --to / --to-file / SSLNOTIFY_TO …` (exit `2`) | The env file was not sourced — in cron, `. ./.sslcheck.env` needs the `cd` first |
| `could not send alert … (535 …)` | Wrong `SMTP_USER` / `SMTP_PASSWORD` (for Resend the user is literally `resend`; Gmail needs an app password) |
| `could not send alert … 550` / sender rejected | `SSLNOTIFY_FROM` is not on a domain verified with the provider |
| `could not send alert … timed out` / `Connection refused` | Port blocked by a firewall or hosting provider — try `465` instead of `587`, or vice versa |
| `could not read sslcheck --json output` | `sslcheck` printed nothing to stdout — run it alone to see its error |
| `✓ alert sent` but no email | Check spam; the provider's dashboard shows whether it was delivered |

| Code | Meaning |
|------|---------|
| `0`  | Alert sent, or nothing needed one |
| `1`  | The SMTP server refused or could not be reached |
| `2`  | Invalid invocation or missing settings, or the input was not `sslcheck --json` output (e.g. `sslcheck` itself failed) |

In a pipeline the exit code is `sslnotify`'s, so cron reports a failed alert; `sslcheck`'s own `1` for a bad certificate is what triggers the email instead.

## DNS rotations

Every row shows the IP that answered, because a domain is not a server. When a name
resolves to several addresses, a plain run checks **one** of them — whichever the OS
picks — so a chain fixed on some nodes and not others looks like a tool that returns a
different answer every time you run it.

`--all-ips` resolves every A and AAAA record and checks each node on its own row:

```
$ sslcheck -d track.example.com --all-ips
  sslcheck 1 domain · port 443 · threshold 15d · 2 endpoints

  ● track.example.com  valid      203.0.113.1   2026-12-25  60d left
  ● track.example.com  untrusted  203.0.113.2   2026-12-25  60d left  unable to get local issuer certificate

  1 valid · 1 untrusted
  ✗ 1 endpoint needs attention
```

That is a half-finished rollout: the certificate was installed on one node of the
rotation and not the other, so roughly half of all connections fail. Worth putting in
cron for anything load-balanced — without it the check alternates green and red for no
visible reason, or stays green while half your traffic breaks.

## Trust and validation

A certificate that fails chain validation is still parsed for its real expiry date — you see `2028-09-07`, not a generic error. But it is never reported as `valid`: it gets its own `untrusted` status and exits `1`.

| Status | Meaning |
|--------|---------|
| `valid` | Chain verified, expiry beyond the threshold |
| `expiring` | Chain verified, expires within the threshold |
| `untrusted` | Certificate read, but chain validation failed (self-signed, untrusted CA, hostname mismatch) |
| `expired` | Past `notAfter` |
| `error` | No certificate could be read (DNS, timeout, connection refused, protocol failure) |

Two escape hatches, for the two things `untrusted` usually means:

**Internal PKI** — the chain is fine, your CA just isn't in the system trust store. `--ca-file` / `--ca-path` add trust anchors *on top of* the system store, so a mixed inventory of public and internal hosts validates correctly in a single run. This is the preferred fix: validation genuinely passes, and `untrusted` keeps meaning something.

```bash
sslcheck -f all-hosts.txt --ca-file /etc/pki/internal-ca.pem
```

**Certificates you can't fix** — appliances, iDRAC/BMC, gear with a baked-in self-signed cert. `--allow-untrusted` downgrades `untrusted` to `valid` with a visible `⚠` on the row and an `unverified` line in the summary, and exits `0`. Use it so a nightly cron doesn't cry wolf every night; `verified: false` is still in the JSON either way.

```bash
sslcheck -f appliances.txt --allow-untrusted
```

`--allow-untrusted` never masks an expired certificate — `expired` is checked first.

## Behavior notes

- 10-second socket timeout per domain.
- SNI is sent (`server_hostname`).
- A cert that fails validation costs two connections: one verifying, one to read the raw DER.
- Expiry is compared by date in UTC, not by timestamp — `notAfter` is GMT, so the local clock is never used.
- Duplicate entries in a domains file are checked once.
- `sslnotify`: 15-second SMTP timeout; duplicate recipients get one copy; the recipients file is re-read on every run, so edits apply to the next cron run without touching the crontab.

## Tests

Stdlib `unittest`, no network, no fixtures on disk — the ASN.1 parser is exercised against certificates built byte by byte in the test file, and `sslnotify`'s SMTP session is mocked, so no email is ever sent.

```bash
python3 -m unittest -v test_sslcheck
python3 -m unittest -v test_sslnotify
```

## License

GPL-3.0 — © 2025 Juan Vassallo
