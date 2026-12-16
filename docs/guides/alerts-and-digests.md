# Alerts & Digests

LabWarden sends webhook notifications when new vulnerabilities appear, when operational problems arise, or as a daily/weekly fleet summary. You configure alerts through environment variables in `.env` so webhook URLs (which often embed secrets) never appear in the database or UI.

## How finding alerts work

After each stored scan or nightly Grype DB re-match, LabWarden compares the new findings against the target's previous scan and queues new matches in SQLite.

1. **Coalescing window:** Every `LABWARDEN_NOTIFY_WINDOW` (default `60s`, minimum `30s`), the server flushes queued alerts into compact messages:
   - Nightly DB re-match findings across all hosts are combined into **one** message.
   - Regular agent or central scan findings become **one message per host**.
2. **Filtering:** A finding alerts only if it passes every configured filter:
   - Severity is at or above `LABWARDEN_NOTIFY_MIN_SEVERITY` (default `Critical`), **or** the vulnerability is on the CISA KEV list and `LABWARDEN_NOTIFY_KEV=true`.
   - The host's group is listed in `LABWARDEN_NOTIFY_GROUPS` (when set).
   - A released fix exists when `LABWARDEN_NOTIFY_FIXABLE_ONLY=true`.
   - The vulnerability is **not** triaged as `ignored` or `false_positive` at flush time (globally, or for that group, host, or target).
3. **Deduplication & cap:** Each vulnerability appears once per target, KEV findings first, up to 10 items per message. A target's first scan treats all findings as new.
4. **Retries:** Failed webhook deliveries retry on the next flush and are dropped after five attempts, with a warning logged under **Logs**.

## Configure a webhook

Add the variables you need to `.env` next to `docker-compose.yml` and apply with `docker compose up -d`:

```bash
# Required to enable alerts (keep only in .env, chmod 600)
LABWARDEN_NOTIFY_URL=https://hooks.example.com/services/...
LABWARDEN_NOTIFY_FORMAT=json           # json | ntfy
LABWARDEN_PUBLIC_URL=https://labwarden.example.lan

# Filtering
LABWARDEN_NOTIFY_MIN_SEVERITY=Critical # Critical | High | Medium | Low
LABWARDEN_NOTIFY_KEV=true
LABWARDEN_NOTIFY_GROUPS=prod,dmz       # optional comma-separated allowlist
LABWARDEN_NOTIFY_FIXABLE_ONLY=false
LABWARDEN_NOTIFY_WINDOW=60s            # minimum 30s
```

### Supported formats

- **`json` (default):** Posts a JSON body containing `title`, `text`, `content`, `message`, `host`, `target`, `link`, and `findings`. Because it populates `text`, `content`, and `message`, it works directly with Slack, Discord, Mattermost, Gotify, and generic webhook receivers.
- **`ntfy`:** Posts plain text with native `ntfy` headers (`Title`, `Priority`, `Click`, `Tags`).

## Operational alerts

Set `LABWARDEN_NOTIFY_OP=true` to send state-change alerts to the same webhook for:

- A host transitioning to **stale** or reporting a **failed** run (and again only after it recovers and fails anew)
- A running container image that is **both outdated upstream and has Critical or KEV findings**
- A Grype DB update that repeatedly fails

Each condition alerts on state change rather than repeating on every check.

## Daily and weekly digests

Enable periodic fleet summaries of new, fixed, and open exposure — including expired OS/target EOL counts whenever either is nonzero:

```bash
LABWARDEN_NOTIFY_DIGEST=daily          # off | daily | weekly (Mondays)
LABWARDEN_NOTIFY_DIGEST_AT=07:30       # HH:MM in TZ
TZ=Europe/Amsterdam
```

## Verify delivery

Open **Settings → System** and click **Send test**. LabWarden sends a test notification immediately and reports delivery errors both in the UI and under **Logs**.
