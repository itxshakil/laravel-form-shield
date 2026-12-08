# Configuration

`php artisan form-shield:install` publishes the config file.
To publish it on its own:

```bash
php artisan vendor:publish --tag=form-shield-config
```

Every key is documented inline in `config/form-shield.php`.
The important ones:

| Key | Default | What it does |
|---|---|---|
| `fields.honeypot` | `form_reference` | Name of the honeypot input. Pick something autofill doesn't recognise and none of your forms will ever really ask for. |
| `fields.timestamp` / `fields.js` / `fields.behaviour` | `_fs_started` / `_fs_js` / `_fs_behaviour` | Names of the three hidden inputs. A profile can rename any field under `profiles.<name>.fields`. |
| `honeypot_class` | `null` | CSS class for the honeypot wrapper, for when your CSP forbids inline styles. Without it, an inline style moves the field off-screen. |
| `min_seconds` | `3` | Submissions faster than this are `too_fast`. |
| `max_age_seconds` | `43200` | Older forms are `expired`. |
| `requires_token` | `true` | Set `false`, usually on a profile, for a form your app can't render, such as one on a customer's own site: the token, expiry and too-fast checks are skipped and `no_js` never fires. The honeypot still applies. |
| `tokens` | `legacy_until` null | Session binding, single use, and the window for 1.x tokens. See [How it works](how-it-works.md#what-the-token-protects). |
| `threshold` | `4` | Score at which soft signals quarantine. |
| `challenge_above` | `null` | Score from which a submission is challenged instead of delivered. See [challenges](challenges.md). |
| `report_only` | `[]` | Rules (`challenge`, `ban`, `rate_limit`) that are decided and recorded but not applied. See [report-only mode](report-only.md). |
| `signals` | see file | One block per signal: `enabled`, `weight`, `mode` (`enforce` or `report`) and `options`. Keep each weight below the threshold. |
| `inputs` | `email`, `name`, `message` lists | Which request keys hold the email, name and free text. Every key present is checked; see [Input aliases](signals.md#input-aliases). |
| `allowed_fields` | `null` | Enables the `unexpected_fields` signal. |
| `duplicate_window_seconds` | `3600` | How long a repeated email and message pair counts as a `duplicate`. |
| `cache_store` | `null` | The cache store for duplicate tracking, MX results and re-score claims. `null` uses the default store. |
| `exemption` | `App\Models\User`, `email`, 3 a day | The known-sender exemption, and how many times a day one address may use it. |
| `rate_limits` | off | Per-IP, per-network and per-form caps, network prefixes and an allowlist. See [rate limits](rate-limits.md). |
| `bans` | off | Escalating bans for repeat quarantines. See [rate limits](rate-limits.md#bans). |
| `challenge` | `pow` | The challenge driver, its keys and how long a submission stays parked. See [challenges](challenges.md). |
| `middleware` | reject 429, pass expired | What the middleware rejects. |
| `events` | `true` | Whether the package dispatches its events. |
| `route` | disabled | The JSON fields endpoint. |
| `hash_key` | `FORM_SHIELD_HASH_KEY` | Secret for the hashed identifiers in the log and the reputation table. Keep it apart from `APP_KEY`. |
| `reputation` | `half_life_days` 30 | How fast review labels fade from the local reputation. See [reputation](reputation.md). |
| `edge` | all header names `null` | The headers your Cloudflare or Vercel edge sets from its own bot detection, for the `edge_bot_score` signal. They are read only from a trusted proxy that sends `edge.secret` (`FORM_SHIELD_EDGE_SECRET`) in the `edge.secret_header` header (`X-Form-Shield-Edge-Secret`). See [edge signals](edge.md). |
| `agents` | off | *Experimental.* Verifying Web Bot Auth agent signatures, which fetches each agent's key directory in a queued job. `agents.hosts` lists the hosts a signature must be made for (else the trusted hosts, else the `app.url` host), and `agents.max_signature_age` (300) is how long a signature is accepted. See [agents](agents.md). |
| `agents.descriptions` | off | *Experimental.* Serves `GET /.well-known/form-shield/{policy}`, a JSON description of each described form, cached for `max_age` (300) seconds, behind its own `middleware`. See [describing a form for agents](agents.md#describing-a-form-for-agents-experimental). |
| `classifier` | off | *Experimental.* The opt-in AI classifier for grey-zone messages in the queued re-score: its driver, grey zone, spam threshold and monthly cost cap. See [AI classifier](classifier.md). |
| `agent_policy` | `score` | *Experimental.* What a form does with a verified agent: `allow`, `score` or `block`. See [agents](agents.md#what-a-form-does-with-a-verified-agent). |
| `allowed_agents` | `[]` | *Experimental.* The known agent identities: `allow` applies only to them, and under `score` they skip `no_js` and `too_fast`. Any other agent is scored like anyone. With an empty list, `allow` acts as `score`. |
| `store` | manual, encrypted, hashed, 90 days | The built-in submissions log, and `raw_identifiers` to keep the raw IP and email too. See [storing and reviewing](storing-and-reviewing.md#option-2-the-built-in-log). |
| `digest` | no recipients | Who gets `form-shield:digest`, its review link, and its optional Slack and webhook channels. See [the quarantine digest](storing-and-reviewing.md#the-quarantine-digest). |
| `profiles` | `default` | Per-form overrides. See [policies](policies.md). |

## Checking the setup

`php artisan form-shield:doctor` checks what a test suite won't notice, and exits non-zero on a failure, so it can run in a deploy script.

| Check | Fails or warns when |
|---|---|
| `APP_KEY` | Fails when it is empty: tokens are signed with it. |
| `APP_PREVIOUS_KEYS` | Notes, without warning, when it is empty: rotating `APP_KEY` without moving the old key here quarantines every form that is already open. |
| `tokens.legacy_until` | Warns when it accepts 1.x tokens past the deploy time plus `max_age_seconds`, longer than any 1.x page could still be open. |
| 1.x overrides | Warns when `config/form-shield.php` loads `form-shield.v1-overrides.php` and the file is missing, so the 1.x settings are not applied. |
| Raw identifiers | Warns while `store.raw_identifiers` keeps raw IPs and emails in the log. |
| Outbound reasons | Warns for each outbound call that is on without a `reason`: `no_mx` inline, a captcha driver, the agent key directory, the AI classifier, the digest Slack and webhook channels. |
| Classifier | Fails when the selected driver can't run (`laravel_ai` without the SDK, `openai_compatible` without a URL and model), warns on the `sync` queue, and shows the month's spend against the cap. |
| Agents | With agents on: warns when `agents.origins` is empty, fails when no host source is available or ext-curl is missing, warns when the host comes from a local `app.url`, and fails for a policy set to `allow` with no `allowed_agents`. |
| Form descriptions | Fails for a malformed description, or an action that is not a URL, a `/` path or a known route name. |
| Edge secret | Warns when edge headers are configured without `edge.secret`. |
| Honeypot name | Warns when it contains a word autofill recognises (`email`, `name`, `phone`, `fax`, `address`, `company`...), for the top-level name and for each profile that renames it. |
| Cache stores | Fails outside `local` and `testing` when the rate limiter's store or `cache_store` uses the `array` or `null` driver. |
| `FORM_SHIELD_HASH_KEY` | Warns when it is unset, because hashes then use a key derived from `APP_KEY`. |
| Profiles | Warns when a weight is at or over its threshold, or a challenge band is not under the quarantine band, and when a non-empty 1.x `signals` list leaves out signals added in 2.0. Fails when a profile's shield field names repeat or are `_token` or `_method`, and warns when one is also a scored input alias. |
| 1.x and `signals` keys | Warns, for the top level and each profile, when a 1.x key (`weights`, `busy_network_after`, `content.max_links`...) and the `signals` block set the same thing: the block wins and the 1.x key is ignored. At the top level a block value counts only when it differs from the package default. |
| Challenge driver | Fails, per profile, when the driver is unknown or a provider is missing its `site_key` or `secret`. |
| Exemption model | Fails when the exemption is on and `exemption.model` isn't an Eloquent model. |
| Log table | Fails when `store.auto` is on and the table doesn't exist, and warns when it lacks the 2.0 hash or `spam_held` columns. |
| Deferred signal `no_mx` | Warns when it is on, `store.auto` is off and its `options.inline` is off: it then runs only for the verdicts your app saves. |
| Reputation table | Warns when a profile runs the `campaign` or `reputation` signal and the `form_shield_reputation` table doesn't exist: the signals then never fire, and review labels teach nothing. |
| Pulse card | Warns when Laravel Pulse is installed and `form-shield.events` is off, so the card records nothing. |
| `pcre.jit` | Warns when it is off for the CLI. Check the web server's PHP too. |

Trusted proxies can't be checked from the command line.
See [Behind a proxy](rate-limits.md#behind-a-proxy).

`php artisan about` has a Form Shield section with the version and the main switches.

## A published config and later versions

A published config is a snapshot of the version it came from.
Its maps (`exemption`, `rate_limits`, `store` and the rest) are merged over the package's own one level deep, and `signals` two levels deep, so a signal or field added in a later version takes the package default until you set it.
Lists such as `rate_limits.allowlist`, and the `profiles` map, are used exactly as published.

Everything that changed in the config for 2.0 is in [UPGRADING](../UPGRADING.md), and `php artisan form-shield:upgrade` does it for you.

The per-signal settings of 1.x still work in a published config: `weights`, `allowed_scripts`, `busy_network_after`, `email_dns_check`, `disposable_domains`, `disposable_domains_file` and `content`.
They map onto the `signals` block, and a value in the block wins over its 1.x key.
The 1.x keys are no longer in the package's own config.

To turn a signal off, set its `enabled` to `false` in its block, or give a profile its own block.

## Environment variables

```dotenv
FORM_SHIELD_DNS_CHECK=false          # in CI and local dev
FORM_SHIELD_IP_ALLOWLIST=10.0.0.0/8,203.0.113.4
FORM_SHIELD_STORE=true               # log every inspection to form_shield_submissions
FORM_SHIELD_HASH_KEY=base64:...      # written by form-shield:install and form-shield:upgrade
FORM_SHIELD_LEGACY_UNTIL=1798000000  # after a 1.x upgrade: the deploy time plus max_age_seconds
FORM_SHIELD_CHALLENGE_DRIVER=pow     # pow, turnstile, hcaptcha or friendly_captcha
FORM_SHIELD_TURNSTILE_SITE_KEY=...   # and FORM_SHIELD_TURNSTILE_SECRET
FORM_SHIELD_HCAPTCHA_SITE_KEY=...    # and FORM_SHIELD_HCAPTCHA_SECRET
FORM_SHIELD_FRIENDLY_CAPTCHA_SITE_KEY=...  # and FORM_SHIELD_FRIENDLY_CAPTCHA_API_KEY
FORM_SHIELD_DIGEST_TO=team@example.com
FORM_SHIELD_REVIEW_URL=https://example.com/admin/quarantine
FORM_SHIELD_DIGEST_SLACK_WEBHOOK_URL=https://hooks.slack.com/...
FORM_SHIELD_DIGEST_WEBHOOK_URL=https://example.com/hooks/form-shield
FORM_SHIELD_DIGEST_WEBHOOK_SECRET=...
FORM_SHIELD_EDGE_SECRET=...          # the shared secret your edge sends in edge.secret_header
FORM_SHIELD_AGENTS=false             # experimental: verify Web Bot Auth agents
FORM_SHIELD_FORM_DESCRIPTIONS=false  # experimental: serve the agent form descriptions
FORM_SHIELD_CLASSIFIER=false         # experimental: the AI classifier
FORM_SHIELD_CLASSIFIER_DRIVER=openai_compatible  # or laravel_ai
FORM_SHIELD_CLASSIFIER_URL=https://api.openai.com/v1
FORM_SHIELD_CLASSIFIER_KEY=...
FORM_SHIELD_CLASSIFIER_MODEL=...
FORM_SHIELD_CLASSIFIER_PROVIDER=...  # for the laravel_ai driver
```

`FORM_SHIELD_DNS_CHECK` and `FORM_SHIELD_STORE` read an empty value as off, as 1.x did, and an unset one as their default.
The other switches read an empty value as their default.

## Artisan commands

| Command | What it does |
|---|---|
| `form-shield:install [--table=] [--log] [--migrate] [--force]` | Publishes the config, sets up verdict storage, and writes the migration for the reputation table. |
| `form-shield:columns {table} [--migrate] [--no-index] [--upgrade]` | Writes a migration adding the spam columns to an existing table. `--no-index` leaves out the `is_spam` index, and `--upgrade` adds the 2.0 columns to a table that has the 1.x ones. |
| `form-shield:upgrade [--dry-run] [--migrate] [--force]` | Moves a 1.x app to 2.0: the config, the hash key, the migrations, and a list of code to change. See [UPGRADING](../UPGRADING.md). |
| `form-shield:report [model] [--days=30] [--profile=] [--without-global-scopes] [--json]` | Precision per signal against reviewed rows, and the report-only rules. With no model, it reports on the built-in log. `--profile` filters on the stored policy name. `--json` prints it for scripts. |
| `form-shield:tune [model] [--days=30] [--min-reviewed=30] [--without-global-scopes] [--write] [--json]` | Proposes weight and mode changes from measured precision, per policy. `--write` saves them to `form-shield.v1-overrides.php` after backing it up, and never edits `config/form-shield.php`. |
| `form-shield:doctor` | Checks the setup; see [Checking the setup](#checking-the-setup). |
| `form-shield:digest [model] [--hours=24] [--channel=*] [--to=*] [--without-global-scopes] [--dry-run]` | Sends a summary of recent quarantine by mail, Slack or webhook; see [the quarantine digest](storing-and-reviewing.md#the-quarantine-digest). |
| `form-shield:privacy:export {email} [--model=*] [--column=*] [--output=] [--force]` | Exports what Form Shield holds about one email address, as JSON; see [privacy](privacy.md#export-and-erase). |
| `form-shield:privacy:erase {email} [--model=*] [--column=*] [--force]` | Erases what Form Shield holds about one email address; see [privacy](privacy.md#export-and-erase). |

## Publishing other resources

```bash
php artisan vendor:publish --tag=form-shield-views    # the Blade component
php artisan vendor:publish --tag=form-shield-lang     # messages
php artisan vendor:publish --tag=form-shield-assets   # JS files to public/vendor/form-shield
php artisan vendor:publish --tag=form-shield-migrations  # the built-in log table
php artisan vendor:publish --tag=form-shield-payload-migration  # the payload column as long text, for a log table published before 1.3
php artisan vendor:publish --tag=form-shield-v2-migration  # the 2.0 upgrade of that table
php artisan vendor:publish --tag=form-shield-reputation-migration  # the reputation table
```
