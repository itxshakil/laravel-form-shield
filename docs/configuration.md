# Configuration

`php artisan form-shield:install` publishes the config file. To publish it on its own:

```bash
php artisan vendor:publish --tag=form-shield-config
```

Every key is documented inline in `config/form-shield.php`. The important ones:

| Key | Default | What it does |
|---|---|---|
| `fields.honeypot` | `form_reference` | Name of the honeypot input. Pick something autofill doesn't recognise and none of your forms will ever really ask for. |
| `fields.timestamp` / `fields.js` | `_fs_started` / `_fs_js` | Names of the two hidden inputs. |
| `honeypot_class` | `null` | CSS class for the honeypot wrapper, for when your CSP forbids inline styles. Without it, an inline style moves the field off-screen. |
| `min_seconds` | `3` | Submissions faster than this are `too_fast`. |
| `max_age_seconds` | `43200` | Older forms are `expired`. |
| `threshold` | `4` | Score at which soft signals quarantine. |
| `signals` | see file | One block per signal: `enabled`, `weight`, `mode` (`enforce` or `report`) and `options`. Keep each weight below the threshold. |
| `inputs` | `email`, `name`, `message` lists | Which request keys hold the email, name and free text. Every key present is checked; see [Input aliases](signals.md#input-aliases). |
| `allowed_fields` | `null` | Enables the `unexpected_fields` signal. |
| `exemption` | `App\Models\User`, `email`, 3 a day | The known-sender exemption, and how many times a day one address may use it. |
| `rate_limits` | off | Per-IP and per-network caps, network prefixes and an allowlist. See [rate limits](rate-limits.md). |
| `middleware` | reject 429, pass expired | What the middleware rejects. |
| `events` | `true` | Whether the package dispatches its events. |
| `route` | disabled | The JSON fields endpoint. |
| `store` | manual, encrypted, 90 days | The built-in submissions log. See [storing and reviewing](storing-and-reviewing.md#option-2-the-built-in-log). |
| `digest` | no recipients | Who gets `form-shield:digest`, and its review link. See [the quarantine digest](storing-and-reviewing.md#the-quarantine-digest). |
| `profiles` | `default` | Per-form overrides. See [profiles](profiles.md). |

## Checking the setup

`php artisan form-shield:doctor` checks what a test suite won't notice, and exits non-zero on a failure, so it can run in a deploy script.

| Check | Fails or warns when |
|---|---|
| `APP_KEY` | Fails when it is empty: tokens are encrypted with it. |
| Honeypot name | Warns when it contains a word autofill recognises (`email`, `name`, `phone`, `fax`, `address`, `company`...). |
| Cache stores | Fails outside `local` and `testing` when the rate limiter's store or `cache_store` uses the `array` or `null` driver. |
| Profiles | Fails when a profile can't be resolved, and warns when a weight is at or over its threshold. |
| Exemption model | Fails when the exemption is on and `exemption.model` isn't an Eloquent model. |
| Log table | Fails when `store.auto` is on and the table doesn't exist. |
| `pcre.jit` | Warns when it is off for the CLI. Check the web server's PHP too. |

Trusted proxies can't be checked from the command line.
See [Behind a proxy](rate-limits.md#behind-a-proxy).

`php artisan about` has a Form Shield section with the version and the main switches.

## A published config and later versions

A published config is a snapshot of the version it came from.
Its maps (`exemption`, `rate_limits`, `store` and the rest) are merged over the package's own one level deep, and `signals` two levels deep, so a signal or field added in a later version takes the package default until you set it.
Lists such as `rate_limits.allowlist`, and the `profiles` map, are used exactly as published.

The per-signal settings of 1.x still work in a published config: `weights`, `allowed_scripts`, `busy_network_after`, `email_dns_check`, `disposable_domains`, `disposable_domains_file` and `content`.
They map onto the `signals` block, and a value in the block wins over its 1.x key.
The 1.x keys are no longer in the package's own config.

To turn a signal off, set its `enabled` to `false` in its block, or give a profile its own block.

## Environment variables

```dotenv
FORM_SHIELD_DNS_CHECK=false          # in CI and local dev
FORM_SHIELD_IP_ALLOWLIST=10.0.0.0/8,203.0.113.4
FORM_SHIELD_STORE=true               # log every inspection to form_shield_submissions
FORM_SHIELD_DIGEST_TO=team@example.com
FORM_SHIELD_REVIEW_URL=https://example.com/admin/quarantine
```

## Artisan commands

| Command | What it does |
|---|---|
| `form-shield:install [--table=] [--log] [--migrate] [--force]` | Publishes the config and sets up verdict storage. |
| `form-shield:columns {table} [--migrate] [--no-index]` | Writes a migration adding the spam columns to an existing table. `--no-index` leaves out the `is_spam` index. |
| `form-shield:report [model] [--days=30] [--profile=default] [--without-global-scopes] [--json]` | Precision per signal against reviewed rows. With no model, it reports on the built-in log. `--json` prints it for scripts. |
| `form-shield:doctor` | Checks the setup; see [Checking the setup](#checking-the-setup). |
| `form-shield:digest [model] [--hours=24] [--to=*] [--without-global-scopes] [--dry-run]` | Mails a summary of recent quarantine; see [the quarantine digest](storing-and-reviewing.md#the-quarantine-digest). |

## Publishing other resources

```bash
php artisan vendor:publish --tag=form-shield-views    # the Blade component
php artisan vendor:publish --tag=form-shield-lang     # messages
php artisan vendor:publish --tag=form-shield-assets   # JS files to public/vendor/form-shield
php artisan vendor:publish --tag=form-shield-migrations  # the built-in log table
```
