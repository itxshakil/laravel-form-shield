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
| `weights` | see file | Weight per soft signal. Keep each one below the threshold. |
| `inputs` | `email`, `name`, `message` lists | Which request keys hold the email, name and free text. Every key present is checked; see [Input aliases](signals.md#input-aliases). |
| `allowed_fields` | `null` | Enables the `unexpected_fields` signal. |
| `allowed_scripts` | `['Latin']` | Scripts your visitors write in. `null` turns off `foreign_script`. |
| `email_dns_check` | `env('FORM_SHIELD_DNS_CHECK', true)` | Turns the MX lookup on or off. Turn it off in CI. |
| `disposable_domains` / `disposable_domains_file` | small built-in list | Domains that fire `disposable_email`. |
| `exemption` | `App\Models\User`, `email`, 3 a day | The known-sender exemption, and how many times a day one address may use it. |
| `content` | 2 links, a few phrases | Settings for the `NoSpamContent` rule. |
| `busy_network_after` | `5` | Attempts per network per day after which `busy_network` fires. |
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
Its maps (`weights`, `exemption`, `content`, `rate_limits`, `store` and the rest) are merged over the package's own one level deep, so a key added in a later version, such as a new signal's weight, takes the package default until you set it.
Lists such as `disposable_domains`, `allowed_scripts` and `rate_limits.allowlist`, and the `profiles` map, are used exactly as published.

To turn a signal off, set its weight to `0` or leave it out of a profile's `signals` list.
Deleting its line from `weights` no longer works, because the package default fills it back in.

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
