# Privacy

This page lists what Form Shield stores, how long it keeps it, and the two commands that export and erase what it holds about one person.
It describes the package's behaviour; what your privacy notice says is up to you.

## What is stored

Every inspection writes short-lived counters to your cache, and, once the reputation table exists, the `campaign` signal keeps a masked fingerprint of each message long enough to group it.
Rows about a submission itself are written only when your app stores a verdict, or turns on the built-in log.

| Where | What | How long |
|---|---|---|
| Your own table (`spamColumns()`) | The verdict: action, reason, score, signal names and weights, the policy name, the review label, and a campaign fingerprint. No address or message. | As long as your record. |
| `form_shield_submissions` (the built-in log) | The posted input minus the shield fields and the `store.redact` keys, encrypted with your app key; keyed hashes of the IP address, network and email; the user agent; the verdict columns. | Unreviewed rows: `store.retention_days`, or the policy's `retainDays()`. Reviewed rows: until you delete them. |
| `form_shield_reputation` | Spam and ham counts learned from review labels, under keyed hashes of an address, network, email, email domain or link host, or a masked message fingerprint; and the `campaign` signal's masked fingerprints per policy, each with its sender's keyed hash. Never a raw address or message. | Learned counts lose half their weight every `reputation.half_life_days` (30), and a row is deleted once both its counts have faded below 0.05. Campaign fingerprints are pruned once older than the signal's `window_seconds`. |
| Your cache | Rate-limit, ban, duplicate and exemption counters, keyed by keyed hashes. A parked submission during a challenge, encrypted. | A day or less for counters; bans up to `bans.memory_seconds`; a parked submission for `challenge.park_seconds`. |

The raw `ip` and `email` columns of the log stay empty unless `store.raw_identifiers` is on.
`php artisan form-shield:doctor` warns while it is on.

[Accessibility and privacy](accessibility-and-privacy.md) covers what the browser sends and the honeypot.

## Hashing

Every stored identifier is a keyed hash (HMAC-SHA256) under `FORM_SHIELD_HASH_KEY`.
Without the key, a stored hash can't be matched against a guessed address.
Emails are lowercased and trimmed before hashing, so `Jane@Example.com` and `jane@example.com` hash the same.

Keep the key apart from `APP_KEY`, so that rotating `APP_KEY` doesn't change every stored hash.
`php artisan form-shield:install` generates one.
While it is unset, a key derived from `APP_KEY` is used, and `form-shield:doctor` warns.
If you lose the key, the stored hashes can no longer be matched to anyone, including by the export and erase commands.

## Retention

Unreviewed rows of the built-in log are deleted by Laravel's `model:prune` once they are older than their policy keeps them.
Schedule it:

```php
use Illuminate\Support\Facades\Schedule;
use Itxshakil\FormShield\Models\ShieldSubmission;

Schedule::command('model:prune', ['--model' => [ShieldSubmission::class]])->daily();
```

The default is `store.retention_days` (90).
A policy can keep its rows for a different number of days:

```php
use Itxshakil\FormShield\Facades\FormShield;

FormShield::policy('newsletter')->retainDays(30);
```

Or in config, on its profile:

```php
'profiles' => [
    'newsletter' => ['retain_days' => 30],
],
```

A row whose policy is no longer declared is kept as long as the `default` policy says.
Reviewed rows are never pruned: they're the ground truth `form-shield:report` measures against.
Delete them yourself when you no longer need them, or erase them per person with the command below.

Your own tables are yours to prune.

## Export and erase

Both commands take an email address.
They hash it with `FORM_SHIELD_HASH_KEY`, so they find rows that keep only the hash.
Rows that still keep the raw address (`store.raw_identifiers`, or rows from 1.x) are matched on it too, in any case.

```bash
php artisan form-shield:privacy:export jane@example.com --output=jane.json
php artisan form-shield:privacy:erase jane@example.com
```

The export is JSON, printed or written to `--output`.
A file written with `--output` is readable by its owner only (mode 0600).
An existing file is never overwritten unless you pass `--force`.
It holds:

- `log`: every built-in log row for the address, with the payload decrypted;
- `models`: the spam columns of the matching rows in each `--model`;
- `reputation`: the reputation rows of kind `email` under the address's hash, and the `campaign` fingerprints it sent.

A payload that no longer decrypts (an `APP_KEY` rotated without the old key in `APP_PREVIOUS_KEYS`) is left out and marked `payload_unreadable`.
Held actions are left out: they are signed, serialised code.
They are stored as readable text, so an address or a message you capture in one is in the `spam_held` column until the row is reviewed.
Capture ids instead.

Erase asks for confirmation unless you pass `--force`, then prints how many rows it changed:

- built-in log rows for the address are deleted;
- reputation rows of kind `email` under the address's hash, and the `campaign` fingerprints it sent, are deleted;
- on each `--model`, the spam columns of the matching rows are reset, and held actions are dropped.

Reputation rows for the email's domain are kept, because every other sender at that domain shares them.
Cache counters keyed by the address are not cleared; they expire within a day.

### Your own models

Pass each model that stores submissions with `--model`, as often as you need:

```bash
php artisan form-shield:privacy:erase jane@example.com --model="App\Models\Inquiry" --model="App\Models\Signup"
```

A row matches when one of its email columns holds the address, or when a built-in log row for the address is linked to it with `FormShield::record($request, $verdict, $record)`.
The email columns are the `inputs.email` keys of your policies that the table has; name others with `--column`.

Erase never deletes your record.
It resets Form Shield's columns only: `is_spam` to false, `spam_score` to 0, `spam_source` to `detector`, and the reason, signals, review, action, actor, campaign and held actions to null.
`spam_profile` is kept, since it names the form, not the person.
Deleting or anonymising the rest of the record is your app's job, the same way as for any other data you hold.

## Outbound calls

Form Shield needs no third-party service, and makes no HTTP call to one unless you configure it.

One network lookup is on by default: the `no_mx` signal asks your DNS resolver for the MX records of the email's domain (not the address).
It runs in a queued job after the response, and only when the verdict is saved on a record (your model or the built-in log).
Turn it off with `FORM_SHIELD_DNS_CHECK=false`.

These send data off the server once you turn them on:

| Feature | Sends | Turned on by |
|---|---|---|
| `no_mx` inline | A DNS query for the email's domain, before the response | `signals.no_mx.options.inline` |
| Turnstile, hCaptcha or Friendly Captcha | The visitor's IP and challenge solution to the provider; the visitor loads the provider's script | `challenge.driver` |
| AI classifier (experimental) | The redacted text of a grey-zone message to the model provider, in a queued job. Redaction is best effort: it replaces emails, phone numbers, link paths and the sender's name, but can miss other personal details. See [AI classifier](classifier.md) | `classifier.enabled` |
| Web Bot Auth key directory (experimental) | A request to the key directory a signed agent names in `Signature-Agent`, in a queued job; it carries no visitor data. See [Agents](agents.md) | `agents.enabled` |
| Digest to Slack | Counts and reason names, never message text or personal data, to your Slack webhook | `digest.slack_webhook_url` |
| Digest webhook | The same counts and reason names to your own URL | `digest.webhook_url` |

Give each one you turn on a reason in config, next to its switch: `signals.no_mx.options.reason`, `challenge.<driver>.reason`, `classifier.reason`, `agents.reason`, `digest.slack_reason` or `digest.webhook_reason`.
`form-shield:doctor` warns about any that is on without one.
The reason is for you and your privacy notice; the package does nothing else with it.

## Legitimate interest

Under GDPR-style rules, keeping spam out of a form is commonly done under legitimate interest.
If that is your basis, mention the spam check in your privacy notice next to the form's own processing.
Ask whoever advises you on data protection if you are unsure; this page is not legal advice.
