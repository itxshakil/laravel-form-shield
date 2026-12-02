# Reputation

Form Shield keeps a local reputation of the identifiers your reviewers have labelled.
It needs no outside service: everything lives in your own `form_shield_reputation` table.
The `reputation` signal reads it on every inspection, in one local query.

## Learning from reviews

Only a person's label teaches it.
`markAsSpam()` adds a spam count, and `markAsHam()` a ham count, to every identifier the record holds.
What the detector decided on its own is never learned, so the reputation can't confirm its own guesses.

Labelling a record again with the same label changes nothing.
Changing your mind moves the count: marking a spam record as ham takes back what is left of its spam count and adds a ham count, so the record never counts both ways.

A failure to learn, such as a database error, is reported and never undoes the review.

## What is learned

| Kind | From |
|---|---|
| `ip` | The sender's address. |
| `network` | The sender's network (`rate_limits.network_prefix`, /24 or /64 by default). |
| `email` | Each email under `inputs.email`. |
| `email_domain` | The domain of each of those emails. |
| `url_host` | The host of each link in the message, without `www.`, up to 20 per message. |
| `fingerprint` | The campaign the record belongs to (`spam_campaign`), when the `campaign` signal found one. |

A record can only teach what it still holds:

- A row of the built-in log keeps `ip_hash`, `network_hash` and `email_hash`, and its payload holds the email and message.
  It teaches every kind.
  A payload that no longer decrypts, after `APP_KEY` was rotated without the old key in `APP_PREVIOUS_KEYS`, is reported and skipped: the hashes still teach `ip`, `network` and `email`.
- Your own model teaches the email and message columns named under `inputs`, and its `spam_campaign`.
  Your table rarely keeps the address, so it teaches `ip` and `network` only when it has an `ip` column, or when the log row was linked to it with `FormShield::record($request, $verdict, $record)`.

## Scoring and decay

A key's score is its spam count minus its ham count.
Counts halve every `reputation.half_life_days` (30), so an address that stops sending spam is forgiven, and a reused address that changed hands recovers.
A row whose spam and ham counts have both faded under 0.05 is deleted on about one label in a hundred, so the table needs no scheduled job.
Each row stores its counts as they were at its `updated_at`, and they are decayed on every read and write.

The signal fires when any key's score is at least `signals.reputation.options.min_score` (3).
For a message long enough to fingerprint, a labelled campaign counts when it is within `signals.campaign.options.max_distance` (14) bits of the message, so a reworded copy still matches.
The lookup reads at most `signals.reputation.options.max_scan` (1000) of the most recently labelled fingerprints.
The finding's evidence lists the kinds that fired, such as `['ip', 'network']`, never the keys.

```php
'signals' => [
    'reputation' => ['enabled' => true, 'weight' => 2, 'mode' => 'report', 'options' => ['min_score' => 3]],
],

'reputation' => [
    'half_life_days' => 30,
],
```

## Why it ships in report mode

Many people share a free-mail domain, a mobile carrier's network or a popular link host.
A few spam labels on one of those would count against everyone else who uses it.
Reviewers mostly look at quarantined submissions, so ham labels that would offset a shared key are rare.
The signal therefore records its findings without counting them, until you have watched its precision in `form-shield:report` and set `'mode' => 'enforce'`.
See [report-only mode](report-only.md).

## Privacy

Every key is a keyed hash made with `FORM_SHIELD_HASH_KEY` (see [configuration](configuration.md)), and campaign fingerprints are masked with a key derived from it.
No address, email, domain or message is stored in the table.
Because the key is kept apart from `APP_KEY`, rotating `APP_KEY` leaves the reputation intact.
Changing `FORM_SHIELD_HASH_KEY` starts it over.

## Setup

The table comes with `form-shield:install` and with the 2.0 upgrade migration.
Until it exists nothing is learned, the signal stays quiet, and `form-shield:doctor` warns.
An app installed before it can add it:

```bash
php artisan vendor:publish --tag=form-shield-reputation-migration
php artisan migrate
```
