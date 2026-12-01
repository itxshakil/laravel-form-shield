# How it works

## The pipeline

Every inspection runs the same steps, in this order:

1. **Rate caps.** If the sender's IP is over a cap, the verdict is `rate_limited` and nothing else runs. See [rate limits](rate-limits.md).
2. **Hard signals.** Each one decides the verdict on its own:
   - `honeypot`: the hidden field was filled and the shield script didn't run.
     When the script did run, browser or password-manager autofill is the likelier cause, so the fill scores as the soft signal `honeypot_with_js` in step 4 instead.
   - `no_token`: the signed start token is missing, forged, or minted for another profile.
   - **expired**: the form was open longer than `max_age_seconds`. This isn't spam; see below.
   - `too_fast`: submitted less than `min_seconds` after the form rendered.
   - any [custom hard signals](custom-signals.md).
3. **Known-sender exemption.** If the email belongs to an existing user, soft scoring is skipped.
4. **Soft signals.** Each one that fires adds its weight to the score. Deferred signals (the MX lookup) run last, and only while the score is still under the threshold.
5. **Threshold.** If the score reaches `threshold` (default 4), the verdict is spam with reason `score`.

## Why the exemption comes after the hard signals

Customer email addresses are easy to scrape. If the exemption ran first, any bot with one customer's address would skip every check at once. A forged token, or a filled honeypot with no script, is unambiguous no matter whose email is attached.

## Why no single soft signal can quarantine

Every soft signal has innocent explanations. Some people browse with JavaScript blocked. Some send the same message twice. Some write in another language. Each default weight is below the threshold, so it takes at least two independent signals to quarantine someone. Keep it that way when you tune.

## Why quarantine instead of reject

When a submission is flagged:

- the visitor sees the normal success page,
- you store the row anyway, with the verdict,
- you skip the side effects: emails, CRM pushes, Slack pings.

Three things follow:

1. **Bots learn nothing.** A rejection tells the bot author which check to work around. A success page doesn't.
2. **False positives are recoverable.** The message is sitting in your database. Mark it as ham and handle it.
3. **You get data.** Flagged and clean rows both carry their signal map, which is what the report needs to measure precision.

Content rules ([`NoSpamContent`](signals.md#content-rules)) are the exception. Too many links or a blocked phrase is something a real person can fix, so those return a visible validation error.

## Challenges in the grey zone

A policy with a challenge band (`FormShield::policy('contact')->challengeAbove(3)->quarantineAbove(6)`) answers a submission that scores inside the band with a challenge instead of a quarantine.
The package parks the submission, encrypted in the cache for `challenge.park_seconds` (600 by default), and answers it:

- an HTML request gets a short "Checking your browser…" page that solves a proof-of-work challenge and posts it back,
- a JSON or Inertia request gets a `409` with `{"form_shield": {"challenge": {"driver", "parkedId", "payload", "url", "expiresAt"}}}`,
- a Livewire component dispatches the `form-shield:challenge` browser event, which the shield script handles.

Once the solution is posted to `POST form-shield/challenge/{parkedId}`, the parked submission is replayed to your route, once.
The replay counts as `human` and is allowed unless a hard signal fires, so nobody types anything twice.

The middleware swaps in the challenge after your controller ran, because the verdict is only known once you ask for it.
So behind a policy with a challenge band, act only when `$verdict->passes()`, never on `! $verdict->isSpam`.
A controller that inspects without the middleware asks for the response itself, before any side effect:

```php
$verdict = FormShield::inspect($request, 'contact');

if ($response = FormShield::respond($verdict, $request)) {
    return $response; // a challenge, or a 429 when rate limited
}

if ($verdict->passes()) {
    // send the email, push to the CRM...
}
```

`respond()` returns null for allow, expired, quarantine and ban, so a bot that was caught still gets your normal success page.

Uploaded files can't be parked.
After the challenge, a visitor with an upload is asked to submit the form again, and that next submission from their session passes once.

## Why "expired" isn't spam

Forms sit open in background tabs for hours, and embedded booking forms can sit open for days. A form past `max_age_seconds` is far more likely to be a real person than a bot, so it gets its own verdict state (`$verdict->isExpired`). Ask the visitor to resubmit; don't drop the message.

## What the token protects

The timestamp field holds a signed token, `v2.<issued_at>.<profile>.<nonce>.<mac>`, signed with a key derived from your app key. It's signed rather than plain because a plain hidden timestamp is trivial to forge, and then the timing checks would protect nothing. The token is bound to the profile it was minted for, so a token from a lenient form can't be replayed against a strict one. Keys in `APP_PREVIOUS_KEYS` still verify; a token signed with a key that's gone reads as `expired`, so the visitor is asked to resubmit. The JS marker field stays empty until the shield script writes `sha256("form-shield-marker:" + token)` into it on the visitor's first focus, input or click. Arming on interaction, not on page load, means a headless client has to simulate a person to fill it.

## Reading a verdict

| Property | Type | Meaning |
|---|---|---|
| `status` | `Enums\VerdictStatus` | `Clean`, `Spam`, `Expired` or `RateLimited` |
| `isSpam`, `isExpired`, `isRateLimited` | `bool` | shortcuts for the status |
| `passes()` | `bool` | clean: process as usual |
| `reason` | `?string` | why it was decided: a `Enums\Reason` value (`honeypot`, `no_token`, `too_fast`, `score`, `expired`, `rate_limited`), or the name of a custom hard signal |
| `knownReason()` | `?Enums\Reason` | the built-in reason as an enum, or null |
| `hasReason(Reason::Honeypot)` | `bool` | compare without string literals |
| `score`, `signals` | `int`, `array<string, int>` | the soft signals that fired, and their total |
| `profile` | `string` | which profile judged it |
| `retryAfter` | `?int` | seconds, when rate limited |

`reason` stays a string because custom hard signals add their own names, and that's also what's stored in `spam_reason`.

## Two facts per row

`HasSpamVerdict` keeps apart what the detector thought and what is currently true:

| Column | Meaning | Written by |
|---|---|---|
| `spam_reason`, `spam_score`, `spam_signals` | the detector's verdict | the detector, once |
| `is_spam` | the effective verdict | the detector, then a reviewer |
| `spam_source`, `reviewed_at`, `reviewed_by` | who decided `is_spam` | a reviewer |

With a single boolean you couldn't tell a correct prediction from a corrected one, and the labels would be useless for tuning.
