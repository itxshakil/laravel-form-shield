# How it works

## The pipeline

Every inspection runs the same steps, in this order:

1. **Bans and rate caps.**
   Every sender is counted against the caps, banned or not, so a banned sender over a cap gets the same `429` as anyone.
   Under the caps, a banned sender gets the `ban` action and no signal runs.
   If the sender is over a cap, the verdict is `rate_limited` and nothing else runs.
   See [rate limits](rate-limits.md).
2. **Hard signals.**
   Each one decides the verdict on its own:
   - `honeypot`: the hidden field was filled and the shield script didn't run.
     When the script did run, browser or password-manager autofill is the likelier cause, so the fill scores as the soft signal `honeypot_with_js` in step 4 instead.
   - `no_token`: the signed start token is missing, forged, or minted for another named profile.
   - **expired**: the form was open longer than `max_age_seconds`.
     This isn't spam; see below.
   - `too_fast`: submitted less than `min_seconds` after the form rendered.
   - any [custom hard signals](custom-signals.md).
3. **Known-sender exemption.**
   If the email belongs to an existing user, soft scoring is skipped.
4. **Soft signals.**
   Each one that fires adds its weight to the score.
   Deferred signals (the MX lookup) never run before the response: while the score is still under the threshold, they run in a queued re-score once the verdict is saved on a record.
5. **Bands.**
   If the score reaches `threshold` (default 4), the verdict is `quarantine` with reason `score`.
   A policy with a challenge band answers a score below that, but at or above `challenge_above`, with a `challenge` instead.
   See [challenges](challenges.md).

Every step records its findings, so the verdict carries everything that fired, not only what decided it.

## Why the exemption comes after the hard signals

Customer email addresses are easy to scrape.
If the exemption ran first, any bot with one customer's address would skip every check at once.
A forged token, or a filled honeypot with no script, is unambiguous no matter whose email is attached.

## Why no single soft signal can quarantine

Every soft signal has innocent explanations.
Some people browse with JavaScript blocked.
Some send the same message twice.
Some write in another language.
Each default weight is below the threshold, so it takes at least two independent signals to quarantine someone.
Keep it that way when you tune.

## Why quarantine instead of reject

When a submission is flagged:

- the visitor sees the normal success page,
- you store the row anyway, with the verdict,
- you skip the side effects: emails, CRM pushes, Slack pings.

Three things follow:

1. **Bots learn nothing.**
   A rejection tells the bot author which check to work around.
   A success page doesn't.
2. **False positives are recoverable.**
   The message is sitting in your database.
   Mark it as ham and handle it.
3. **You get data.**
   Flagged and clean rows both carry their signal map, which is what the report needs to measure precision.

Content rules ([`NoSpamContent`](signals.md#content-rules)) are the exception.
Too many links or a blocked phrase is something a real person can fix, so those return a visible validation error.

## Challenges in the grey zone

This is the short version.
[Challenges](challenges.md) covers the drivers, the settings and testing.

A policy with a challenge band (`FormShield::policy('contact')->challengeAbove(3)->quarantineAbove(6)`) answers a submission that scores inside the band with a challenge instead of a quarantine.
The package parks the submission, encrypted in the cache for `challenge.park_seconds` (600 by default), and answers it:

- an HTML request gets a short "Checking your browser…" page that solves a proof-of-work challenge and posts it back,
- a JSON or Inertia request gets a `409` with `{"form_shield": {"challenge": {"driver", "parkedId", "payload", "url", "expiresAt"}}}`,
- a Livewire component dispatches the `form-shield:challenge` browser event, which the shield script handles.

Once the solution is posted to `POST form-shield/challenge/{parkedId}`, the parked submission is replayed to your route, once.
The replay counts as `human`, so nobody types anything twice.
Solving waives the challenge band and nothing else: a replay that scores in the quarantine band, or trips a hard signal, is still quarantined.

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
After the challenge, a visitor with an upload is asked to submit the form again, and the same input from their session skips the challenge band once.

## Why "expired" isn't spam

Forms sit open in background tabs for hours, and embedded booking forms can sit open for days.
A form past `max_age_seconds` is far more likely to be a real person than a bot, so it gets its own verdict action (`Action::Expired`).
Ask the visitor to resubmit; don't drop the message.

## What the token protects

The timestamp field holds a signed token, `v2.<issued_at>.<profile>.<nonce>.<mac>`, signed with a key derived from your app key.
It's signed rather than plain because a plain hidden timestamp is trivial to forge, and then the timing checks would protect nothing.
The token is bound to the profile it was minted for, so a token from a lenient named form can't be replayed against a strict one.
A form that names no profile mints for `default`, which any profile accepts; name the profile to bind it.
Keys in `APP_PREVIOUS_KEYS` still verify.
A token that no key verifies is quarantined as `no_token`, whether it was tampered with or signed with a key that is gone: the two can't be told apart without trusting the token.
So when you rotate `APP_KEY`, move the old key into `APP_PREVIOUS_KEYS` for at least `max_age_seconds`, or forms that are already open are quarantined; `form-shield:doctor` reminds you while the list is empty.

The JS marker field stays empty until the shield script writes `sha256("form-shield-marker:" + token)` into it on the visitor's first focus, input or click.
Arming on interaction, not on page load, means a headless client has to simulate a person to fill it.
The marker is cheap to forge for anyone who reads the script: it only proves that some script ran, which is why `no_js` is a soft signal and never quarantines on its own.

## Reading a verdict

| Property | Type | Meaning |
|---|---|---|
| `action` | `Enums\Action` | `Allow`, `Challenge`, `Quarantine`, `Ban`, `RateLimited` or `Expired` |
| `passes()` | `bool` | the action is `Allow`: process as usual |
| `actor` | `Actor` | `human` (the token and script check out), `agent:<name>` or `unknown`; cast it to a string to store it |
| `findings` | `list<Finding>` | everything that fired: `signal`, `weight`, `hard`, `mode` and `evidence` |
| `score` | `int` | the sum of the enforced soft weights |
| `confidence` | `float` | from 0 to 1, how sure the verdict is |
| `profile` | `string` | which policy judged it |
| `retryAfter` | `?int` | seconds, when rate limited |
| `campaign` | `?string` | the id of the [campaign](signals.md#campaigns) the message belongs to, when the `campaign` signal fired |
| `threat` | `?string` | reserved, null for now |

```php
use Itxshakil\FormShield\Enums\Action;

return match ($verdict->action) {
    Action::Allow, Action::Quarantine, Action::Ban, Action::Challenge => to_route('contact.thanks'),
    Action::Expired => back()->withInput()->withErrors(['message' => __('form-shield::messages.expired')]),
    Action::RateLimited => abort(429),
};
```

A finding in `report` mode is recorded but never counts toward the score or the action.
The `would_challenge`, `would_ban` and `would_rate_limit` findings record what a [report-only](report-only.md) rule would have done.

The 1.x accessors remain as deprecated shims: `status` (`VerdictStatus`), `isSpam`, `isExpired`, `isRateLimited`, `reason`, `signals`, `knownReason()` and `hasReason()`.
`reason` is a string because custom hard signals add their own names, and it is also what is stored in `spam_reason`.
`signals` holds the enforced soft findings as a name to weight map.

## Two facts per row

`HasSpamVerdict` keeps apart what the detector thought and what is currently true:

| Column | Meaning | Written by |
|---|---|---|
| `spam_reason`, `spam_score`, `spam_signals`, `spam_action`, `spam_actor`, `spam_profile` | the detector's verdict | the detector, once |
| `is_spam` | the effective verdict | the detector, then a reviewer |
| `spam_source`, `reviewed_at`, `reviewed_by` | who decided `is_spam` | a reviewer |

With a single boolean you couldn't tell a correct prediction from a corrected one, and the labels would be useless for tuning.
