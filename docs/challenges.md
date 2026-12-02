# Challenges

A challenge is the answer to a submission you are not sure about.
Instead of a quarantine, the visitor gets a short test, and once they pass it the original submission goes through.
Nobody types anything twice.

Challenges are opt-in.
Nothing is challenged until a policy sets a challenge band.

## Score bands

A policy has two bands on the score:

```php
use Itxshakil\FormShield\Facades\FormShield;

// In a service provider's boot()
FormShield::policy('contact')->challengeAbove(3)->quarantineAbove(6);
```

| Score | Action |
|---|---|
| under `challenge_above` | `Allow` |
| from `challenge_above` up to under `quarantine_above` | `Challenge` |
| from `quarantine_above` | `Quarantine` |

`quarantine_above` defaults to `threshold`, and `challenge_above` must be lower than it.
A band that is not lower is ignored, with one warning, and `form-shield:doctor` flags it.
A hard finding (honeypot, forged token, too fast) always quarantines, whatever the score, so a challenge is only ever for the grey zone.

Both can also be set in the config, at the top level or in a profile:

```php
'profiles' => [
    'contact' => ['challenge_above' => 3, 'quarantine_above' => 6],
],
```

To see how many visitors a band would challenge before you turn it on, use [report-only mode](report-only.md).

## What the visitor sees

The package parks the submission, encrypted in the cache for `challenge.park_seconds` (600 by default), and answers it with a challenge for that client:

- **A browser form** gets a short "Checking your browser" page that solves the challenge by itself and posts the answer.
  The browser then follows the response of your own route to the original submission, so the visitor lands on your normal thanks page, with your flash messages.
  Without JavaScript the page says why it needs it.
- **A JSON or Inertia request** gets a `409` with the challenge in the body.
  See [JSON, SPA and Inertia](json-and-spa.md#challenges).
- **A Livewire component** dispatches the `form-shield:challenge` browser event, which the shield script handles.
  See [Livewire](livewire.md#challenges).

A solved challenge is single use, and a parked submission is replayed once.
The replay counts as a `human` actor and goes through your route's own middleware (session and CSRF) like the original request.
A replay posted from another session carries the original form's CSRF token, so it fails with a `419`.
It keeps the visitor's address, so caps, bans and the stored IP hash see the visitor, not the proxy.
Behind a trusted proxy, the replay names only the address the live request resolved in `X-Forwarded-For`, and keeps the forwarded scheme, host, port and prefix; a client's own `X-Forwarded-For` entries never reach it.
Behind a proxy that sends the RFC 7239 `Forwarded` header, the replay's `Forwarded` names that same address, with the first `proto` and `host` the live header carried.
It is not counted against the rate caps a second time, and `duplicate` doesn't count it as a copy of its own first post.

Solving waives the challenge band and nothing else.
The replay is scored again, and only a `Challenge` action turns into `Allow`: a score in the quarantine band, or a hard signal, still quarantines it.
The endpoint marks the request it replays itself, in the same process, so no header or client state can claim a solved challenge.

## Write the controller for it

The middleware swaps the challenge in after your controller ran, because the verdict is only known once you ask for it.
So behind a policy with a challenge band, act only on `$verdict->passes()`:

```php
$verdict = $request->spamVerdict();

$inquiry = Inquiry::createWithVerdict($data, $verdict);

if ($verdict->passes()) {
    Mail::to($team)->queue(new NewInquiry($inquiry));   // not for a challenged or quarantined submission
}

return to_route('contact.thanks');
```

A controller that tests `! $verdict->isSpam` instead would send the email for a challenged submission, and again for its replay.

Without the middleware, ask for the response yourself, before any side effect:

```php
$verdict = FormShield::inspect($request, 'contact');

if ($response = FormShield::respond($verdict, $request)) {
    return $response;   // a challenge, or a 429 when rate limited
}

if ($verdict->passes()) {
    // send the email, push to the CRM...
}
```

`respond()` returns:

| Verdict | Response |
|---|---|
| `Challenge` | the challenge page, a `409` for JSON and Inertia, or `null` for Livewire, where the trait dispatches the event |
| `RateLimited` | a `429` with `Retry-After`, rendered by your exception handler |
| `Allow`, `Quarantine`, `Ban`, `Expired` | `null` |

A bot that was quarantined or banned therefore still gets your normal success response.
It is idempotent per request, so a submission is never parked twice.

## Drivers

`challenge.driver` picks the test, and a profile can override it:

```php
'challenge' => ['driver' => env('FORM_SHIELD_CHALLENGE_DRIVER', 'pow')],

'profiles' => [
    'signup' => ['challenge' => ['driver' => 'turnstile']],
],
```

| Driver | What it is | Needs |
|---|---|---|
| `pow` | A self-hosted proof of work, compatible with ALTCHA. The visitor's browser searches for a number, which costs it about a second. No account, no third party. | nothing |
| `turnstile` | Cloudflare Turnstile | `site_key` and `secret` |
| `hcaptcha` | hCaptcha | `site_key` and `secret` |
| `friendly_captcha` | Friendly Captcha | `site_key` and the API key as `secret` |

```dotenv
FORM_SHIELD_CHALLENGE_DRIVER=turnstile
FORM_SHIELD_TURNSTILE_SITE_KEY=...
FORM_SHIELD_TURNSTILE_SECRET=...
FORM_SHIELD_HCAPTCHA_SITE_KEY=...
FORM_SHIELD_HCAPTCHA_SECRET=...
FORM_SHIELD_FRIENDLY_CAPTCHA_SITE_KEY=...
FORM_SHIELD_FRIENDLY_CAPTCHA_API_KEY=...
```

A provider with no keys falls back to `pow` at runtime, with one logged warning, and `form-shield:doctor` fails for it.
Provider calls time out after 3 seconds, and a failed call counts as a wrong answer, so the submission stays parked.
An id with nothing parked under it is answered with a `410` before any provider is asked.
When Turnstile or hCaptcha report the hostname the widget was solved on, it must be the host the solution was posted to.
The Turnstile widget is rendered with the parked id as its `cData`, and siteverify must return that same `cdata`, so a token solved for one challenge can't be spent on another.
A page that renders the Turnstile widget itself passes `payload.cdata` as the widget's `cData`.
With Cloudflare's always-pass test secret (`1x0000000000000000000000000000000AA`), siteverify answers for the host `example.com` and returns no `cdata`, so neither check applies; never deploy with it.
While `app.env` is `production`, that secret is refused: every Turnstile solution fails, the challenge falls back to proof of work, and `form-shield:doctor` reports an error.
The Friendly Captcha script is pinned to one version with its integrity hash.

A provider's widget is rendered on the challenge page, which only a browser form gets.
A Livewire or JSON client cannot solve a provider challenge by itself: the shield script announces `form-shield:challenge-failed`, and your page has to render the provider's widget and post its token.
Use `pow` for those forms.

The proof-of-work difficulty is `challenge.pow.max_number` (100000 is about a second on a phone), and an issued challenge stays solvable for `challenge.expires_seconds`.

The npm module's `challenge.js` searches in a Web Worker built from a Blob URL, so the page stays responsive.
A Content Security Policy needs `worker-src blob:` for that.
Where the worker is refused or fails, the search runs on the page instead, a little slower to paint.

## Uploads

A file can't be parked.
After the challenge, a visitor with an upload is asked to submit the form again.
The solved pass is bound to the policy, the input that was scored (without the shield fields and the CSRF token) and the session, so the same form submitted again skips the challenge band once, and anything else is scored as usual.
A JSON client gets `{"form_shield": {"solved": true, "resubmit": true}}` and posts the same body again.

The input hash covers every posted field except the shield fields and `_token`.
A hidden field your form regenerates on each render, such as a nonce, a timestamp or a request id, makes the resubmitted input differ, so the visitor is challenged again.
Keep such values out of the form, or stable for the session, on forms with uploads or Livewire components behind a challenge band.

## Settings

```php
'challenge' => [
    'enabled' => true,
    'driver' => 'pow',
    'park_seconds' => 600,
    'middleware' => ['throttle:30,1'],
    'expires_seconds' => 600,
],
```

With `enabled` off, the endpoint is not registered and `respond()` returns `null` for a challenge verdict: your controller decides.

The endpoint is `POST form-shield/challenge/{parkedId}`, named `form-shield.challenge`.
It runs outside the `web` group on purpose.
The replay goes through your route's own `web` stack, and a second session and cookie layer on the endpoint would save the session twice and lose the flash message.
Do not put `StartSession` or `EncryptCookies` in your global middleware.

The parked submission and the solved passes live in the cache, so use a shared store (Redis or the database) when you run several servers.
A Livewire or upload pass is kept there, never in the page.
The parked copy is encrypted with your app key, drops uploaded files, and keeps only a short list of safe headers.

## Testing a challenge

```php
use Itxshakil\FormShield\Testing\InteractsWithFormShield;

public function test_a_grey_zone_submission_is_challenged_then_replayed(): void
{
    FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(5);

    // No marker scores `no_js` (2), which lands in the band.
    $fields = $this->formShieldFields(withJs: false, profile: 'contact');

    $challenge = $this->postJson('/contact', [...$data, ...$fields])
        ->assertStatus(409)
        ->json('form_shield.challenge');

    $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])])
        ->assertSuccessful();
}
```

`solveFormShieldChallenge()` solves a proof-of-work payload the way the shield script does.
