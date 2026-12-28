# Signals reference

## Hard signals

A hard signal decides the verdict on its own (`$verdict->reason` holds its name).

| Name | Fires when |
|---|---|
| `honeypot` | The honeypot field is filled with anything, an array included, and the shield script didn't run. With the script, it scores as the soft `honeypot_with_js` instead. |
| `no_token` | The timestamp token is missing, isn't a string, or doesn't verify against your app key, or was minted for another named profile (a `default` token is accepted on any policy and labelled `unbound_token`). |
| `agent_blocked` | A verified agent posted to a policy whose `agent_policy` is `block`. See [agents](agents.md). |
| `too_fast` | Less than `min_seconds` passed between rendering and submitting. |

Other findings you may see on a verdict, which are not signals you tune:

| Name | Meaning |
|---|---|
| `banned` | The sender is banned. Hard, and nothing else is inspected. See [bans](rate-limits.md#bans). |
| `known_sender` | The known-sender exemption applied. Weight 0. |
| `unbound_token` | A token minted for `default` passed on a named policy: the form doesn't name the policy it posts to. Weight 0; `form-shield:report` counts these per policy. |
| `signal_failed` | A signal threw. Weight 0, and the request went on. |
| `would_challenge`, `would_ban`, `would_rate_limit` | What a [report-only](report-only.md) rule would have done. Weight 0. |

A signal in `report` mode records its finding without letting it count, so you can watch a new one on real traffic before you enforce it.
A soft signal in `report` mode is stored in `spam_signals` as `would_<signal>` with the weight it would have added, so the report and `form-shield:tune` can measure it, and the score never includes it.

`expired` (older than `max_age_seconds`) is a verdict state, not a hard signal.
See [how it works](how-it-works.md#why-expired-isnt-spam).

## Soft signals

Each one adds its weight when it fires.
Default threshold: **4**.
The names are also cases of `Itxshakil\FormShield\Enums\BuiltInSignal`, except `honeypot_with_js` and `classifier`.

| Name | Default weight | Fires when | Innocent explanation |
|---|---|---|---|
| `honeypot_with_js` | 3 | The honeypot is filled, but the shield script ran. Not a case of `BuiltInSignal`, and a profile's `signals` list can't drop it. | Browser or password-manager autofill, which ignores `autocomplete="off"`. |
| `no_js` | 2 | The JS marker doesn't match the token: the shield script never ran, or the visitor never focused or typed. | Scripts blocked; strict privacy extensions. |
| `duplicate` | 3 | The same email + message pair (or the same 20+ character message with no email) was seen within `duplicate_window_seconds`. | Double submit after a slow response. |
| `disposable_email` | 2 | The email domain, or a parent domain, is on the disposable list. | Privacy-minded people. |
| `no_mx` | 2 | The email domain has neither an MX nor an A record. *Deferred.* | Typo in the domain. |
| `foreign_script` | 2 | Off by default. Under half the message's letters (10+ letters) are in `signals.foreign_script.options.scripts`. | A real customer writing in their own language. |
| `no_user_agent` | 2 | The request has no User-Agent header. | Rare: some API clients. |
| `url_in_name` | 3 | The name field contains `http(s)://` or `www.`. | Almost none. |
| `gibberish` | 2 | A word of 8+ ASCII letters in the name or message has a 6+ consonant cluster, or flips case 4+ times (`xKqLmPzRw`). | Some non-English names; product codes. |
| `unexpected_fields` | 2 | The submission has keys outside `allowed_fields`. Off unless that list is set. | Browser extensions that inject fields. |
| `excessive_links` | 2 | The message holds more than `signals.excessive_links.options.max_links` links. Off unless the signal is enabled. | Someone pasting their own pages. |
| `link_markup` | 3 | The message holds `<a href`, `[url` or `[link`. Off unless the signal is enabled. | Someone pasting HTML from their own site. |
| `busy_network` | 2 | The sender's network (`rate_limits.network_prefix`, /24 or /64 by default) made more than `signals.busy_network.options.after` (default 5) attempts on this profile today, hard-flagged ones included. See [rate limits](rate-limits.md#per-network). | An office, campus or mobile carrier behind one network; trusted proxies not configured, so every visitor shares one IP. |
| `blocked_phrase` | 3 | The message holds a phrase from `signals.blocked_phrase.options.phrases`, case-insensitive. Off unless the signal is enabled. | A phrase that is too general; keep the list to multi-word phrases. |
| `campaign` | 2 | At least `min_members` (3) messages to this profile within `window_seconds` (a day), this one included, are at most `max_distance` (14) bits apart by fingerprint: one template rewritten for each target. Needs the reputation table. See [campaigns](#campaigns). | A form that pre-fills its message, so different people send the same text. |
| `header_mismatch` | 1 | *Report mode.* The headers don't fit the browser the User-Agent claims: a Chrome or Edge (90+) form POST to an HTTPS or localhost origin without `Sec-Fetch-Site`/`Sec-Fetch-Mode` or without `Sec-CH-UA`, an `Origin` other than the request's own scheme, host and port (`Origin: null` included), or no `Accept-Language`. See [header and behaviour signals](#header-and-behaviour-signals). | Privacy extensions and hardened browsers that strip or spoof headers; old browsers; corporate proxies that strip headers; trusted proxies not configured, so an HTTPS site looks like HTTP; a form embedded on another site you own. |
| `behaviour` | 1 | *Report mode.* The shield script saw the form filled by pasting alone, with no keystroke, and submitted under `signals.behaviour.options.min_ms` (1500) after the first input. See [header and behaviour signals](#header-and-behaviour-signals). | A password manager or a clipboard tool that pastes a saved message; someone pasting a prepared text and pressing a submit button with the mouse. |
| `reputation` | 2 | *Report mode.* The sender's address, network, email, email domain, a link's host, or a labelled campaign within `campaign.options.max_distance` of the message has a local score of at least `signals.reputation.options.min_score` (3): spam labels minus ham labels, halved every 30 days. Learned from `markAsSpam()` and `markAsHam()`. Needs the reputation table. See [reputation](reputation.md). | A shared free-mail domain, carrier network or popular link host that a few spammers also used. |
| `edge_bot_score` | 2 | *Report mode, and off until you name the headers.* The edge says the sender is a bot: a Cloudflare bot score below `signals.edge_bot_score.options.max_score` (30), or Vercel BotID's verdict `bot`. Read only from requests through a trusted proxy; a verified bot never fires it and becomes an agent actor. See [edge signals](edge.md). | Trusted proxies set too wide, so a client can forge the headers; a score that is low for a legitimate API client or a privacy-focused browser. |
| `injection_like` | 0 | The message holds an instruction override ("ignore all previous instructions", in English, Spanish, French, German and Portuguese), a role marker (`system:` at the start of a line, `<|im_start|>`, `[INST]`, `<<SYS>>`, `### Instruction`), an invisible control character (zero-width space, word joiner, or a bidi embedding, override or isolate), or a base64 block of 200+ characters. The direction marks, the byte order mark, and the zero-width joiner and non-joiner are not flagged: right-to-left and pasted text, emoji and scripts such as Persian need them. A label, not a score. See [injection-like messages](#injection-like-messages). | Pasted system info (`System: macOS 14` on its own line); text pasted from a right-to-left editor that adds bidi embeddings. |
| `classifier` | 3 | *Experimental.* Off until you turn on the [AI classifier](classifier.md). The model gave a grey-zone message a spam probability of `classifier.spam_above` (0.8) or more. Runs only in the queued re-score. | A model that reads a blunt sales enquiry as spam; check its precision in report mode first. |

`no_js` never fires on a profile with `requires_token` off, because such a form has no script to run.

## Campaigns

`campaign` groups messages by a 64-bit fingerprint (SimHash) of their wording.
The message is lowercased, and every email address, link and number in it is replaced by a placeholder, since those are what a campaign changes from one target to the next.
Each run of three words then votes on the 64 bits, so two messages that share most of their wording land within `max_distance` of each other, while two unrelated messages land about 32 bits apart.
Messages under about ten words are left out, because short messages from strangers are alike by chance.

Each fingerprint is stored in the `form_shield_reputation` table, XORed with a mask derived from `FORM_SHIELD_HASH_KEY`.
The message itself is never stored.
Each fingerprint row also keeps a keyed hash of its sender (the email, or else the address).
The members are the distinct senders among the matches, so one sender counts once, however often they send the message or edit it: sending the same message again is what `duplicate` is for.
Fingerprints older than `window_seconds` are pruned on about one write in a hundred, so the table needs no scheduled job.
A lookup reads at most `max_scan` (1000) of the window's newest fingerprints for the policy, so its cost stays bounded under a flood.
On a form busier than that within `window_seconds`, a campaign spread thinner than the newest `max_scan` messages is missed; raise it, or shorten the window.

When it fires, the finding's evidence holds the campaign id and the number of members, and the verdict's `campaign` holds the id: the stored fingerprint of the earliest message it matched.
Store the verdict and it lands in `spam_campaign`, so a reviewer can find the rest of the campaign.
Messages that match the same earliest message share its id; a campaign that drifts far from its first message can carry more than one.
The id is the earliest match within the window at the time of each message, so it is not stable: once that message leaves the window, later members take the next earliest as their id.
Distance is not transitive either, so two members of one campaign can carry different ids.
A `campaign` finding in report mode leaves the verdict's `campaign` null.

The table comes with `form-shield:install`, and with the 2.0 upgrade migration.
Until it exists the signal stays quiet, and `form-shield:doctor` warns.
An app installed before it can add it:

```bash
php artisan vendor:publish --tag=form-shield-reputation-migration
php artisan migrate
```

## Header and behaviour signals

`header_mismatch` and `behaviour` ship in report mode.
Their findings are recorded and show in the report, but they add nothing to the score and never change the action.
Each one has innocent explanations, so watch how often they fire on submissions you know are real before you turn them on with `'mode' => 'enforce'`.
See [report-only mode](report-only.md).

`header_mismatch` judges only the request headers.
Only Chrome and Edge are judged on `Sec-Fetch-*` and `Sec-CH-UA`, and only on a form POST to a secure origin, because those are the only requests they always send them on.
Firefox, Safari and the iOS browsers don't send client hints, so they are never judged on them.
JSON and API clients aren't judged on them either.
The finding's evidence lists the checks that failed: `no_fetch_metadata`, `no_client_hints`, `cross_site_origin` and `no_accept_language`.
A form you embed on another of your sites posts with that site's `Origin`: list it in `signals.header_mismatch.options.allowed_origins`, as `https://example.com`.
A submission built from an array, rather than from a request, carries no headers, so the signal stays silent on it.

`behaviour` reads a summary the shield script writes into a hidden field (`fields.behaviour`, `_fs_behaviour`) when the form is submitted: the milliseconds from the first input to the submit, the number of keystrokes, and whether the form was filled by pasting alone.
The script counts `keydown` events on the form's fields, leaving out lone modifier keys and the paste shortcut itself.
Only that summary leaves the page, never the keys.
The field is stripped like the other shield fields: it is never stored, and the finding's evidence holds only `paste_only` and `fast`, not the numbers.
Without a summary (no JavaScript, an old cached page, a form that renders its own fields) the signal stays silent: it never fires because something is missing.

## Injection-like messages

`injection_like` is for apps that pass submissions to a language model: a summariser, a triage bot, an auto-reply drafter.
It flags text shaped like prompt injection (OWASP LLM01), so your pipeline can keep that message away from the model or route it to a person.
It says nothing about spam: the weight is 0, so the flag never changes the action or the score, and a polite, legitimate sender can trip it.

```php
use Itxshakil\FormShield\Facades\FormShield;

$verdict = FormShield::inspect($submission);

if ($verdict->injectionLike()) {
    // Don't hand this text to the model.
}
```

The finding's evidence lists the names of the patterns that matched (`instruction_override`, `role_marker`, `control_characters`, `base64_block`), never the matched text.
Every key under `inputs.message` is checked.
`Verdict::injectionLike()` also works on a verdict rebuilt from a stored record, because the finding is kept in `spam_signals` at weight 0.
The weight of 0 also keeps it out of the report's precision table.

The patterns are heuristics.
A message can carry an injection that none of them match, so treat the model's own input handling as the real defence.
Set `signals.injection_like.enabled` to `false` to turn the label off.

## Deferred signals

`no_mx` makes a DNS query, and PHP's resolver has no timeout, so it is a deferred signal: it never runs before the response.
A domain that can receive mail is remembered for a day, and one that can't for an hour.
A lookup that fails, because the DNS server is down or slow, is neither scored nor remembered: it is reported, and `SignalFailed` fires.
If you bind your own `MxResolver`, throw an exception for that case instead of returning `false`.
A domain that isn't a valid hostname, including an internationalised one, is never looked up, and neither `no_mx` nor `disposable_email` fires on it.
Make your own slow signals deferred by implementing `DeferredSignal`.

When the verdict is still under the threshold, it carries the deferred signals as pending (`$verdict->hasDeferredPending()`).
It is also pending when the [AI classifier](classifier.md) is on and the score is in its grey zone.
Saving that verdict on a record queues a `RescoreSubmission` job: `store.auto`, `FormShield::record()`, `createWithVerdict()`, or `applyVerdict()` followed by `save()`.
The job runs the deferred signals on the stored record, then the classifier when it applies, saves the result, and fires `SubmissionRescored($record, $before, $after)`.
A re-score can move a clean record into quarantine, so run a queue worker.
It leaves a row a reviewer already decided alone, and it uses the policy the verdict was made for.
Each verdict is re-scored once: a redelivered job does nothing, and a new verdict applied to the same record later is re-scored on its own.

The job carries a `SubmissionSnapshot`: the input redacted as the log stores it (strings capped at 10000 characters), the keyed IP hash and the user agent.
The queued payload is encrypted, because the input has the email and the message in it.
Never the raw IP address, so a quarantine found by the re-score is not a strike toward a ban.

A verdict that is never saved on a record leaves its deferred signals unrun.
To run one before the response, as 1.x did, opt in per signal:

```php
'signals' => [
    'no_mx' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['inline' => true, 'reason' => 'Catch mistyped email domains before replying.']],
],
```

`form-shield:doctor` warns when `no_mx` is on, `store.auto` is off and `inline` is off, since it then runs only for the verdicts your app saves.

## Input aliases

The `inputs` lists let one profile serve forms with different field names.
Every listed key that a submission carries is checked, not just the first.
A bot can post a clean `message` beside the `comments` your app stores, or a scraped customer's `email` beside the `email_address` it saves, so checking only one key would let the decoy decide.

- The text checks (`excessive_links`, `link_markup`, `blocked_phrase`, `gibberish`, `url_in_name`, `duplicate`, `campaign`) read all the message or name keys together, so links split across keys still add up.
- `foreign_script` and `injection_like` check each message key on their own, so a long clean decoy can't dilute the ratio.
- `disposable_email` and `no_mx` fire if any of the email addresses would.
- The known-sender exemption applies only when every email key holds the same address.

List the keys your forms really store.
A key outside the lists isn't checked at all, so a decoy under a listed key still decides for the email your app saves under an unlisted one.

## The known-sender exemption

When `exemption.enabled` is true and the submitted email matches `exemption.column` on `exemption.model`, soft scoring is skipped.
Two different addresses under the `inputs.email` keys mean one is a decoy, and the exemption doesn't apply.
The verdict is clean and its signal map is `['known_sender' => 0]`.
The zero weight keeps it out of the report's precision table.

Each address gets `exemption.max_per_day` exemptions (3 by default) per profile per day.
Customer addresses are cheap to scrape, and without a limit one address would carry a bot past scoring indefinitely.
After the limit, that address's submissions are scored like anyone else's, so a real customer sending a fourth message still passes unless other signals fire.
Set it to `null` for no limit.
A custom exemption that doesn't use an email (for example, logged-in users) isn't limited.

By default the lookup runs through the model's global scopes.
If a tenant or soft-delete scope hides the row from the form's request, set `exemption.without_global_scopes` to `true` and the lookup runs with `withoutGlobalScopes()`.
It is `false` by default, which is the behaviour of v1.

Bind your own `Itxshakil\FormShield\Contracts\SenderExemption` to change the rule, for example to check a CRM, or to exempt logged-in users.

## Content rules

`Itxshakil\FormShield\Rules\NoSpamContent` is a validation rule, not a signal.
It fails visibly, so a real person can fix the message:

- more than `max_links` (option of `excessive_links`) links (links are counted, because real customers paste their own website),
- HTML `<a href>` or BBCode `[url]` markup,
- any phrase in `phrases` (option of `blocked_phrase`), case-insensitive.

```php
use Itxshakil\FormShield\Rules\NoSpamContent;

'message' => ['required', new NoSpamContent],
'message' => ['required', NoSpamContent::make()->maxLinks(0)->phrases(['buy now'])],
```

Grow the phrase list from what you actually receive, not from imagination.
Every entry is a chance to turn away a paying customer, so use multi-word phrases only.

## Content signals

A form that cannot show a validation error, such as a lead form posted from another site, cannot use the rule above.
Set `enabled` to `true` on `excessive_links`, `link_markup` and `blocked_phrase` (or `content.signals` in a 1.x config) and the same three checks run as soft signals instead: `excessive_links`, `link_markup` and `blocked_phrase`.
They are registered like any other soft signal, so a profile's `signals` block applies to them.
They are off by default, which is the behaviour of v1.

Their weights are 2, 3 and 3.
From 1.3, a config published before these signals existed picks up those weights from the package; see [A published config and later versions](configuration.md#a-published-config-and-later-versions).

The rule and the signals share one implementation (`Itxshakil\FormShield\Support\Content`), so they agree about what counts as a link, as markup or as a blocked phrase.
The rule reads the default profile's options, while the signals read the options of the profile they run under.
A profile override of `max_links` or `phrases` therefore affects the signals only.
Reading `content` from a profile merges it with the top-level values, so a profile can turn the signals on without repeating the phrase list.
