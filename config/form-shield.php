<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Shield Field Names
    |--------------------------------------------------------------------------
    |
    | The four inputs <x-form-shield /> renders. A profile can rename any of
    | them for its own forms under `profiles.<name>.fields`.
    |
    | Give the honeypot a name that means nothing to browser autofill or
    | password managers: no email, name, phone, fax, address, company or
    | website. They ignore autocomplete="off" and fill fields whose name
    | looks familiar. Also avoid any name your forms really use, so a
    | developer can't later add a real field with the same name.
    |
    */

    'fields' => [
        'honeypot' => 'form_reference',
        'timestamp' => '_fs_started',
        'js' => '_fs_js',
        'behaviour' => '_fs_behaviour',
    ],

    /*
    | CSS class for the honeypot wrapper. When null, an inline style moves it
    | off-screen. Set a class here if your CSP forbids inline style attributes.
    */

    'honeypot_class' => null,

    /*
    |--------------------------------------------------------------------------
    | Timing Window
    |--------------------------------------------------------------------------
    |
    | A submission faster than min_seconds wasn't typed by a person. The upper
    | bound is generous because forms sit open in background tabs (and in
    | third-party iframes) for hours. A submission past it gets an "expired"
    | verdict, which you should answer with "please resubmit", not by
    | dropping it silently.
    |
    */

    'min_seconds' => 3,

    'max_age_seconds' => 43200,

    // Set false (usually on a profile) for a form your app cannot render, such
    // as one on a customer's own site. The token, expiry and too-fast checks
    // are skipped and `no_js` never fires. The honeypot still applies.
    'requires_token' => true,

    /*
    |--------------------------------------------------------------------------
    | Tokens
    |--------------------------------------------------------------------------
    |
    | Tokens are signed with a key derived from APP_KEY, and bound to the
    | profile they were minted for. APP_PREVIOUS_KEYS are still accepted:
    | when you rotate APP_KEY, keep the old key there for at least
    | max_age_seconds, or forms that are already open are quarantined.
    |
    | bind_session: also bind each token to the visitor's session id. Needs a
    | session on both the page and the submission. Logging in or out gives
    | the visitor a new session id, so a form rendered before that fails;
    | render it again (resetFormShield() in Livewire) after either.
    |
    | single_use: a token verifies once. A replayed post is flagged. A form
    | that stays on screen needs fresh fields after each submit
    | (resetFormShield() in Livewire).
    |
    | legacy_until: a Unix timestamp until which 1.x tokens, still sitting in
    | open forms after an upgrade, are accepted. Null refuses them. Set it at
    | deploy to the deploy time plus max_age_seconds.
    |
    */

    'tokens' => [
        'bind_session' => false,
        'single_use' => false,
        'legacy_until' => env('FORM_SHIELD_LEGACY_UNTIL'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Scoring
    |--------------------------------------------------------------------------
    |
    | Soft signals add up, and a submission is quarantined once the total
    | reaches the threshold. Keep every weight below the threshold so no single
    | signal can quarantine a visitor on its own, e.g. someone browsing with
    | JavaScript blocked.
    |
    | Run `php artisan form-shield:report` against human-reviewed rows before
    | changing these, and note the date when you do.
    |
    */

    'threshold' => 4,

    /*
    | Optional score bands. `challenge_above` is the score from which a
    | submission without a hard finding is challenged instead of delivered.
    | It must be lower than `quarantine_above`, which defaults to the
    | threshold. Both can be set per profile. Null means no challenge band.
    */

    'challenge_above' => null,

    /*
    | Report-only rules. List any of 'challenge', 'ban' and 'rate_limit' to
    | have each decision made and recorded as a `would_*` finding, without
    | applying it: no challenge, no ban, no rejected request. Run
    | `php artisan form-shield:report` to see how often each would have fired
    | and how precise it would have been, then take it out of the list. Can be
    | set per profile, or with a policy's `reportOnly()`.
    */

    'report_only' => [],

    /*
    |--------------------------------------------------------------------------
    | Signals
    |--------------------------------------------------------------------------
    |
    | One block per signal:
    |
    |   enabled  false stops it from running.
    |   weight   what it adds to the score when it fires.
    |   mode     'enforce', or 'report' to record its findings without letting
    |            them count. Try a new signal in report mode first.
    |   options  settings of that one signal.
    |
    | A profile can override any of this for one form, under its own `signals`
    | key. The 1.x keys (`weights`, `allowed_scripts`, `busy_network_after`,
    | `email_dns_check`, `disposable_domains`, `disposable_domains_file` and
    | `content`) still work in a published config.
    |
    */

    'signals' => [
        // A filled honeypot is hard (quarantined on its own) when the shield
        // script didn't run. When it did, autofill is the likelier cause, so
        // it scores this weight instead.
        'honeypot_with_js' => ['enabled' => true, 'weight' => 3, 'mode' => 'enforce', 'options' => []],

        'no_js' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []],

        // The same email+message pair within `duplicate_window_seconds`.
        'duplicate' => ['enabled' => true, 'weight' => 3, 'mode' => 'enforce', 'options' => []],

        'disposable_email' => [
            'enabled' => true,
            'weight' => 2,
            'mode' => 'enforce',
            'options' => [
                'domains' => [
                    '10minutemail.com',
                    'guerrillamail.com',
                    'mailinator.com',
                    'sharklasers.com',
                    'temp-mail.org',
                    'tempmail.com',
                    'throwawaymail.com',
                    'trashmail.com',
                    'yopmail.com',
                ],

                // Optional newline-separated list of extra disposable domains,
                // e.g. one you keep in sync with a community-maintained list.
                'file' => null,
            ],
        ],

        // Runs checkdnsrr() on the email domain. It's the only check that
        // touches the network, so it never runs before the response: it runs
        // in a queued re-score once the verdict is saved on a record, and only
        // while the verdict is still open. Without a record it doesn't run,
        // unless 'options' => ['inline' => true] runs it during inspection,
        // as in 1.x. Turn it off in CI. With `inline` on, say why in
        // `options.reason`: form-shield:doctor warns until you do.
        'no_mx' => ['enabled' => Itxshakil\FormShield\Support\Value::envBool('FORM_SHIELD_DNS_CHECK', true), 'weight' => 2, 'mode' => 'enforce', 'options' => ['reason' => null]],

        // Off until you name the scripts your visitors write in: a message
        // whose letters are mostly in other scripts then fires. Use PCRE script
        // names (Latin, Cyrillic, Arabic, Han, Devanagari...) and set `enabled`
        // to true. A published 1.x `allowed_scripts` still turns it on.
        'foreign_script' => ['enabled' => false, 'weight' => 2, 'mode' => 'enforce', 'options' => ['scripts' => []]],

        'no_user_agent' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []],
        'url_in_name' => ['enabled' => true, 'weight' => 3, 'mode' => 'enforce', 'options' => []],
        'gibberish' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []],
        'unexpected_fields' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []],

        // The three content signals are off by default: the NoSpamContent
        // validation rule rejects with a visible error instead. For a form
        // that cannot show an error, enable them and they score like any
        // other soft signal. Their options also feed the rule.
        'excessive_links' => ['enabled' => false, 'weight' => 2, 'mode' => 'enforce', 'options' => ['max_links' => 2]],
        'link_markup' => ['enabled' => false, 'weight' => 3, 'mode' => 'enforce', 'options' => []],
        'blocked_phrase' => [
            'enabled' => false,
            'weight' => 3,
            'mode' => 'enforce',
            'options' => [
                // Multi-word phrases only: every entry is a chance to turn
                // away a paying customer.
                'phrases' => [
                    'quality backlinks',
                    'guest post opportunity',
                    'first page of google',
                    'rank your website',
                    'increase your traffic',
                ],
            ],
        ],

        // `busy_network` fires once the sender's network (see
        // rate_limits.network_prefix) has made more than `after` attempts on
        // the profile today, hard-flagged ones included.
        'busy_network' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['after' => 5]],

        // `campaign` fires once `min_members` messages to the profile within
        // `window_seconds`, this one included, are no more than `max_distance`
        // bits apart by their 64-bit fingerprints: one template rewritten for
        // each target. Messages under about ten words are left out. A lookup
        // reads at most `max_scan` of the window's newest fingerprints. Needs
        // the form_shield_reputation table, and stays quiet until it exists.
        'campaign' => [
            'enabled' => true,
            'weight' => 2,
            'mode' => 'enforce',
            'options' => ['min_members' => 3, 'window_seconds' => 86400, 'max_distance' => 14, 'max_scan' => 1000],
        ],

        // `injection_like` labels a message that reads like an attempt to
        // steer a language model: an instruction override, a role marker
        // (`system:`, `<|im_start|>`, `[INST]`), invisible control characters
        // or a long base64 block. It says nothing about spam, so its weight
        // is 0 and it never changes the action. Read it with
        // `$verdict->injectionLike()` before you pass the text to a model.
        'injection_like' => ['enabled' => true, 'weight' => 0, 'mode' => 'enforce', 'options' => []],

        // Both ship in report mode: their findings are recorded and shown in
        // the report, but add nothing to the score until you set `enforce`.
        //
        // `header_mismatch` fires when the headers don't fit the browser the
        // User-Agent claims: a Chrome or Edge form POST over HTTPS without
        // Sec-Fetch-* or Sec-CH-UA, a cross-site Origin (add the origins
        // you embed the form on to `allowed_origins`), or no Accept-Language.
        // Privacy extensions, old browsers and corporate proxies that strip
        // headers can trip it.
        'header_mismatch' => ['enabled' => true, 'weight' => 1, 'mode' => 'report', 'options' => ['allowed_origins' => []]],

        // `behaviour` fires when the form was filled by pasting alone, with
        // no keystroke, and submitted under `min_ms` after the first input.
        // The shield script sends only that summary; it stays silent without it.
        'behaviour' => ['enabled' => true, 'weight' => 1, 'mode' => 'report', 'options' => ['min_ms' => 1500]],

        // `reputation` fires when the sender's address, network, email, email
        // domain, a link's host or the campaign of the message has a local
        // score (spam labels minus ham labels, decayed) of at least
        // `min_score`. It learns from markAsSpam() and markAsHam() only. It
        // ships in report mode: free-mail domains, carrier networks and big
        // link hosts are shared, so check its precision in the report before
        // enforcing it. A labelled campaign is looked for among at most
        // `max_scan` of the most recently labelled fingerprints. Needs the
        // form_shield_reputation table.
        'reputation' => ['enabled' => true, 'weight' => 2, 'mode' => 'report', 'options' => ['min_score' => 3, 'max_scan' => 1000]],

        // `edge_bot_score` fires when the edge in front of the app says the
        // sender is a bot: a Cloudflare bot score below `max_score`, or
        // Vercel BotID's verdict `bot`. It reads the headers named in `edge`
        // below, and only from a request that came through a trusted proxy.
        // It never fires for a verified bot. See docs/edge.md.
        'edge_bot_score' => ['enabled' => true, 'weight' => 2, 'mode' => 'report', 'options' => ['max_score' => 30]],

        // `classifier` is the AI classifier's finding (see `classifier`
        // below). It is not a signal of its own: this block sets the weight a
        // spam answer adds, its mode, and turns it off for one profile.
        'classifier' => ['enabled' => true, 'weight' => 3, 'mode' => 'enforce', 'options' => []],
    ],

    /*
    | Edge adapters. The names of the request headers your CDN or app sets
    | from its own bot detection. Every name is null, which leaves its adapter
    | off. The headers are read only from a request that came through a
    | trusted proxy and carries `secret` in the `secret_header` header, which
    | your edge adds to every request. A trusted address alone is not enough:
    | cloud egress ranges are shared. Without a secret no edge header is
    | read, and `form-shield:doctor` warns. See docs/edge.md.
    */

    'edge' => [
        'secret_header' => 'X-Form-Shield-Edge-Secret',
        'secret' => env('FORM_SHIELD_EDGE_SECRET'),
        'cloudflare' => [
            'score_header' => null,
            'verified_bot_header' => null,
            'verified_bot_category_header' => null,
            'ja4_header' => null,
        ],
        'vercel' => [
            'bot_header' => null,
            'verified_bot_name_header' => null,
        ],
    ],

    /*
    | Web Bot Auth agents (experimental: the IETF draft is still changing,
    | so this block may change in a minor release). A signed agent (an AI assistant or crawler acting
    | for someone) sends RFC 9421 signature headers and names the origin that
    | publishes its keys. Verifying one fetches that origin's key directory,
    | in a queued job and never inside a request, so it is off by default.
    | `origins` limits the fetch to the listed agent origins; empty means any
    | public HTTPS origin, and `form-shield:doctor` warns. At most
    | `max_warmups_per_hour` fetches are queued an hour, across all agents.
    | Turning it on calls out to the agent's server: say why in `reason`, or
    | `form-shield:doctor` warns. See docs/agents.md.
    |
    | A signature counts only when it was made for one of this app's hosts:
    | `hosts`, else the trusted host patterns, else the host of `app.url`.
    | With none, every request is unsigned. A signature is accepted for
    | `max_signature_age` seconds after it was created.
    |
    | `descriptions` (experimental) serves GET /.well-known/form-shield/{policy}:
    | a JSON description of each form declared with a policy's describe() or a
    | profile's `description` block, cached for `max_age` seconds. A name
    | without a description is a 404. It makes no outbound call.
    */

    'agents' => [
        'enabled' => env('FORM_SHIELD_AGENTS', false),
        'origins' => [],
        'hosts' => [],
        'max_signature_age' => 300,
        'max_warmups_per_hour' => 60,
        'reason' => null,
        'descriptions' => [
            'enabled' => env('FORM_SHIELD_FORM_DESCRIPTIONS', false),
            'max_age' => 300,
            'middleware' => [],
        ],
    ],

    /*
    | The AI classifier (experimental: it may change in a minor release): a
    | second opinion from a language model on a message
    | whose score is within `grey_zone` under the quarantine threshold. It
    | runs only in the queued re-score, so only for a verdict saved on a
    | record, and never for a hard flag. Off by default: it sends the message
    | text to the model's provider, so say why in `reason`.
    |
    | Before sending, emails and phone numbers are replaced, links are cut to
    | their host (a path becomes [path]), and the sender's name (the
    | `inputs.name` values) is removed. This is best effort: it can miss other
    | personal details. Only the message inputs are sent: no IP, user agent
    | or header.
    |
    | An answer of `spam_above` or more adds the `classifier` finding. An
    | answer that says the message tries to steer a model adds `injection_like`.
    | Any error leaves the verdict as it was and logs a warning.
    |
    | `driver` is `openai_compatible` (any chat/completions endpoint: OpenAI or
    | a local model server) or `laravel_ai` (needs `composer require laravel/ai`).
    |
    | Spend is capped per calendar month at `monthly_cap_micros` (millionths
    | of your currency). A call costs its reported tokens at the `pricing`
    | rates, or `flat_micros_per_call` when the provider reports none or the
    | call times out. That flat price is reserved before each call and
    | settled after it. Once no further call fits under the cap, nothing is
    | classified until the next month.
    | See docs/classifier.md.
    */

    'classifier' => [
        'enabled' => env('FORM_SHIELD_CLASSIFIER', false),
        'driver' => env('FORM_SHIELD_CLASSIFIER_DRIVER', 'openai_compatible'),
        'reason' => null,
        'grey_zone' => 2,
        'spam_above' => 0.8,
        'timeout' => 15,
        'monthly_cap_micros' => 5_000_000,
        'pricing' => [
            'input_micros_per_million_tokens' => 150_000,
            'output_micros_per_million_tokens' => 600_000,
            'flat_micros_per_call' => 200,
        ],
        'openai_compatible' => [
            'url' => env('FORM_SHIELD_CLASSIFIER_URL', 'https://api.openai.com/v1'),
            'model' => env('FORM_SHIELD_CLASSIFIER_MODEL'),
            'key' => env('FORM_SHIELD_CLASSIFIER_KEY'),
        ],
        // Null uses the laravel/ai defaults (`ai.default` and its model).
        'laravel_ai' => [
            'provider' => env('FORM_SHIELD_CLASSIFIER_PROVIDER'),
            'model' => env('FORM_SHIELD_CLASSIFIER_MODEL'),
        ],
    ],

    /*
    | What a form does with a verified agent: one whose Web Bot Auth signature
    | verified, or a bot the edge verified. Verified proves key ownership, not
    | trust, so only known agents (listed in `allowed_agents`, or from an
    | `agents.origins` origin) are treated differently. 'score' (the default)
    | scores a known agent without the JavaScript and timing penalties, and
    | any other like anyone. 'allow' also waives the token and the header and
    | behaviour signals, for the listed identities only, such as
    | 'agent.example'; with an empty list it acts as 'score'. 'block'
    | quarantines every verified agent, with the same success-looking
    | response. Rate caps, bans and content signals always apply. Both can be
    | set per profile, or with a policy's allowAgents(), scoreAgents() and
    | blockAgents(). See docs/agents.md.
    */

    'agent_policy' => 'score',

    'allowed_agents' => [],

    /*
    | Local reputation. Each review label counts once per identifier, and the
    | counts halve every `half_life_days`, so an address that stops sending
    | spam is forgiven. The keys are hashed with FORM_SHIELD_HASH_KEY.
    */

    'reputation' => [
        'half_life_days' => 30,
    ],

    /*
    |--------------------------------------------------------------------------
    | Input Names
    |--------------------------------------------------------------------------
    |
    | Which request keys hold the email, name and free text, so one profile
    | can serve forms with different field names. Every key present is
    | checked, not only the first, because a bot can post a clean decoy key
    | beside the one your app stores. Two different emails turn off the
    | known-sender exemption. List the keys your forms really store.
    |
    */

    'inputs' => [
        'email' => ['email', 'email_address'],
        'name' => ['name', 'full_name', 'first_name'],
        'message' => ['message', 'body', 'comments', 'remarks', 'description'],
    ],

    /*
    | When a list is set, the `unexpected_fields` signal fires for any posted key
    | outside it (shield fields, _token and _method are always allowed). Bots
    | often post fields the form never had. Null turns the signal off.
    */

    'allowed_fields' => null,

    /*
    |--------------------------------------------------------------------------
    | Signal Tuning
    |--------------------------------------------------------------------------
    */

    // How long a repeated email+message pair counts as a duplicate.
    'duplicate_window_seconds' => 3600,

    // Cache store for duplicate tracking and MX results. Null = default store.
    'cache_store' => null,

    // Secret for the hashed identifiers in the submissions log (ip_hash,
    // network_hash, email_hash). Keep it apart from APP_KEY so rotating that
    // doesn't change every stored hash. `form-shield:install` generates one.
    // While unset, a key derived from APP_KEY is used and `form-shield:doctor` warns.
    'hash_key' => env('FORM_SHIELD_HASH_KEY'),

    /*
    |--------------------------------------------------------------------------
    | Known Sender Exemption
    |--------------------------------------------------------------------------
    |
    | A submission whose email matches an existing row here skips the soft
    | scoring. It still goes through the hard checks (honeypot, token,
    | timing), because customer email addresses are cheap to scrape.
    |
    */

    'exemption' => [
        'enabled' => true,
        'model' => 'App\\Models\\User',
        'column' => 'email',

        // Look the sender up with the model's global scopes removed, so a
        // tenant or soft-delete scope cannot hide an existing customer.
        'without_global_scopes' => false,

        // Exemptions per email address per profile per day. Customer addresses
        // are cheap to scrape; past this, the address is scored like any
        // other. Null for no limit.
        'max_per_day' => 3,
    ],

    /*
    |--------------------------------------------------------------------------
    | Rate Limits
    |--------------------------------------------------------------------------
    |
    | per_ip_per_day and per_network_per_day apply per profile.
    | global_per_ip_per_hour counts across every profile. per_form_per_minute
    | counts every submission to the profile, whoever sends it, to blunt a
    | flood spread over many addresses. A request over any
    | cap gets a `rate_limited` verdict. The middleware answers it with a 429
    | when reject_rate_limited is true. Allowlisted IPs and CIDR ranges skip
    | every cap.
    |
    | Attempts per network are counted even with no cap set, for the
    | `busy_network` signal: bots rotating through addresses in one /24 stay
    | under per-IP caps. Mind carrier NAT and offices before capping it.
    |
    */

    'rate_limits' => [
        'per_ip_per_day' => null,
        'global_per_ip_per_hour' => null,
        'per_network_per_day' => null,
        'per_form_per_minute' => null,
        'network_prefix' => ['ipv4' => 24, 'ipv6' => 64],
        'allowlist' => array_values(array_filter(array_map(
            trim(...),
            explode(',', (string) env('FORM_SHIELD_IP_ALLOWLIST', '')),
        ))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Bans
    |--------------------------------------------------------------------------
    |
    | Each quarantine is a strike against the sender's IP. `after` strikes
    | within `window_seconds` ban it: the sender gets your normal success
    | response, and nothing is inspected or stored. The first ban lasts
    | `base_seconds`, and each repeat within `memory_seconds` doubles it, up to
    | `max_seconds`. `after` null turns bans off; a policy's `banAfter()` sets
    | the rule for one form instead. Allowlisted IPs are never struck or banned.
    |
    | `network` also strikes and bans the sender's whole network
    | (`rate_limits.network_prefix`). Off by default: offices and mobile
    | carriers share a network, and one bot there would lock out real people.
    |
    */

    'bans' => [
        'after' => null,
        'window_seconds' => 3600,
        'network' => false,
        'base_seconds' => 3600,
        'max_seconds' => 604800,
        'memory_seconds' => 2592000,
    ],

    /*
    |--------------------------------------------------------------------------
    | Middleware Behaviour
    |--------------------------------------------------------------------------
    */

    'middleware' => [
        'reject_rate_limited' => true,
        'reject_expired' => false,
    ],

    /*
    |--------------------------------------------------------------------------
    | Events
    |--------------------------------------------------------------------------
    |
    | SubmissionInspected, SubmissionQuarantined and SubmissionReviewed.
    |
    */

    'events' => true,

    /*
    |--------------------------------------------------------------------------
    | Fields Endpoint
    |--------------------------------------------------------------------------
    |
    | A GET endpoint returning freshly minted shield fields as JSON, for SPAs,
    | Inertia pages and forms embedded on other origins. Off by default.
    |
    */

    'route' => [
        'enabled' => false,
        'uri' => 'form-shield/fields',
        'name' => 'form-shield.fields',
        'middleware' => ['throttle:60,1'],
    ],

    /*
    |--------------------------------------------------------------------------
    | Built-in Submissions Log
    |--------------------------------------------------------------------------
    |
    | For forms that don't store their posts anywhere (a contact form that only
    | sends an email, say). Publish the table with `php artisan form-shield:install`
    | or `vendor:publish --tag=form-shield-migrations`, then call
    | FormShield::record(), or set `auto` so every inspection is logged.
    |
    | Rate-limited and expired submissions are never logged.
    |
    */

    'store' => [
        'auto' => Itxshakil\FormShield\Support\Value::envBool('FORM_SHIELD_STORE', false),

        // Must extend Itxshakil\FormShield\Models\ShieldSubmission.
        'model' => Itxshakil\FormShield\Models\ShieldSubmission::class,

        // Also store the raw ip and email, beside their hashes. Off by default:
        // the log then holds keyed hashes only, enough to group by sender.
        'raw_identifiers' => false,

        // Encrypt the logged payload with your app key.
        'encrypt_payload' => true,

        // Input keys never written to the log (case-insensitive), at any
        // depth, so user[password] goes too. The shield fields, _token and
        // _method are always dropped.
        'redact' => [
            'password',
            'password_confirmation',
            'current_password',
            'card_number',
            'cvv',
            'cvc',
            'ssn',
        ],

        // Unreviewed rows older than this are pruned by `model:prune`.
        // Reviewed rows are kept: they're the report's ground truth. A policy
        // can keep its rows for another number of days with `retain_days`
        // in its profile, or `retainDays()` in code. See docs/privacy.md.
        'retention_days' => 90,
    ],

    /*
    |--------------------------------------------------------------------------
    | Quarantine Digest
    |--------------------------------------------------------------------------
    |
    | `php artisan form-shield:digest` mails a summary of what was quarantined.
    | A quarantined sender sees a normal success message, so a real person
    | caught by mistake never knows to try again; the digest is how someone
    | finds out. Schedule it, e.g. daily:
    |
    |     Schedule::command('form-shield:digest')->dailyAt('08:00');
    |
    */

    'digest' => [
        // Who gets it: a comma-separated list in the env, or a list here.
        'to' => array_values(array_filter(array_map(
            trim(...),
            explode(',', (string) env('FORM_SHIELD_DIGEST_TO', '')),
        ))),

        // Where people review quarantined submissions (your admin screen),
        // shown as the digest's button. Null leaves the button out.
        'review_url' => env('FORM_SHIELD_REVIEW_URL'),

        // Opt-in channels for `form-shield:digest --channel=slack` and
        // `--channel=webhook`. Each sends counts and reason names to the URL
        // you set, never message text or personal data. Say why in its
        // `reason`, or `form-shield:doctor` warns.
        'slack_webhook_url' => env('FORM_SHIELD_DIGEST_SLACK_WEBHOOK_URL'),
        'slack_reason' => null,

        // A webhook of your own. With a `webhook_secret` the body is signed:
        // `X-Form-Shield-Signature: sha256=<HMAC-SHA256 of "<timestamp>.<body>">`,
        // with the timestamp from `X-Form-Shield-Timestamp`.
        'webhook_url' => env('FORM_SHIELD_DIGEST_WEBHOOK_URL'),
        'webhook_secret' => env('FORM_SHIELD_DIGEST_WEBHOOK_SECRET'),
        'webhook_reason' => null,
    ],

    /*
    |--------------------------------------------------------------------------
    | Challenge
    |--------------------------------------------------------------------------
    |
    | `driver` picks the challenge: `pow` (self-hosted, no account), `turnstile`,
    | `hcaptcha` or `friendly_captcha`. A profile can override it with
    | `'challenge' => ['driver' => 'turnstile']`. A provider needs its
    | `site_key` and `secret` below (for Friendly Captcha, the API key is the
    | secret). Without them `form-shield:doctor` fails, and at runtime the
    | app falls back to `pow` with one logged warning. A hosted driver sends
    | the visitor's IP to its provider: say why in its `reason`, or
    | `form-shield:doctor` warns.
    |
    | The proof-of-work challenge is ALTCHA compatible.
    | The visitor's browser searches for a number between 0 and `max_number`.
    | A higher `max_number` costs a visitor more time; 100000 is about a second on a phone.
    | `expires_seconds` is how long an issued challenge stays solvable.
    | Each challenge can be spent once.
    |
    | A policy with a challenge band (`challenge_above`) parks a grey-zone
    | submission, encrypted in the cache for `park_seconds`, and answers with
    | a challenge. Once solved at POST form-shield/challenge/{id}, the parked
    | submission is replayed to its route, so nobody types anything twice.
    | With `enabled` off, the endpoint is not registered and respond()
    | returns null for a challenge verdict: your controller decides.
    |
    */

    'challenge' => [
        'enabled' => true,

        'driver' => env('FORM_SHIELD_CHALLENGE_DRIVER', 'pow'),

        'park_seconds' => 600,

        // The endpoint runs outside the `web` group on purpose: the replay
        // goes through your route's own middleware (session, CSRF) once.
        'middleware' => ['throttle:30,1'],

        'pow' => [
            'max_number' => 100000,
        ],

        'turnstile' => [
            'site_key' => env('FORM_SHIELD_TURNSTILE_SITE_KEY'),
            'secret' => env('FORM_SHIELD_TURNSTILE_SECRET'),
            'reason' => null,
        ],

        'hcaptcha' => [
            'site_key' => env('FORM_SHIELD_HCAPTCHA_SITE_KEY'),
            'secret' => env('FORM_SHIELD_HCAPTCHA_SECRET'),
            'reason' => null,
        ],

        'friendly_captcha' => [
            'site_key' => env('FORM_SHIELD_FRIENDLY_CAPTCHA_SITE_KEY'),
            'secret' => env('FORM_SHIELD_FRIENDLY_CAPTCHA_API_KEY'),
            'reason' => null,
        ],

        'expires_seconds' => 600,
    ],

    /*
    |--------------------------------------------------------------------------
    | Profiles
    |--------------------------------------------------------------------------
    |
    | Per-form overrides. Any top-level key above that shapes a verdict can be
    | overridden: threshold, challenge_above, quarantine_above, report_only, inputs (merged), min_seconds, max_age_seconds,
    | requires_token, allowed_fields, exemption (merged), rate_limits (merged)
    | and `signals`, a map of signal blocks that overrides only the fields you
    | list, e.g. ['no_js' => ['weight' => 1], 'no_mx' => ['enabled' => false]].
    |
    | Two keys exist only per profile: `retain_days`, how long the log keeps
    | this form's unreviewed rows, and `threat`, the OWASP automated threat
    | the form faces (e.g. 'OAT-017'), which the report and digest group by.
    | See docs/privacy.md and docs/owasp.md.
    |
    */

    'profiles' => [
        'default' => [],

        // 'newsletter' => [
        //     'threshold' => 3,
        //     'signals' => ['no_mx' => ['enabled' => false], 'no_js' => ['weight' => 1]],
        //     'rate_limits' => ['per_ip_per_day' => 5],
        // ],
    ],

];
