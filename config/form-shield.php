<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Shield Field Names
    |--------------------------------------------------------------------------
    |
    | The three inputs <x-form-shield /> renders.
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
    | profile they were minted for. APP_PREVIOUS_KEYS are still accepted, so
    | rotating APP_KEY does not turn forms that are already open into errors.
    |
    | bind_session: also bind each token to the visitor's session id. Needs a
    | session on both the page and the submission.
    |
    | single_use: a token verifies once. A replayed post is flagged.
    |
    | legacy_until: a Unix timestamp until which 1.x tokens, still sitting in
    | open forms after an upgrade, are accepted. Null refuses them.
    |
    */

    'tokens' => [
        'bind_session' => false,
        'single_use' => false,
        'legacy_until' => null,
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

    'weights' => [
        // A filled honeypot is hard (quarantined on its own) when the shield
        // script didn't run. When it did, autofill is the likelier cause, so
        // it scores this weight instead.
        'honeypot_with_js' => 3,
        'no_js' => 2,
        'duplicate' => 3,
        'disposable_email' => 2,
        'no_mx' => 2,
        'foreign_script' => 2,
        'no_user_agent' => 2,
        'url_in_name' => 3,
        'gibberish' => 2,
        'unexpected_fields' => 2,
        'excessive_links' => 2,
        'link_markup' => 3,
        'blocked_phrase' => 3,
        'busy_network' => 2,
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

    // Scripts real visitors write in. A message whose letters are mostly in
    // other scripts fires `foreign_script`. Use PCRE script names (Latin,
    // Cyrillic, Arabic, Han, Devanagari...). Null turns the signal off.
    'allowed_scripts' => ['Latin'],

    // How long a repeated email+message pair counts as a duplicate.
    'duplicate_window_seconds' => 3600,

    // `busy_network` fires once the sender's network (see
    // rate_limits.network_prefix) has made more than this many attempts on
    // the profile today, hard-flagged ones included.
    'busy_network_after' => 5,

    // Cache store for duplicate tracking and MX results. Null = default store.
    'cache_store' => null,

    // Runs checkdnsrr() on the email domain. It's the only check that touches
    // the network, so it runs last and only while the verdict is still open.
    'email_dns_check' => (bool) env('FORM_SHIELD_DNS_CHECK', true),

    'disposable_domains' => [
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

    // Optional newline-separated list of extra disposable domains, e.g. one
    // you keep in sync with a community-maintained list.
    'disposable_domains_file' => null,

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
    | Content Rules (NoSpamContent validation rule)
    |--------------------------------------------------------------------------
    |
    | Unlike the bot signals, these reject with a visible error, so a real
    | person can reword and resend. Use multi-word phrases only: every entry
    | is a chance to turn away a paying customer.
    |
    | For a form that cannot show an error, set `signals` to true. The same
    | checks then score as the soft signals `excessive_links`, `link_markup`
    | and `blocked_phrase`, weighted under `weights`.
    |
    */

    'content' => [
        'signals' => false,
        'max_links' => 2,
        'phrases' => [
            'quality backlinks',
            'guest post opportunity',
            'first page of google',
            'rank your website',
            'increase your traffic',
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Rate Limits
    |--------------------------------------------------------------------------
    |
    | per_ip_per_day and per_network_per_day apply per profile.
    | global_per_ip_per_hour counts across every profile. A request over any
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
        'network_prefix' => ['ipv4' => 24, 'ipv6' => 64],
        'allowlist' => array_values(array_filter(array_map(
            trim(...),
            explode(',', (string) env('FORM_SHIELD_IP_ALLOWLIST', '')),
        ))),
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
        'auto' => (bool) env('FORM_SHIELD_STORE', false),

        // Must extend Itxshakil\FormShield\Models\ShieldSubmission.
        'model' => Itxshakil\FormShield\Models\ShieldSubmission::class,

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
        // Reviewed rows are kept: they're the report's ground truth.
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
    ],

    /*
    |--------------------------------------------------------------------------
    | Profiles
    |--------------------------------------------------------------------------
    |
    | Per-form overrides. Any top-level key above that shapes a verdict can be
    | overridden: threshold, weights (merged), inputs (merged), min_seconds,
    | max_age_seconds, requires_token, allowed_fields, allowed_scripts,
    | busy_network_after, exemption (merged), content (merged), rate_limits
    | (merged) and `signals` (a list of the soft signals to run; omit to run
    | all of them).
    |
    */

    'profiles' => [
        'default' => [],

        // 'newsletter' => [
        //     'threshold' => 3,
        //     'signals' => ['no_js', 'disposable_email', 'no_mx'],
        //     'rate_limits' => ['per_ip_per_day' => 5],
        // ],
    ],

];
