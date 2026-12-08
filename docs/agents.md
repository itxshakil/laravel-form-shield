# Agents

Some automated clients sign their requests, so a site can tell which agent sent them.
An AI assistant filling a form for its user, or a crawler run by a known operator, can do this with Web Bot Auth.
Form Shield can verify those signatures.
Verification is off by default, because it calls out to the agent's server.

Agent support is experimental.
It follows `draft-ietf-webbotauth-httpsig-protocol-01`, an IETF draft that is still changing, so its config and behaviour may change in a minor release.

## What a signed request looks like

Web Bot Auth is HTTP Message Signatures (RFC 9421), profiled by the IETF draft `draft-ietf-webbotauth-httpsig-protocol`.
A signed request carries three headers:

```http
Signature-Agent: sig1="https://agent.example"
Signature-Input: sig1=("@authority" "signature-agent";key="sig1");created=1767225600;expires=1767225900;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";tag="web-bot-auth"
Signature: sig1=:...:
```

`Signature-Agent` names the HTTPS URL where the agent publishes its public keys.
`Signature-Input` lists what the signature covers and when it was made.
`Signature` is the Ed25519 signature itself.

## Turning it on

```php
// config/form-shield.php
'agents' => [
    'enabled' => true,
    'origins' => ['https://agent.example'],
    'hosts' => ['your-site.example', 'www.your-site.example'],
    'max_signature_age' => 300,
    'max_warmups_per_hour' => 60,
    'reason' => 'Recognise AI assistants that fill the contact form for their users.',
],
```

Or set `FORM_SHIELD_AGENTS=true` in `.env`.
`form-shield:doctor` warns until `reason` says why the site makes this outbound call, so your privacy notice can say so too.

List origins, such as `['https://agent.example']`, to fetch keys only from those agents.
A signature from any other origin is treated as unsigned.
Leave `origins` empty to verify any agent on a public HTTPS origin.
Then any signed request can make your server fetch from an origin it chooses, so `form-shield:doctor` warns.

`hosts` lists the host names your app answers for.
A signature counts only when it was made for one of them, so a signature an agent made while visiting another site can't be relayed to your forms.
When `hosts` is empty, the trusted host patterns of Laravel's `TrustHosts` middleware are used, and when there are none, the host of `app.url`.
With no host from any of them, every request is treated as unsigned, and `form-shield:doctor` reports an error.
`form-shield:doctor` warns when the host comes from an `app.url` of `localhost` or an IP address, which no agent visits.

`max_signature_age` is how many seconds after its `created` time a signature is still accepted, 300 by default.

`max_warmups_per_hour` caps how many key fetches are queued in an hour, across all agents.
Past the cap, no fetch is queued and the request is treated as unsigned.

The key directory is fetched in a queued job, never inside a request.
On a real queue, a worker must be running.
On the `sync` queue, the fetch runs after the response is sent.

## What counts as verified

A request is verified when one of its signatures passes every check below.
Only one key directory is consulted per request: the one named by the first well-formed signature.
A signature that names another directory is skipped, so one request can't queue many key fetches.
Anything else, including a malformed header, is treated as an unsigned request, never as an error.

- The signature's `tag` is `web-bot-auth`.
- It carries `created`, `expires` and `keyid`, and may carry `nonce`.
- If it names an `alg`, that is `ed25519`; no other algorithm is accepted.
- `created` is not in the future and `expires` has not passed, with 60 seconds of clock skew either way.
- `expires` is at most 24 hours after `created`.
- `created` is at most `agents.max_signature_age` seconds ago, 300 by default.
- It covers `@authority` or `@target-uri`.
- The request's host is one of your app's hosts (see `agents.hosts` above), so the signature was made for your site.
- It covers the `Signature-Agent` member it names, as `"signature-agent";key="sig1"`.
- The agent's key directory publishes an Ed25519 key whose JWK thumbprint (RFC 7638) is the `keyid`.
- The signature verifies over the request as your app received it.

The agent's identity names its key directory, and the key that signed is its `keyid`.
For a directory at the well-known path, the identity is the host alone, such as `agent.example`.
For a directory at any other path, the identity is the host and the path, such as `agent.example/keys.json`.
Anyone who can put a file on a host could publish a key set at some path there, so that key set does not speak for the host.
To allow such an agent, list its identity exactly, path included.
Keys published at one URL only verify signatures that name that URL, even on the same host.

The older form of `Signature-Agent`, a bare quoted URL such as `"https://agent.example"`, is accepted too, covered as `"signature-agent"`.
A `Signature-Agent` member with parameters is ignored, as the draft requires.

The request is read as received.
Scheme and host follow your trusted proxies, as `$request->getHost()` does.
The path and query are used exactly as sent, and a URL fragment is never part of what is signed.
Behind a proxy trusted for `X-Forwarded-Host`, including `trustProxies(at: '*')`, the client can name any host.
The host check above is what stops a signature made for another site from verifying here, so keep `agents.hosts` accurate.

Supported components are `@method`, `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path`, `@query` and header fields.
A signature that covers anything else, such as `@query-param`, is treated as unsigned.

A valid signature proves that the holder of a key the agent publishes signed this request.
It can still be replayed for up to `max_signature_age` seconds, and it says nothing about whether the agent is welcome.

## What a form does with a verified agent

A verified agent is one whose signature verified, or a bot your edge verified (see [edge signals](edge.md)).
Its verdict's actor is `agent:<identity>`, such as `agent:agent.example`, and the log stores it in `spam_actor`.
When a request carries both, the signature's identity wins, because it names the agent more precisely.

Verified proves key ownership, not trust.
Anyone with a domain can publish a key directory and sign requests with it, so a spammer can be a verified agent too.
Form Shield therefore treats only known agents differently:

- an agent whose identity is listed in the policy's `allowed_agents`;
- an agent whose key directory is the well-known one of an origin listed in `agents.origins`.

Any other verified agent is scored like anyone else, and only its identity is recorded as the actor.

Each form decides what to do with verified agents.
There are three policies:

| Policy | What it does |
|---|---|
| `score` | The default. A known agent is scored like anyone, except that `no_js` and `too_fast` are skipped: an agent runs no shield script and fills a form at machine speed. It still needs a valid token. An unknown agent is scored like anyone, with nothing skipped. |
| `allow` | For the agents listed in `allowed_agents`: everything `score` skips, and the token check too, so an agent that never loaded the page can post. The `header_mismatch` and `behaviour` signals are skipped as well, since they judge a browser. Any other agent is scored. With an empty list, `allow` acts as `score`, and `form-shield:doctor` reports an error. |
| `block` | Every verified agent is quarantined with an `agent_blocked` finding. The agent gets your normal success response, as any quarantine does. |

Rate caps, bans, the honeypot and the content signals (`gibberish`, `excessive_links`, `campaign`, `injection_like`, `reputation` and the rest) always apply.
An allowed agent that posts spam is still quarantined on its score.
A block is that form's choice, so it is not a strike toward a [ban](rate-limits.md#bans) that would reach your other forms.

Set the policy in code:

```php
use Itxshakil\FormShield\Facades\FormShield;

// In a service provider's boot()
FormShield::policy('contact')->allowAgents(['agent.example', 'agent.example/keys.json']);
FormShield::policy('signup')->blockAgents();
FormShield::policy('newsletter')->scoreAgents();
```

`allowAgents()` allows only the agents named in its list, by identity.
Any other verified agent is scored.
Called with no list, it allows no one, and the form acts as `score`.
The host part of an identity is compared without regard to case, and a path part byte for byte.
An edge-verified bot's identity is `cloudflare-verified:<category>` or `vercel-verified:<name>`, and it can be listed too.

Or in the config, at the top level for every form, or per profile:

```php
// config/form-shield.php
'agent_policy' => 'score',
'allowed_agents' => [],

'profiles' => [
    'quote' => ['agent_policy' => 'allow', 'allowed_agents' => ['agent.example']],
    'signup' => ['agent_policy' => 'block'],
],
```

An `agent_policy` that is not one of `allow`, `score` or `block` scores, and `form-shield:doctor` warns.
Under `score`, agents listed in `allowed_agents` are known, so they skip `no_js` and `too_fast`.

With `agents.enabled` off, no signature is verified, so only edge-verified bots are agents.

If verifying a signature throws, for example because the cache store is down, the request is treated as unsigned.
The verdict records a `signal_failed` finding for `agents`, and a `SignalFailed` event is dispatched.

A signature can be replayed for up to `agents.max_signature_age` seconds after it was created, 5 minutes by default.
Someone who captures one signed request can post again as that agent until then.
Rate caps and content signals still judge each post, so prefer `allow` only for agents you trust, and keep caps on.

## Agents you run yourself

You may run automation against your own forms, such as a nightly browser check or an agent built from a starter kit that fills your forms.
There are two ways to let it through.

Sign it with Web Bot Auth, and allow its identity on the forms it fills:

```php
use Itxshakil\FormShield\Facades\FormShield;

FormShield::policy('contact')->allowAgents(['checks.your-site.example']);
```

Publish the key directory at the well-known path of a host you control, turn on `agents.enabled`, and list that origin in `agents.origins`.
Only that agent skips the token and browser checks, and any other agent is still scored.

Or put the machine it runs on in the rate-limit allowlist:

```php
'rate_limits' => [
    'allowlist' => ['203.0.113.4'],
],
```

The allowlist only lifts the rate caps, and nothing else.
So use it for a check that drives a real browser: the browser runs the shield script and gets a token, so it scores like a person.
Have it wait at least `min_seconds` (3 by default) before it submits, or `too_fast` quarantines it.
An agent that posts without loading the page needs the signed route above.

## Describing a form for agents (experimental)

This feature is experimental.
The JSON format and the attributes may change in a minor release while the agent standards settle.

An agent can read what a form is for and which fields it takes, instead of guessing from the page.
You describe each form yourself, per policy.
Form Shield never reads your Blade forms to guess.

```php
use Itxshakil\FormShield\Facades\FormShield;

// In a service provider's boot()
FormShield::policy('contact')
    ->allowAgents(['agent.example'])
    ->describe('Send a message to the support team.', [
        'email' => ['type' => 'email', 'required' => true, 'max_length' => 255, 'description' => 'Where we reply.'],
        'name' => 'string',
        'message' => ['type' => 'string', 'required' => true, 'max_length' => 5000],
    ], action: 'contact.store');
```

A field is a type name, or an array with `type`, `required`, `max_length` and `description`.
The types are `string`, `email`, `url`, `integer`, `number` and `boolean`.
`required` is false unless you set it.
The action is a full URL, a path such as `/contact`, or a route name.
A path or a route name is made absolute with `app.url`, never with the host of the request that reads the description, so set `APP_URL` to your public URL.
The method is `POST` (the default) or `GET`.
An unknown type, an empty purpose, another method or a field name that is a whole number, such as `123`, throws an `InvalidArgumentException` when the policy is declared.
`form-shield:doctor` reports an error for a malformed description in config, and for an action that is neither a URL, a path starting with `/`, nor the name of a route.
A malformed description in config is never served: its route answers 404 and the Blade directives render nothing, with a warning logged once.

Or describe it in the config, under the profile of the same name:

```php
// config/form-shield.php
'profiles' => [
    'quote' => [
        'description' => [
            'purpose' => 'Ask for a quote.',
            'fields' => ['email' => ['type' => 'email', 'required' => true]],
            'action' => '/quote',
            'method' => 'POST',
        ],
    ],
],
```

A description set in code wins over the profile's.
A description belongs to one form only.
It is never inherited from the top level of the config, or from the `default` profile that an undeclared name falls back to.
A malformed profile `description` throws when it is first read.

### The JSON description

Turn on the route:

```php
// config/form-shield.php
'agents' => [
    // ...
    'descriptions' => [
        'enabled' => true,
        'max_age' => 300,
        'middleware' => [],
    ],
],
```

Or set `FORM_SHIELD_FORM_DESCRIPTIONS=true` in `.env`.
It is off by default, and it makes no outbound call.

`GET /.well-known/form-shield/contact` then returns:

```json
{
    "format": "form-shield-form-description",
    "version": "1-experimental",
    "policy": "contact",
    "description": "Send a message to the support team.",
    "action": "https://your-site.example/contact",
    "method": "POST",
    "fields": {
        "type": "object",
        "properties": {
            "email": {"type": "string", "format": "email", "maxLength": 255, "description": "Where we reply."},
            "name": {"type": "string"},
            "message": {"type": "string", "maxLength": 5000}
        },
        "required": ["email", "message"]
    },
    "agents": {
        "policy": "allow",
        "authentication": {
            "scheme": "web-bot-auth",
            "specification": "https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/",
            "tag": "web-bot-auth",
            "algorithm": "ed25519",
            "parameters": ["created", "expires", "keyid", "tag"],
            "covered_components": {"all_of": ["signature-agent"], "one_of": ["@authority", "@target-uri"]},
            "max_validity_seconds": 86400,
            "max_age_seconds": 300
        },
        "browser_token": "Signed agents may submit without a browser token when this form allows agents."
    }
}
```

`fields` is a JSON Schema object.
`agents.policy` is `allow` when the form allows listed agents, and `score` otherwise.
A `block` form is described as `score`, so a blocked agent is not told to try elsewhere.
Nothing in the description says which agents are listed, or whether any are, in `allowed_agents` or `agents.origins`.
`agents.authentication` says how to sign with Web Bot Auth, and `max_age_seconds` is `agents.max_signature_age`.
It is null while `agents.enabled` is off, because no signature is verified then.
`agents.browser_token` appears only on an `allow` form, and only while signatures are verified.

The response is `application/json`, and public for `max_age` seconds.
A name without a description returns the same 404 as a name that does not exist, so the route never reveals which policies you have.

The description never includes the shield field names, tokens, thresholds, weights, signals or the identities in `allowed_agents`.
A field you list under a shield field's name, `_token` or `_method` is left out.

An agent that posts directly, without loading the page, has no CSRF token either.
If the action route is in the `web` middleware group, Laravel answers that post with a 419.
To take such posts, exclude the route from CSRF protection, and keep the form at `allow` only for agents you trust.

### WebMCP attributes

WebMCP is a W3C Web Machine Learning Community Group draft, which Chrome offers as an origin trial from Chrome 149.
Its declarative API marks a `<form>` as a tool that an agent in the browser can fill.
That API is still an explainer, not part of the specification.

The `@formShieldTool` directive writes the `toolname` and `tooldescription` attributes from the policy's description:

```blade
<form method="POST" action="{{ route('contact.store') }}" @formShieldTool('contact')>
    @csrf
    <input type="email" name="email" @formShieldToolParam('contact', 'email')>
    <textarea name="message"></textarea>
    <x-form-shield profile="contact" />
    <button type="submit">Send</button>
</form>
```

That renders `toolname="contact" tooldescription="Send a message to the support team."` on the form.
`@formShieldToolParam` writes `toolparamdescription` from the field's `description`.
It writes nothing when the field has none, and the browser then uses the field's label.
`@formShieldTool('contact', autosubmit: true)` adds `toolautosubmit`, so the agent can submit without the user clicking the button.
Leave it off unless the form is safe to send unreviewed.
Both directives write nothing for a policy without a description, and they work whether or not the JSON route is on.

A WebMCP agent fills the form inside the user's browser, so the page, its token and the shield script are there as for any visitor.
The honeypot is a text input labelled to be left empty, and an agent that fills it anyway is quarantined like anyone.

## The key directory

An agent publishes its keys as a JSON Web Key Set.
When the `Signature-Agent` URL has a path, such as `https://agent.example/keys.json`, Form Shield fetches that URL.
When it is a bare origin, such as `https://agent.example` or `https://agent.example/`, Form Shield fetches `https://agent.example/.well-known/http-message-signatures-directory`.
The query and fragment are always dropped, so one key set has one URL.

The first signed request from an agent is treated as unsigned.
It queues one fetch of the agent's directory, and later requests verify from the cache.
Only one fetch per URL is queued at a time.

Fetched keys are fresh for an hour, in the cache store Form Shield uses.
After that they are served stale for up to a day, while one queued fetch refreshes them, so a known agent keeps verifying.
Keys more than a day stale are dropped, and the agent reads as unsigned until a fetch succeeds.
A failed fetch is cached for five minutes, and does not evict keys that are already cached.
A removed key can therefore keep verifying for up to 25 hours.

Only OKP keys on the Ed25519 curve are kept.
A key is indexed by its thumbprint, computed from the key itself.
A `kid` is never trusted: a key whose `kid` is not its thumbprint is dropped.

The directory's own response signature is not checked.

## Fetching safely

The request chooses the origin, so the fetch is locked down:

- HTTPS only, on port 443, with no user name or password in the URL.
- The host is resolved first, and every address it resolves to must be public.
  Private, loopback, link-local, CGNAT, multicast, documentation and reserved ranges are refused, for IPv4 and IPv6, including IPv4-mapped addresses.
- The connection is pinned to the address that was checked, so a second DNS answer can't point it somewhere else.
  The pin needs the PHP curl extension: without it nothing is fetched, every agent request is unsigned, and `form-shield:doctor` reports an error.
- No proxy is used, so nothing else resolves the host.
- Redirects are not followed.
- The fetch times out after 3 seconds.
- A response larger than 64 KB is cut off while it downloads, and refused.
- Only a 200 response with the type `application/http-message-signatures-directory+json` is read.
  `application/json` is accepted too, but only at the well-known path.
- A directory with more than 32 keys is refused.
