# Agents

Some automated clients sign their requests, so a site can tell which agent sent them.
An AI assistant filling a form for its user, or a crawler run by a known operator, can do this with Web Bot Auth.
Form Shield can verify those signatures.
Verification is off by default, because it calls out to the agent's server.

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

`max_warmups_per_hour` caps how many key fetches are queued in an hour, across all agents.
Past the cap, no fetch is queued and the request is treated as unsigned.

The key directory is fetched in a queued job, never inside a request.
On a real queue, a worker must be running.
On the `sync` queue, the fetch runs after the response is sent.

## What counts as verified

A request is verified when one of its signatures passes every check below.
Anything else, including a malformed header, is treated as an unsigned request, never as an error.

- The signature's `tag` is `web-bot-auth`.
- It carries `created`, `expires` and `keyid`, and may carry `nonce`.
- If it names an `alg`, that is `ed25519`; no other algorithm is accepted.
- `created` is not in the future and `expires` has not passed, with 60 seconds of clock skew either way.
- `expires` is at most 24 hours after `created`.
- It covers `@authority` or `@target-uri`, so it is bound to your site.
- It covers the `Signature-Agent` member it names, as `"signature-agent";key="sig1"`.
- The agent's key directory publishes an Ed25519 key whose JWK thumbprint (RFC 7638) is the `keyid`.
- The signature verifies over the request as your app received it.

The agent's identity is the host of its `Signature-Agent` URL, such as `agent.example`, and the key that signed is its `keyid`.
Keys published at one URL only verify signatures that name that URL, even on the same host.

The older form of `Signature-Agent`, a bare quoted URL such as `"https://agent.example"`, is accepted too, covered as `"signature-agent"`.
A `Signature-Agent` member with parameters is ignored, as the draft requires.

The request is read as received.
Scheme and host follow your trusted proxies, as `$request->getHost()` does.
The path and query are used exactly as sent, and a URL fragment is never part of what is signed.
If your trusted proxies are wrong, `@authority` can be wrong too, and a signature for another site could verify here.

Supported components are `@method`, `@target-uri`, `@authority`, `@scheme`, `@request-target`, `@path`, `@query` and header fields.
A signature that covers anything else, such as `@query-param`, is treated as unsigned.

A valid signature proves that the holder of a key the agent publishes signed this request.
It can still be replayed until it expires, and it says nothing about whether the agent is welcome.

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
- No proxy is used, so nothing else resolves the host.
- Redirects are not followed.
- The fetch times out after 3 seconds.
- A response larger than 64 KB is cut off while it downloads, and refused.
- Only a 200 response with the type `application/http-message-signatures-directory+json` or `application/json` is read.
- A directory with more than 32 keys is refused.
