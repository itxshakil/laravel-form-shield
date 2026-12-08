# Rate limits

Caps are off by default.
Turn them on in the config, or per profile:

```php
'rate_limits' => [
    'per_ip_per_day' => 10,           // per profile
    'global_per_ip_per_hour' => 30,   // across every profile
    'per_network_per_day' => 40,      // per profile, every address in one network together
    'per_form_per_minute' => 30,      // per profile, every sender together
    'network_prefix' => ['ipv4' => 24, 'ipv6' => 64],
    'allowlist' => ['10.0.0.0/8', '203.0.113.4', '2001:db8::/32'],
],
```

Or set `FORM_SHIELD_IP_ALLOWLIST=10.0.0.0/8,203.0.113.4`.

## Behaviour

- Every inspection counts as an attempt, clean or spam.
  A flood is a flood either way.
- A sender over a cap gets a `rate_limited` verdict (`$verdict->isRateLimited`, `$verdict->retryAfter` in seconds).
  It isn't spam, so storing it as spam would pollute the report.
- With the middleware, rate-limited requests get a `429` with `Retry-After`.
  Set `middleware.reject_rate_limited` to `false` to handle them yourself.
- A cap in [report-only mode](report-only.md) never answers `429`, behind the middleware or not: the verdict records a `would_rate_limit` finding instead.
- Allowlisted IPs and CIDR ranges (IPv4 and IPv6) skip every cap and the network count.
  Everything else still applies to them.
- Counters use `cache_store` when it is set, else your rate limiter's store, through Laravel's `RateLimiter`.
  Use a shared store (Redis, database) when you run several servers.
- Counter keys hold keyed hashes of the address and email (`FORM_SHIELD_HASH_KEY`), never the raw values.

- Windows are fixed, not sliding: each counter runs for a day (or an hour) from its first hit, then resets.

## Per network

Bot networks rotate through addresses in one network to stay under per-IP caps.
One seen in production posted a contact form about 80 times a day from six addresses in one IPv4 /24, and each address tripped `per_ip_per_day` only once.

So every attempt is also counted against the sender's network, per profile and per day, whether or not a cap is set:

- `network_prefix` sets the network size: /24 for IPv4 and /64 for IPv6 by default.
  An IPv4-mapped IPv6 address counts as IPv4.
- The [`busy_network`](signals.md#soft-signals) soft signal fires once a network passes `signals.busy_network.options.after` attempts (default 5).
  Hard-flagged attempts (honeypot, `too_fast`) count too, which is what makes a flood visible.
- `per_network_per_day` caps the network outright.
  It is off by default.
  Offices, campuses and mobile carriers (carrier-grade NAT) put many real people behind one network, so measure with the signal and the report before setting a cap.

## Per form

`per_form_per_minute` counts every submission to a profile, whoever sends it, in a fixed 60 second window.
It blunts a flood spread over so many addresses that no per-IP or per-network cap notices.
Set it above your busiest legitimate minute, because a request over it gets the same `rate_limited` verdict as any other cap.
Allowlisted addresses skip it, and senders with no IP address are counted.

## Bans

A cap turns a sender away for the rest of a window.
A ban is for a sender who keeps getting quarantined: each quarantine is a strike against the sender's IP, and enough strikes ban it.

```php
'bans' => [
    'after' => 3,                  // strikes that ban; null turns bans off
    'window_seconds' => 3600,      // strikes older than this are forgotten
    'network' => false,            // also strike and ban the whole network
    'base_seconds' => 3600,        // the first ban
    'max_seconds' => 604800,       // no ban is longer than this
    'memory_seconds' => 2592000,   // a repeat within this doubles the ban
],
```

Or set the rule for one form in code, which takes the place of `bans.after` and `bans.window_seconds` there:

```php
FormShield::policy('contact')->banAfter(quarantines: 3, windowSeconds: 3600);
```

A banned sender gets your normal success response.
No signal runs and nothing is stored, so a banned bot learns nothing and fills nothing.
It is still counted against the caps like anyone, so over a cap it gets the same `429` anyone would: a ban can't be told apart from no ban.
The verdict is `Action::Ban` with a hard `banned` finding, and `$verdict->passes()` is false.
The first ban lasts `base_seconds`, and each repeat within `memory_seconds` doubles it, up to `max_seconds`.

- Strikes are counted per sender across profiles, so quarantines on different forms add up toward one ban.
- Allowlisted addresses are never struck or banned.
- `network` also strikes and bans the sender's whole network (`network_prefix`).
  It is off by default, because offices and mobile carriers share a network, and one bot there would lock real people out.
- Strikes and bans are keyed by a keyed hash of the address, in your cache, so use a shared store when you run several servers.
- A quarantine found later, by the queued re-score, is no strike: the re-score never holds the address.

Try a ban in [report-only mode](report-only.md) first: it counts strikes and records a `would_ban` finding, and bans nobody.

## Behind a proxy

Caps and the network count key on `$request->ip()`.
Behind a load balancer or Cloudflare, configure Laravel's [trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies), or every visitor shares the proxy's IP and one cap.

This matters even with every cap off, because `busy_network` is on by default.
With misconfigured proxies, every visitor counts against one network, so after five submissions a day each one carries `busy_network` (+2).
A visitor with scripts blocked would then be quarantined.
