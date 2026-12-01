# Rate limits

Caps are off by default. Turn them on in the config, or per profile:

```php
'rate_limits' => [
    'per_ip_per_day' => 10,           // per profile
    'global_per_ip_per_hour' => 30,   // across every profile
    'per_network_per_day' => 40,      // per profile, every address in one network together
    'network_prefix' => ['ipv4' => 24, 'ipv6' => 64],
    'allowlist' => ['10.0.0.0/8', '203.0.113.4', '2001:db8::/32'],
],
```

Or set `FORM_SHIELD_IP_ALLOWLIST=10.0.0.0/8,203.0.113.4`.

## Behaviour

- Every inspection counts as an attempt, clean or spam. A flood is a flood either way.
- A sender over a cap gets a `rate_limited` verdict (`$verdict->isRateLimited`, `$verdict->retryAfter` in seconds). It isn't spam, so storing it as spam would pollute the report.
- With the middleware, rate-limited requests get a `429` with `Retry-After`. Set `middleware.reject_rate_limited` to `false` to handle them yourself.
- Allowlisted IPs and CIDR ranges (IPv4 and IPv6) skip every cap and the network count. Everything else still applies to them.
- Counters use your default cache store through Laravel's `RateLimiter`. Use a shared store (Redis, database) when you run several servers.

- Windows are fixed, not sliding: each counter runs for a day (or an hour) from its first hit, then resets.

## Per network

Bot networks rotate through addresses in one network to stay under per-IP caps.
One seen in production posted a contact form about 80 times a day from six addresses in one IPv4 /24, and each address tripped `per_ip_per_day` only once.

So every attempt is also counted against the sender's network, per profile and per day, whether or not a cap is set:

- `network_prefix` sets the network size: /24 for IPv4 and /64 for IPv6 by default. An IPv4-mapped IPv6 address counts as IPv4.
- The [`busy_network`](signals.md#soft-signals) soft signal fires once a network passes `signals.busy_network.options.after` attempts (default 5). Hard-flagged attempts (honeypot, `too_fast`) count too, which is what makes a flood visible.
- `per_network_per_day` caps the network outright. It is off by default.
  Offices, campuses and mobile carriers (carrier-grade NAT) put many real people behind one network, so measure with the signal and the report before setting a cap.

## Behind a proxy

Caps and the network count key on `$request->ip()`. Behind a load balancer or Cloudflare, configure Laravel's [trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies), or every visitor shares the proxy's IP and one cap.

This matters even with every cap off, because `busy_network` is on by default.
With misconfigured proxies, every visitor counts against one network, so after five submissions a day each one carries `busy_network` (+2).
A visitor with scripts blocked would then be quarantined.
