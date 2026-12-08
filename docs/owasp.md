# OWASP mapping

This page maps Form Shield to two OWASP references: the [Automated Threats to Web Applications](https://owasp.org/www-project-automated-threats-to-web-applications/) list (the OAT ids), and the anti-automation requirements of the [Application Security Verification Standard (ASVS) 5.0](https://github.com/OWASP/ASVS/tree/master/5.0).
It says which controls apply, not that a form using them is compliant with anything.

## Naming the threat a form faces

Tell each policy which automated threat its form faces:

```php
use Itxshakil\FormShield\Facades\FormShield;

FormShield::policy('contact')->threat('OAT-017');
FormShield::policy('register')->threat('OAT-019');
```

Or in config, on its profile:

```php
'profiles' => [
    'register' => ['threat' => 'OAT-019'],
],
```

Every verdict of that policy carries it as `$verdict->threat`.
`form-shield:report` adds a "By threat" table, and `--json` a `threats` key, and the digest counts quarantined rows per threat.
Both read the policy's threat when they run, so changing a policy's threat regroups its past rows too.
A table without a `spam_profile` column counts every row under the `default` policy.

`threat()` takes the ids in the table below and throws on any other.
A config profile with an unknown id gives its verdicts no threat, and `form-shield:doctor` warns.

## OAT classes per form type

| Form | Threat | What helps |
|---|---|---|
| Contact, enquiry, comment, feedback | `OAT-017` Spamming | The honeypot, the timing token, `no_js`, the content signals, `duplicate`, `campaign`, `reputation`, the quarantine and the review loop. |
| Sign-up, registration, newsletter | `OAT-019` Account Creation | The same, plus `disposable_email`, `no_mx`, per-IP and per-network caps, and bans. |
| Login | `OAT-008` Credential Stuffing, `OAT-007` Credential Cracking | Per-IP, per-network and per-form caps, and bans. Keep Laravel's own login throttling: Form Shield doesn't know which attempts failed. |
| Checkout, payment | `OAT-001` Carding, `OAT-010` Card Cracking | Caps and bans on the payment form, and a challenge band for the grey zone. Your payment provider's own fraud checks remain the main defence. |
| Coupon, voucher, gift card redemption | `OAT-002` Token Cracking | Per-IP, per-network and per-form caps, and bans. |
| Poll, vote, rating, review | `OAT-016` Skewing | The timing token, `duplicate`, caps per IP and network, and a challenge band. |
| Booking, reservation, cart hold | `OAT-021` Denial of Inventory | Per-form and per-IP caps, and a challenge band before the hold. |
| Limited stock, ticket drop | `OAT-005` Scalping | Caps, bans, and a challenge band. |
| Any form behind a challenge | `OAT-009` CAPTCHA Defeat | The proof-of-work challenge costs each attempt CPU time, and each challenge can be spent once. |
| Any form | `OAT-015` Denial of Service | `per_form_per_minute`, `global_per_ip_per_hour`, and bans, which answer without inspecting or storing anything. |

The "what helps" column lists the Form Shield controls that apply.
None of them stops a determined attacker on its own; measure them with `form-shield:report` and tune.

## ASVS 5.0 anti-automation

ASVS 5.0 keeps its anti-automation requirements in V2.4, under V2 Validation and Business Logic.

| Requirement | Level | Form Shield controls |
|---|---|---|
| 2.4.1: anti-automation controls protect against excessive calls to application functions that could lead to data exfiltration, garbage-data creation, quota exhaustion, rate-limit breaches, denial-of-service, or overuse of costly resources. | 2 | Per-IP, per-network, per-form and global caps ([rate limits](rate-limits.md)); escalating bans; `duplicate` and `campaign` against garbage data; the quarantine, which keeps flagged posts away from the costly work your app does after a submission. |
| 2.4.2: business logic flows require realistic human timing, preventing excessively rapid transaction submissions. | 3 | The signed timing token: `min_seconds` gives the hard `too_fast` finding, and `max_age_seconds` the `expired` verdict. The `behaviour` signal adds the time from first input to submit. |

Form Shield covers the forms you put it on.
Other endpoints, such as JSON APIs that skip the form, need their own limits for 2.4.1.
