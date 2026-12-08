# Accessibility and privacy

## Accessibility

The honeypot is the one part of the shield a real person could stumble into, and quarantine looks exactly like success, so a person who fills it gets no feedback at all.
The component guards against that:

- the wrapper is `aria-hidden="true"`, so screen readers skip it,
- the input is `tabindex="-1"`, so keyboard users never land on it,
- it carries `autocomplete="off"` plus the password-manager opt-outs `data-1p-ignore`, `data-lpignore="true"`, `data-bwignore` and `data-form-type="other"`,
- it's moved off-screen rather than hidden with `display:none` (which bots know to skip).
  Its label says "Leave this field empty", in case something exposes it anyway.

Browsers and password managers often ignore `autocomplete="off"`.
Three more things keep autofill out of the honeypot:

- **Its name means nothing to autofill.**
  Don't name it after anything a browser fills (`email`, `name`, `phone`, `fax`, `address`, `company`, `website`).
  The default is `form_reference`.
- **The component goes last**, just before the submit button.
  Password managers treat the first text input in a form as the username, so a honeypot rendered before the email field gets the email.
- **A filled honeypot on a submission whose script ran isn't dropped.**
  Bots that fill honeypots almost never run the shield script.
  So when the script did run, the fill scores as the soft signal `honeypot_with_js` (weight 3), and it takes one more signal to quarantine.
  A known sender is exempt, as with any soft signal.

When you build your own markup (SPA forms), keep all of these properties.

No CAPTCHA means no puzzle, no audio challenge, and no time pressure for anyone.

## Privacy

What is stored and for how long, retention per policy, and the export and erase commands are in [Privacy](privacy.md).

- **No third parties by default.** Nothing is sent outside your app.
  There's no external script, cookie or fingerprinting.
  The exception is a challenge driver you choose: with Turnstile, hCaptcha or Friendly Captcha, a visitor in the grey zone loads that provider's script, and your server sends the provider the solution and the visitor's IP to verify it.
  The default `pow` driver sends nothing anywhere.
- **The behaviour summary** is worked out in the browser: the time from first input to submit, a keystroke count and whether the form was only pasted into.
  Keys and timings of single keystrokes never leave the page, and the summary is never stored.
- **The timing token** contains only a timestamp, the profile name and a random nonce, signed with a key derived from your app key.
- **The MX check** sends a DNS query for the email's domain (not the address) to your resolver.
  Turn it off with `FORM_SHIELD_DNS_CHECK=false` if that matters to you.
- **Rate limits** store a counter keyed by IP in your cache, expiring within a day.
- **Duplicate detection** stores a hash of email + message in your cache for `duplicate_window_seconds`, not the content itself.
- **Stored verdicts** hold signal names, weights and evidence, no extra personal data.
  The built-in log keeps keyed hashes of the IP address, network and email by default, not the raw values.
  Set `store.raw_identifiers` to keep them.
- **Bans** keep a counter keyed by a hash of the IP address in your cache, for as long as the ban and its memory last (30 days by default).
- **A parked submission** (a challenge in progress) is encrypted with your app key in the cache for `challenge.park_seconds`, and is deleted when it is replayed.
- **Events** carry a redacted snapshot of the input and a hash of the IP, never the raw address.

Under GDPR-style rules, spam filtering is generally covered by legitimate interest.
Mention it in your privacy notice next to the form's own processing.
This isn't legal advice.

## CSP

`@formShieldScripts` outputs an inline `<script>` that carries `Vite::cspNonce()` when one is set.
If your CSP forbids inline scripts outright, publish the assets (`--tag=form-shield-assets`) and load `public/vendor/form-shield/form-shield.js` as a file instead.

The honeypot wrapper uses an inline `style` attribute by default.
If your CSP blocks inline styles, set `honeypot_class` and define the class in your CSS:

```css
.form-shield-trap { position: absolute !important; left: -9999px !important; width: 1px; height: 1px; overflow: hidden; }
```
