# Protocol reference

This page specifies the wire formats Form Shield produces and checks, so that another implementation can interoperate with the PHP package.
It covers four formats: the signed form token, the proof-of-work challenge, the campaign fingerprint and the agent form description.
Each section describes the code as it behaves today, including its quirks, because a compatible implementation has to reproduce those too.

Every rule here is pinned by test vectors in `tests/Fixtures/vectors/`.
`tests/Unit/ProtocolVectorsTest.php` checks that the PHP code reproduces every vector, and `tests/js/protocol-vectors.test.js` checks the browser scripts against the same files.
A port should load the same files and pass the same cases.

## Conventions

- A string is a sequence of bytes.
  Text is encoded as UTF-8, and no Unicode normalisation is ever applied.
- "hex" means lowercase hexadecimal, two digits per byte.
- "base64" means the RFC 4648 section 4 alphabet (`+`, `/`) with `=` padding.
- "base64url" means the RFC 4648 section 5 alphabet (`-`, `_`) without padding.
- A decimal integer is written in ASCII digits, with no sign, no leading zeros and no separators.
- `SHA-256` is FIPS 180-4, and `HMAC-SHA256(key, message)` is RFC 2104 over it.
- `HKDF(ikm, length, info)` is RFC 5869 HKDF with SHA-256, an empty salt (which RFC 5869 defines as 32 zero bytes) and `info` as the ASCII bytes of a purpose string.
- `a || b` is byte concatenation.
- Unix times are whole seconds.

## Keys

All keys are derived from the Laravel application key, `APP_KEY`, and the list of retired keys, `APP_PREVIOUS_KEYS`.
Laravel's `config/app.php` reads `APP_PREVIOUS_KEYS` by splitting it on `,` and dropping empty entries.
Nothing is trimmed, so a space after a comma is part of the next key.

To read one configured key:

1. A value that starts with `base64:` is the rest of the value decoded as base64 (see [Lenient base64 decoding](#lenient-base64-decoding)).
   When that decoding fails, the key is empty.
2. Any other string value is used as its own UTF-8 bytes, without decoding.
3. A value that is not a string is empty.
4. An empty key is dropped.

The keys for a purpose are `HKDF(key, 32, purpose)` for `APP_KEY` first, then for each entry of `APP_PREVIOUS_KEYS` in order, skipping dropped keys.
New values are always made with the first key, and a value is accepted when any key in the list verifies it.

| Purpose string | Length | Used for |
|---|---|---|
| `form-shield-token` | 32 | the token MAC |
| `form-shield-challenge` | 32 | the challenge signature |
| `form-shield-hash` | 32 | the hash key, only while `FORM_SHIELD_HASH_KEY` is unset, and from `APP_KEY` alone |
| `form-shield-fingerprint` | 8 | the fingerprint mask, derived from the hash key rather than from `APP_KEY` |

The hash key is the UTF-8 bytes of `FORM_SHIELD_HASH_KEY` exactly as configured.
A `base64:` prefix there is not decoded: it is part of the key.

## Lenient base64 decoding

Both the token and the challenge decode base64 with PHP's `base64_decode($value, true)`.
That decoder is stricter than PHP's default, but it still accepts more than canonical base64:

1. The bytes TAB, LF, CR and SPACE (0x09, 0x0A, 0x0D, 0x20) are skipped wherever they appear.
2. Each `=` counts as padding, and an alphabet character after any `=` fails the decode.
3. Any other byte outside the base64 alphabet fails the decode.
4. Let `n` be the number of alphabet characters.
   The decode fails when `n mod 4` is 1.
5. If there is padding, the decode fails when there are more than two `=`, or when `n + padding` is not a multiple of 4.
6. Missing padding is accepted.
7. The unused low bits of the last character are ignored, so `YQ` and `YR` both decode to `a`.
8. The empty string decodes to the empty string.

The token decoder first maps `-` to `+` and `_` to `/`, so a token segment may use either alphabet, or both.
The challenge decoder does not map anything, so a base64url solution fails.

## 1. Token v2

The token is the hidden form field (`_fs_started` by default) that says when the form was rendered and which policy it was rendered for.
It is signed, not encrypted: nothing in it is secret.

### Layout

```
v2.<iat>.<profile>.<nonce>.<mac>
```

| Segment | Content | Encoding |
|---|---|---|
| 1 | the ASCII string `v2` | literal, not encoded |
| 2 | the issue time, as a decimal integer | base64url of the ASCII digits |
| 3 | the policy (profile) name | base64url of its UTF-8 bytes |
| 4 | the nonce, 16 random bytes | base64url |
| 5 | the MAC, 32 bytes | base64url |

The segments are joined with `.` (0x2E).
No segment can contain a `.`, since base64url has none.

### Minting

1. Take the first `form-shield-token` key.
   Minting fails when there is none.
2. Let `body` be `v2` `.` base64url(decimal `iat`) `.` base64url(profile) `.` base64url(16 random bytes).
3. If the token is bound to a session, let `input` be `body` `.` session id; otherwise `input` is `body`.
   The session id is appended as raw bytes, without encoding.
4. `mac` is `HMAC-SHA256(key, input)`, the 32 raw bytes.
5. The token is `body` `.` base64url(`mac`).

A token is bound to a session only when `tokens.bind_session` is on and the request has a session.
The session id never appears in the token: only the MAC depends on it.

All 16 nonce bytes are random.
Nothing in the nonce identifies the signing key, so a token signed with a retired key fails the same way as a tampered one.

### Verifying

Verification takes the token string as received, the expected policy name, and the session id (or none).
The steps run in this order, and the first failure is the result:

1. An empty token fails as `missing`.
2. A token that does not start with the 3 bytes `v2.` goes to [legacy tokens](#legacy-1x-tokens).
3. Split the token on `.`.
   Fewer or more than 5 segments, or a first segment other than `v2`, fails as `malformed`.
4. Decode segments 2 to 5 with the lenient decoder.
   Any decode failure fails as `malformed`.
5. The decoded issue time must be one or more ASCII digits, and nothing else.
   Leading zeros are accepted: `0001791028800` is the time 1791028800.
   A sign, a space or an empty value fails as `malformed`.
   Its value must fit a signed 64-bit integer: anything above 9223372036854775807 fails as `malformed`, whatever its leading zeros.
6. The decoded nonce must be exactly 16 bytes, or the token fails as `malformed`.
7. Rebuild `body` from the first four segments exactly as received, joined with `.`.
   Do not re-encode them.
   Append `.` and the session id when one is given, as in minting.
8. Compute the MAC with each `form-shield-token` key in turn, encode it as canonical unpadded base64url, and compare that with segment 5 as received, byte for byte, in constant time.
   Segment 5 must therefore be exactly 43 characters of the base64url alphabet whose last character has its two unused low bits zero, with no padding.
9. If no key matches, the token fails as `wrong_session` when a session id was given, and as `bad_signature` when none was.
   A tampered token checked against a session therefore reports `wrong_session`.
   A token bound to a session but checked without one reports `bad_signature`.
10. The decoded profile must equal the expected policy name byte for byte, or be exactly `default`; otherwise the token fails as `wrong_profile`.
    A token minted for `default` comes from a form that does not name its policy, and any policy accepts it.
    Between two other names the binding holds: a `newsletter` token fails on `contact`.
11. When `tokens.single_use` is on, the nonce is spent (see below).
    A nonce that was already spent fails as `spent`.
12. The token is valid.
    The result carries the issue time, the nonce identifier, which is base64url of the decoded nonce bytes, and the decoded profile.

Steps 7 and 8 compare the token as received, so a valid token has exactly one spelling.
Appending `=` to segment 5, writing it in the standard alphabet, or changing the unused low bits of its last character fails as `bad_signature` (or `wrong_session` when a session id was given).
Segments 2 to 4 need no such rule: they are part of the signed body as received, so any other spelling of them already fails the MAC.
[Legacy tokens](#legacy-1x-tokens) keep their own lenient decoding.

A token minted for `default` and accepted by another policy is unbound: its form did not name the policy it posts to.
The inspector records a weight-0 `unbound_token` finding for it, which never changes the score, and `form-shield:report` counts these per policy.
Every other check, timing and the JavaScript marker included, applies to it as to any token.

### Single use

With `tokens.single_use` on, the nonce identifier is stored in the cache with an atomic add, under the key `form-shield:nonce:<nonce identifier>`.
The key carries a `<prefix>:` in front when the app sets a cache prefix.
The key holds the nonce alone, so a `default` token accepted by several policies is spent once across all of them.
The entry lives for the policy's `max_age_seconds`.
For a token minted for `default` it lives for the longest `max_age_seconds` of any policy, as every policy accepts it.
The add failing means the nonce was spent.
A token that fails an earlier step never spends its nonce.

### Timing rules

Timing is checked after a token is valid, against the current time `now`.
Let `elapsed` be `now - iat`, which can be negative.

- The token is expired when `elapsed > max_age_seconds`.
  `max_age_seconds` defaults to 43200, and a token exactly that old is not expired.
- The submission is too fast when `elapsed < min_seconds`.
  `min_seconds` defaults to 3, so a token exactly 3 seconds old is not too fast.
- A token issued in the future has a negative `elapsed`, so it is too fast and never expired.
- A verified agent is never too fast.

An expired token ends the inspection with the `Expired` verdict, but only when nothing has been found before it.
A filled honeypot without the interaction marker, or a finding from agent signature checks, comes first, and then the expiry is ignored.
`FormShield::isExpired()` applies the expiry rule alone, without spending a single-use nonce.

### The interaction marker

The browser script writes a marker into the JS field (`_fs_js` by default) on the visitor's first focus, input or pointer press inside the form.

```
marker = hex(SHA-256("form-shield-marker:" || token))
```

`token` is the field's value exactly as rendered.
The result is 64 lowercase hex characters.
The server accepts the marker when it equals this value, compared in constant time.

`resources/js/client.js` (`markerFor`) and `resources/js/form-shield.js` each carry their own synchronous SHA-256, because `crypto.subtle` is asynchronous and missing on plain-HTTP origins.
Both encode the text with `unescape(encodeURIComponent(text))`, which throws on a lone UTF-16 surrogate.
A token is ASCII, so that never happens in practice.

### Legacy 1.x tokens

A token that does not start with `v2.` is a 1.x token.
It is accepted only while `tokens.legacy_until` is set and greater than `now`; otherwise it fails as `malformed`.

Inside the window, the token must decrypt with Laravel's `Encrypter::decryptString()`, which tries `APP_KEY` and then each of `APP_PREVIOUS_KEYS`.
That format is base64 of a JSON object with `iv`, `value`, `mac` and `tag`, encrypted with the configured cipher (AES-256-CBC by default).
The decrypted text must be one or more ASCII digits: the issue time.
Any failure is `malformed`.

A valid legacy token is marked as legacy, carries no nonce identifier, and checks no profile, session or single use.

Legacy tokens are out of scope for ports.
They exist only for the window after an upgrade from 1.x, and their format is Laravel's `Illuminate\Encryption\Encrypter` payload, not something this page specifies.
A port can treat every token that does not start with `v2.` as `malformed`.
For the marker, a 1.x page wrote the token itself into the JS field, so inside the window a marker equal to a non-`v2.` token is accepted too.

### Vectors

`tests/Fixtures/vectors/token-v2.json` uses the `APP_KEY` `base64:` + base64 of 32 bytes of `k`.

- `derived_keys` lists HKDF outputs for each purpose, including a key without the `base64:` prefix.
- `mint` gives each input (profile, session id, issue time and nonce) with the body, the MAC input, the MAC in hex, the token and its marker.
- `verify` gives a token, the keys, the time, the policy and the session, then the result of each successive verification.
  A case with `profiles` gives the policy of each successive verification instead.
  A result with `profile` also gives the decoded profile.
  The cases include a tampered MAC, a tampered issue time, a token for another named policy, a `default` token on a named policy, a `default` token spent once across policies, the wrong session, a retired key, a spent nonce and both sides of the legacy window.
  Malformed cases cover a non-digit or empty issue time, an issue time past the signed 64-bit limit, six segments, a nonce of 15 or 17 bytes and an empty profile.
- `timing` gives a `default` token at several ages, with whether it is expired and whether it is too fast.

## 2. Proof-of-work challenge

A policy with a challenge band answers a grey-zone submission with a proof-of-work challenge.
The format is compatible with ALTCHA v1: the client finds a number, and posts it back with the challenge it was given.

### Payload

The server parks the submission under a parked id, then sends the client this JSON object:

| Field | Type | Value |
|---|---|---|
| `algorithm` | string | always `SHA-256` |
| `challenge` | string | `hex(SHA-256(salt \|\| decimal(secret)))` |
| `salt` | string | see below |
| `signature` | string | `hex(HMAC-SHA256(key, challenge))` |
| `maxnumber` | integer | `challenge.pow.max_number`, default 100000, at least 1 |

The parked id is 40 random ASCII letters and digits.

### Salt layout

```
salt = hex(12 random bytes) "?expires=" decimal(expires_at) "&parked=" parked_id
```

- The random part is 24 lowercase hex characters.
- `expires_at` is `now + challenge.expires_seconds`, which defaults to 600 and is at least 1.
- The parked id is written as it is: it is 40 ASCII letters and digits, so it needs no encoding.
  Issuing for any other parked id fails.

The salt therefore matches this regular expression, anchored at both ends:

```
^[0-9a-f]{24}\?expires=([0-9]+)&parked=([A-Za-z0-9]{40})$
```

The secret is a uniform random integer in `[0, maxnumber]`, both ends included.
It is not sent.

### Signature key

`key` is the first `form-shield-challenge` key.
The signature covers only the `challenge` string, as its 64 hex characters.
The salt, the expiry and the parked id are bound to it only through the hash, since a different salt would need a different challenge.

### Solving

The client tries `n = 0, 1, 2, ...` up to `maxnumber` inclusive, and stops at the first `n` where `hex(SHA-256(salt || decimal(n)))` equals `challenge`.
`salt` is the string from the payload, as UTF-8.

### Solution

The client posts `solution` to `POST /form-shield/challenge/<parked id>`.
`solution` is base64 (standard alphabet, padded) of the UTF-8 JSON object:

```
{"algorithm":"SHA-256","challenge":"<challenge>","number":<n>,"salt":"<salt>","signature":"<signature>"}
```

The shipped scripts write the keys in exactly that order, with no whitespace, using `JSON.stringify`.
The server ignores the order and any other keys, such as ALTCHA's `took`.

### Verifying

The steps run in this order, and any failure rejects the solution:

1. Decode `solution` with the lenient base64 decoder, without mapping base64url characters.
2. Parse the bytes as JSON, and require an object (a JSON array fails at the next step).
   A duplicate key keeps its last value.
3. `algorithm` must be the string `SHA-256`, case-sensitive.
4. `challenge`, `salt` and `signature` must be strings.
5. `number` must be a JSON integer, at least 0.
   A float such as `42.0`, a numeric string or an integer beyond the signed 64-bit range fails.
   `-0` is the integer 0, so it passes for a secret number of 0.
6. `hex(SHA-256(salt || decimal(number)))` must equal `challenge`, compared in constant time.
   Comparison is byte for byte, so an uppercase `challenge` fails.
7. `hex(HMAC-SHA256(key, challenge))` must equal `signature` for one of the `form-shield-challenge` keys, also byte for byte.
8. `salt` must match the salt layout's regular expression exactly, with nothing before or after it.
   Nothing in it is decoded: a percent-encoded character, another parameter order, an extra parameter or uppercase hex fails.
9. `expires` is the first group of that match.
10. The second group must equal the parked id in the URL, byte for byte.
11. `remaining = expires - now` must be greater than 0.
    A solution is rejected in the second it expires.
12. Spend the salt (see below).
    A salt that was already spent is rejected.

`maxnumber` is not checked: any `number` that satisfies step 6 is accepted.

### Transport

A JSON or Inertia submission (one Laravel's `expectsJson()` accepts, such as `Accept: application/json`, or one with an `X-Inertia` header) that lands in the challenge band gets `409 Conflict`, with `Cache-Control: no-store`:

```json
{"form_shield": {"challenge": {"parkedId": "<parked id>", "payload": {...}, "url": "<absolute URL>", "driver": "pow", "expiresAt": 1791029400}}}
```

`payload` is the [payload](#payload) above for the `pow` driver, and the provider's own data for a captcha driver.
`url` is `POST /form-shield/challenge/<parked id>`, and `expiresAt` is the Unix time the challenge expires (`challenge.expires_seconds` after it was issued).

Any other submission gets `200` with an HTML page.
Its form posts to `url`, and carries the payload as JSON in a `data-form-shield-challenge` attribute (HTML-escaped).
The shield script solves it, writes the solution into the form's `solution` input and submits the form.
A Livewire submission gets neither: the component dispatches a browser event with the same data.

The solution is posted to `url` as the `solution` field of a form body, or as the `solution` key of a JSON body.
The request carries the same cookies and CSRF header as the original submission, since the replay runs the app route's own middleware.
The endpoint answers:

| Status | When | JSON body (when the request expects JSON) |
|---|---|---|
| `410` | Nothing is parked under the id: it expired, or was already taken | `{"form_shield": {"solved": false, "error": "expired"}}` |
| `422` | The solution is missing or fails to verify; the submission stays parked | `{"form_shield": {"solved": false, "error": "invalid"}}` |
| `200` | Solved, for a Livewire submission, which the component then re-runs | `{"form_shield": {"solved": true}}` |
| `200` | Solved, but the submission had files, which are never parked: submit it again | `{"form_shield": {"solved": true, "resubmit": true}}` |
| any | Solved: the parked submission is replayed through the app, and this is the app route's own response | the app's own body |

A request that does not expect JSON gets a short HTML page instead for the `410`, the `422` and the resubmit `200`; the Livewire `200` is always JSON.
The replay and the resubmission skip the challenge band once, for the same input only.

### Replay protection

Only spent salts are stored.
The server adds `form-shield:challenge:<hex(SHA-256(salt))>` to the cache with an atomic add, and keeps it for `remaining` seconds.
The key carries a `<prefix>:` in front when the app sets a cache prefix.
A solution passes once.

### The digit boundary

The challenge hash covers `salt || decimal(number)` as one string, so it does not fix where the salt ends.
When the parked id ends in a digit, a client can move that digit from the end of the salt to the front of the number and keep the same hash and signature.
The salt then names a parked id of 39 characters, which the salt layout refuses, so the solution fails at step 8.
The vector `digits moved from the salt into the number` pins this.

### Vectors

`tests/Fixtures/vectors/pow.json` uses the same `APP_KEY` as the token vectors, `expires_seconds` 600 and `max_number` 1000.

- `issue` gives the parked id, the time, the 12 random bytes and the secret, with the payload, the expiry and the solution the browser scripts post.
- `verify` gives a solution, the parked id, the time and the keys, then the result of each successive verification.
  The cases include a wrong number, a float number, a negative or 64-bit-overflowing number, `-0`, duplicate keys, a top-level array, a tampered signature, an uppercase challenge, a wrong parked id, an expired challenge, a replay, a retired key, and correctly signed salts that break the layout: a percent-encoded parked id, parameters in another order, an extra parameter, uppercase hex, a `#` fragment and digits moved into the number.

## 3. Campaign fingerprint (SimHash)

The `campaign` signal groups messages that share most of their wording, even when each copy is rewritten a little.
It computes a 64-bit SimHash of the message.

### Normalisation

The message is the policy's message text, as UTF-8.
The message text is the values of the policy's `inputs.message` keys, in the order the keys are listed: each value that is a string is trimmed, empty ones are dropped, each is passed through PHP `mb_scrub` (invalid UTF-8 becomes `?`), and they are joined with LF (`\n`).
A key whose value is not a string, such as an array, contributes nothing.
The steps run in this order:

1. Replace each invalid UTF-8 sequence with `?` (PHP `mb_scrub`).
2. Keep the first 20,000 code points and drop the rest (PHP `mb_substr($text, 0, 20000)`).
   The cut is counted in code points, not bytes, and comes before composing and lowercasing, which can change the count.
3. Compose to Unicode Normalization Form C (NFC), PHP `Normalizer::normalize($text, Normalizer::FORM_C)`.
   This always runs: without ext-intl, symfony/polyfill-intl-normalizer, which Laravel installs through symfony/console and symfony/string, does the same.
4. Lowercase with full Unicode case mapping (PHP `mb_strtolower`).
   This includes the one-to-many mappings, such as `İ` (U+0130) to `i` followed by U+0307.
   A capital sigma at the end of a word becomes `ς` (U+03C2), as PHP 8.3 and later do.
5. Replace placeholders, applying each pattern in this order to the whole result of the one before:

   | Order | Pattern (PCRE, `u` flag) | Replacement |
   |---|---|---|
   | 1 | `(?<![^\s@])[^\s@]++@[^\s@]+\.[^\s@]+` | ` xemail ` |
   | 2 | `(?:https?://\|www\.)\S++` | ` xlink ` |
   | 3 | `(?<![\pL\pN\p{Mn}\p{Pc}-])(?<![\pL\pN-]\.)-*+[\pL\pN][\pL\pN-]*+(?:\.[\pL\pN-]++)*\.\pL{2,}+(?:/\S*+)?` | ` xlink ` |
   | 4 | `\pN++(?:[.,:/-]\pN++)*+` | ` xnum ` |

   Each replacement has one space on each side.
   Matching is leftmost-first and replaces every non-overlapping match.
   `++`, `*+` and `{2,}+` are possessive: they never give back what they matched.
   The other quantifiers are greedy and backtrack.
6. Replace every run of characters that are neither letters (`\pL`) nor numbers (`\pN`) with one space.
7. Split on spaces and drop empty strings.
   The result is the word list.

If any step fails, PHP's `Normalizer` or a PCRE error such as its backtrack limit, the word list is empty, so the message has no shingles.

The `u` flag makes PHP compile the patterns with PCRE2's UTF and UCP options, so character classes are Unicode-aware:

- `\pL` is any letter (Lu, Ll, Lt, Lm, Lo) and `\pN` any number (Nd, Nl, No), so `½` and `Ⅻ` are numbers.
- `\p{Mn}` is a non-spacing mark and `\p{Pc}` a connector punctuation, such as `_`.
- `\s` is any character in `\p{Z}`, plus TAB, LF, VT, FF, CR, U+0085 and U+180E.
  `\S` is everything else.

Patterns 1 and 3 start only where a run begins, so a long run that never matches costs linear time:

- Pattern 1 starts only at the start of the text, or after whitespace or `@`.
- Pattern 3 starts only where the character before is not a letter, a number, a non-spacing mark, a connector punctuation or `-`, and the two characters before are not a letter, number or `-` followed by `.`.
  Leading `-` are part of the match, and a letter or number must follow them.

Some consequences a port must reproduce:

- Lowercasing runs first, so `End.Of` is a link (`end.of`).
- A dotted word such as `file.txt` is a link.
- Digits inside a word split it: `abc123def` becomes `abc`, `xnum`, `def`.
- `_`, punctuation, symbols, marks and invisible characters all separate words.
  Decomposed (NFD) text is composed first, so `cafe` followed by U+0301 is the word `café`.
  A combining mark with no precomposed form is still not a letter (`\pM`), so it separates words.
- An invalid byte acts as a separator, and also as a non-space character inside patterns 1 to 3.
  A port that substitutes U+FFFD instead of `?` gets the same words, since both are non-space, non-`@` characters that are neither letters nor numbers.

### Shingles

A shingle is three consecutive words joined with one space.
The shingles are taken at every position from the first word to the third-last.
Only distinct shingles count: a repeated shingle is kept once, at its first position.
Fewer than three words give no shingles.

### Hash and votes

1. For each distinct shingle, `h = XXH64(shingle, seed 0)`, read as an unsigned 64-bit integer.
2. For each bit `i` from 0 (least significant) to 63, add 1 to `vote[i]` when bit `i` of `h` is set, and subtract 1 when it is not.
3. Bit `i` of the fingerprint is 1 when `vote[i] > 0`, and 0 otherwise, so a tie gives 0.

No shingles give the fingerprint 0.
`XXH64("")` is `ef46db3751d8e999`, a quick check of the hash function.

### Encoding

The fingerprint is written as 16 lowercase hex digits, most significant first (big-endian), zero-padded.

### Distance

The distance between two fingerprints is the number of bits they differ in, from 0 to 64.
PHP decodes both from hex and XORs the bytes; when the lengths differ, only the shorter length is compared.

The `campaign` signal counts a message as part of a campaign when at least `min_members` messages to the same policy, this one included, were seen within `window_seconds` at a distance of at most `max_distance`, from at least `min_members` distinct senders (the keyed hash of the email, or else of the address; a message with neither counts as its own sender).

| Option | Default |
|---|---|
| `max_distance` | 14 bits |
| `min_members` | 3 |
| `window_seconds` | 86400 |
| `max_scan` | 1000 (the newest fingerprints read per check) |

A message with fewer than 8 shingles is not fingerprinted at all.
Two unrelated messages land about 32 bits apart.

### Stored form

The reputation table never stores the fingerprint itself.
It stores:

```
stored = hex(bytes(fingerprint) XOR HKDF(hash key, 8, "form-shield-fingerprint"))
```

XOR with a fixed mask keeps every distance, so stored fingerprints are compared directly.
The mask comes from the install's hash key, so stored values are per install.
They cannot be compared across installs, and a port cannot match them without that key.

### Portability

The normalisation depends on the Unicode tables of PHP's mbstring and PCRE2.
Those change between versions, so text with recently added characters can normalise differently on different PHP versions.
The vectors avoid such text.

### Vectors

`tests/Fixtures/vectors/simhash.json` uses the hash key `test-hash-key`, and gives the mask in hex.

- `xxh64` gives raw hash values.
- `fingerprints` gives the text, the word list, the shingles, the fingerprint and the stored form.
  The text is `text`, or `text_hex` for invalid UTF-8, or `text_parts` for a long text: the parts joined in order, where a part is a string or `{"repeat": s, "times": n}` for `s` repeated `n` times.
  The `text_parts` case at the 20,000 code point cut starts with `İ`, a decomposed `é` (`e` then U+0301) and a run of U+00B7, so a port that cuts bytes, or cuts after composing or lowercasing, ends on another word.
  Other cases cover `½` and `Ⅻ` as numbers, `_` as a separator, a standalone `İ`, and a tied vote with only two shingles.
- `distances` gives pairs of fingerprints and their distance.

## 4. Agent form description (experimental)

A policy can describe its form for agents, in code with `describe()` or in config with a `description` block.
This format is experimental, as its `version` of `1-experimental` says, and may change in a minor release.
The description is served as JSON, and written into WebMCP attributes on the form.

### The description block

| Key | Rule |
|---|---|
| `purpose` | a non-empty string after trimming |
| `method` | `GET` or `POST` after trimming and uppercasing; `POST` when absent |
| `action` | a string, trimmed; absent, empty or not a string means none |
| `fields` | a map from input name to field; absent means no fields |

"Trimmed" removes SPACE, TAB, LF, CR, NUL and VT from both ends.

Each field name must be a non-empty string after trimming, but it is used untrimmed.
A name that PHP reads as a canonical decimal integer, such as `123` or `-5` (but not `08`), becomes an integer key and is rejected.
A description declared in code is rejected when it is declared, with an exception.
A rejected config description is not served: its route answers `404`, the Blade directives render nothing, a warning is logged once, and `form-shield:doctor` reports it as an error.

A field is a type name, or a map with these keys:

| Key | Rule |
|---|---|
| `type` | one of `string`, `email`, `url`, `integer`, `number` or `boolean` after trimming and lowercasing; `string` when absent |
| `required` | required for `true`, a non-zero integer, or one of the strings `1`, `true`, `on`, `yes` (any case, trimmed); anything else, a float included, is not required |
| `max_length` | absent, null, or an integer of at least 1; a float or a numeric string is rejected |
| `description` | a string, trimmed; empty or not a string means none |

A malformed config block is treated as no description at request time, so the route answers 404, never 500.

### The route

`GET /.well-known/form-shield/{policy}` exists only while `agents.descriptions.enabled` is on.
A policy without a description, and a policy that does not exist, both answer 404, so the route never reveals which policies exist.
A described policy answers 200 with `Content-Type: application/json` and `Cache-Control: max-age=<max_age>, public`, where `max_age` is `agents.descriptions.max_age` (default 300, at least 0).

### The JSON document

The body is one JSON object, with no whitespace between tokens, and its keys in this order:

| Key | Value |
|---|---|
| `format` | `form-shield-form-description` |
| `version` | `1-experimental` |
| `policy` | the policy name from the URL |
| `description` | the purpose |
| `action` | the absolute action URL, or `null` |
| `method` | `GET` or `POST` |
| `fields` | a JSON Schema object, see below |
| `agents` | what the form does with a verified agent, see below |

The encoding is PHP `json_encode` with `JSON_UNESCAPED_SLASHES` and `JSON_UNESCAPED_UNICODE`:

- `/` is not escaped, and non-ASCII characters are written as raw UTF-8.
- `"` and `\` are escaped as `\"` and `\\`.
- `<`, `>`, `&` and `'` are written as they are.
- Control characters use `\b`, `\f`, `\n`, `\r`, `\t`, or `\u00XX` in lowercase hex.
- U+2028 and U+2029 are still escaped, as `\u2028` and `\u2029`.

`action` is resolved like this:

1. None gives `null`.
2. A value that starts with `#`, `//`, `http://`, `https://`, `mailto:`, `tel:` or `sms:`, or that PHP's URL filter accepts, is used as it is.
3. A route name gives that route's path, relative to the app root.
4. Anything else is used as a path.
5. The path is resolved against `app.url`: `app.url` without its trailing `/`, then `/`, then the path without its leading `/`.
   With an empty `app.url` the result is that root-relative path.

The request's own host never appears in `action`.
The response is cached publicly, so a forged `Host` header must not choose where agents post.

`fields` is built from the fields in declaration order, leaving out any field named like a shield field (`form_reference`, `_fs_started`, `_fs_js`, `_fs_behaviour`, or their configured names), `_token` or `_method`:

```
{"type":"object","properties":{...},"required":[...]}
```

Each property is, in this key order:

1. the type's schema: `{"type":"string"}`, `{"type":"string","format":"email"}`, `{"type":"string","format":"uri"}`, `{"type":"integer"}`, `{"type":"number"}` or `{"type":"boolean"}`;
2. `maxLength`, when `max_length` is set, whatever the type;
3. `description`, when there is one.

`properties` is `{}` when no field is left.
`required` lists the required fields in declaration order, and is left out when none is required.

`agents` is, in this key order:

| Key | Value |
|---|---|
| `policy` | `allow` when the policy's `agent_policy`, trimmed and lowercased, is `allow` and its `allowed_agents` is not empty; `score` otherwise, including for `block` |
| `authentication` | `null` while `agents.enabled` is off; otherwise the object below. |
| `browser_token` | present only while `agents.enabled` is on and `policy` is `allow`: the fixed sentence `Signed agents may submit without a browser token when this form allows agents.` |

`block` is served as `score`, so a blocked agent is not told to try elsewhere.
Nothing says whether `allowed_agents` or `agents.origins` list anyone.

```json
{"scheme":"web-bot-auth","specification":"https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/","tag":"web-bot-auth","algorithm":"ed25519","parameters":["created","expires","keyid","tag"],"covered_components":{"all_of":["signature-agent"],"one_of":["@authority","@target-uri"]},"max_validity_seconds":86400,"max_age_seconds":300}
```

`max_age_seconds` is `agents.max_signature_age` (default 300, at least 0): how long after `created` a signature is accepted.
The rest of the object is fixed.

### WebMCP attributes

`@formShieldTool('<policy>')` writes, for a described policy:

```
toolname="<policy>" tooldescription="<purpose>"
```

With `autosubmit: true` it appends a space and the bare attribute `toolautosubmit`, with no value.

`@formShieldToolParam('<policy>', '<field>')` writes `toolparamdescription="<description>"` when that field has a description.

Both write the empty string when the policy has no description.
`@formShieldToolParam` also writes nothing for a shield field name, but `_token` and `_method` are not excluded there as they are from the JSON.

Attribute values are escaped with PHP `htmlspecialchars` (`ENT_QUOTES | ENT_SUBSTITUTE`, UTF-8, double encoding on):
`&` becomes `&amp;`, `"` becomes `&quot;`, `'` becomes `&#039;`, `<` becomes `&lt;` and `>` becomes `&gt;`.
An existing entity is escaped again, so `&amp;` becomes `&amp;amp;`.
`ENT_SUBSTITUTE` replaces each invalid UTF-8 sequence with U+FFFD instead of returning an empty string.
Nothing else is escaped.

### Vectors

`tests/Fixtures/vectors/form-description.json` gives, for each case, the profile's config block and the `agents` config, then the status, the exact body, the `Cache-Control` header and the attributes both directives write.
The app URL is `http://localhost`.
A case with a `host` key is requested with that `Host` header, and its body is the same as with the app URL's host.
A case with U+2028 and U+2029 in its text shows them escaped in the JSON body and written raw in the attributes.
