# JSON, SPA, Inertia and iframe forms

When the form isn't rendered by Blade, the client needs the shield fields from somewhere, and has to arm them on first interaction.

## Getting the fields

**As an Inertia prop:**

```php
return Inertia::render('Contact', ['formShield' => FormShield::fieldSet()]);
```

**From the JSON endpoint**, for SPAs and forms on other origins:

```php
// config/form-shield.php
'route' => [
    'enabled' => true,
    'uri' => 'form-shield/fields',
    'name' => 'form-shield.fields',
    'middleware' => ['throttle:60,1'],   // add CORS handling if it's called cross-origin
],
```

`GET /form-shield/fields` returns:

```json
{
  "names":  { "honeypot": "form_reference", "timestamp": "_fs_started", "js": "_fs_js", "behaviour": "_fs_behaviour" },
  "values": { "form_reference": "", "_fs_started": "v2.MTc5...", "_fs_js": "", "_fs_behaviour": "" },
  "expires_at": 1791079200
}
```

`expires_at` is a unix time in seconds.
It is the moment the token was issued plus the profile's `max_age_seconds`.
Add `?profile=contact` to mint a token for another profile.

**Breaking change in 2.0:** the `fields` key is now `values`, and `expires_at` is new.
SPA clients that read `response.fields` must read `response.values` instead.
Read the field names from `names`, never from the order of the keys in `values`.
`FormShield::fields()` still returns the plain map of values for PHP callers.
`FormShield::fieldSet()` returns the same shape as the endpoint, and is what to pass as an Inertia prop.

Responses are `Cache-Control: no-store`.
Fetch fields when the form is shown, not when the page loads, if the page can sit open for a long time.

## Restores and long-open forms

The `form-shield.js` script re-arms a form that was armed before its page came back from the back-forward cache.
It does the same after `turbo:render`, `htmx:afterSwap` and `livewire:navigated`.
A form the visitor never touched stays unarmed until they do.

When `form-shield.route.enabled` is true, `<x-form-shield />` renders `data-form-shield-refresh` and `data-form-shield-expires` on the token input.
The script then fetches new fields 60 seconds before the token expires, for forms still on the page.
It skips the fetch while the tab is hidden, and fetches when the tab becomes visible if the time has passed.
Network errors during a refresh are silent.

## Arming

`resources/js/client.js` is a small ES module:

```js
import { fetchShield, armShield, fieldNamesFrom } from '../../vendor/itxshakil/laravel-form-shield/resources/js/client.js';
```

The same module will be published to npm as `@itxshakil/form-shield`, with TypeScript types, when 2.0 is released:

```js
import { fetchShield, armShield, fieldNamesFrom } from '@itxshakil/form-shield';
```

**Inertia (Vue):**

```vue
<script setup>
const props = defineProps({ formShield: Object });
const form = useForm({ name: '', email: '', message: '', ...props.formShield.values });
const names = fieldNamesFrom(props.formShield);
</script>

<template>
  <form @focusin="armShield(form, names)" @submit.prevent="form.post('/contact')">
    ...
    <!-- last, before the submit button, so password managers don't take it for the username -->
    <div aria-hidden="true" style="position:absolute;left:-9999px">
      <input :name="names.honeypot" v-model="form[names.honeypot]" tabindex="-1" autocomplete="off"
             data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other">
    </div>
    <button>Send</button>
  </form>
</template>
```

**React (Inertia `useForm`):**

```jsx
const { data, setData, post } = useForm({ email: '', message: '', ...formShield.values });
const names = fieldNamesFrom(formShield);

<form onFocus={() => setData(armShield({ ...data }, names))} onSubmit={(e) => { e.preventDefault(); post('/contact'); }}>
```

`armShield()` can run on every focus: it writes the marker only when the token in the form state has none yet or has changed.

When fresh fields arrive, for example a new `formShield` prop after a validation error or a refetch from the endpoint, write them in with `applyShield()`:

```js
import { applyShield, fetchShield } from '@itxshakil/form-shield';

applyShield(form, await fetchShield('/form-shield/fields'));
```

It copies the new `values` into the form state.
A form that was already armed is armed again for the new token; one the visitor never touched stays unarmed.
With Inertia (Vue), a new `formShield` prop after a validation error is the usual case:

```js
watch(() => props.formShield, (set) => applyShield(form, set));
```

With React state, which must not be mutated, copy it first: `setData(applyShield({ ...data }, formShield))`.

## The server side

Nothing changes: `FormShield::inspect($request, 'contact')` or the `form-shield:contact` middleware.

## Challenges

With a challenge band in the policy, a grey-zone JSON or Inertia submission gets a `409`:

```json
{"form_shield": {"challenge": {"parkedId": "...", "payload": {...}, "url": "https://example.com/form-shield/challenge/...", "driver": "pow", "expiresAt": 1798000000}}}
```

Solve it with `solve()` from `resources/js/challenge.js` (`@itxshakil/form-shield/challenge.js` once on npm), and post `{"solution": "..."}` to `url` with the same CSRF header your form used.
The solver runs in a Web Worker, so a Content Security Policy needs `worker-src blob:`; without it, it solves on the page.
The response is your route's own response to the original submission, which the server replays.
With Inertia, handle the `409` in `router.on('invalid', ...)`.

The replay is a normal response from your route, usually a redirect, so let the client that sent the form handle it.
With Inertia, post the solution through Inertia's own router: `router.post(challenge.url, { solution })`.
The replay keeps the original submission's `X-Inertia` header, so Inertia follows the redirect and renders the next page, or shows the validation errors, as it would have for the first post.
An expired or wrong solution is answered with a short HTML notice, because an Inertia request does not ask for JSON, so Inertia shows it in its error modal.
With `fetch`, the response is your route's own JSON, or the page a redirect led to: handle it as you handle the response to the original submission.

When the submission had files, they couldn't be held: the endpoint answers `{"form_shield": {"solved": true, "resubmit": true}}`.
Submit the same form again, with fresh shield fields if you like, and it skips the challenge band once.
The pass is bound to the input that was scored, so a changed form is scored as usual.

## Embedded booking or lead widgets

Widgets on other sites usually can't use CSRF, which makes the shield their main protection:

- Give them a profile with a long `max_age_seconds` (they sit open for days).
- Lower `no_js` if the host page strips scripts.
- Answer an `expired` verdict with a "please resubmit" message, since the iframe can refetch fields.
