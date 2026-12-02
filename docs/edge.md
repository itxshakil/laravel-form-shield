# Edge signals

If your site sits behind Cloudflare or runs on Vercel, the edge already scores each visitor.
Form Shield can read that verdict and use it as one soft signal, `edge_bot_score`, and to name verified bots.
Everything is off until you name the headers.

## How it works

Your edge copies its verdict into request headers.
You tell Form Shield the header names in `edge` in `config/form-shield.php`.
A header name left at `null` keeps that adapter off.

Form Shield reads these headers only when the request came through a trusted proxy.
From any other client they are ignored, and nothing fires.

## Trusted proxies must be right

Anyone can send any header.
If your trusted proxies are misconfigured, for example set to `*` while the app is also reachable directly, a bot can send `X-Edge-Bot-Score: 99` or `X-Edge-Verified-Bot: true` itself.
It would then pass as a human or as a verified agent.
Trust only your CDN's address ranges, and make sure the app cannot be reached except through the edge.
Have the edge overwrite these headers on every request, so a value sent by the client never survives.

## Cloudflare

Bot Management is an Enterprise feature of Cloudflare.
Without it, `cf.bot_management.*` fields are not available, and the adapter has nothing to read.

A Snippet or a Transform Rule copies the fields into request headers.
With a Snippet:

```js
export default {
  async fetch(request) {
    const bot = request.cf?.botManagement ?? {};
    const headers = new Headers(request.headers);

    headers.set('X-Edge-Bot-Score', String(bot.score ?? ''));
    headers.set('X-Edge-Verified-Bot', String(bot.verifiedBot ?? false));
    headers.set('X-Edge-Ja4', bot.ja4 ?? '');

    return fetch(new Request(request, { headers }));
  },
};
```

With a Transform Rule, add a request header modification with the same three headers, set from `cf.bot_management.score`, `cf.bot_management.verified_bot` and `cf.bot_management.ja4`.
Set each header with the "Set dynamic" option, so a value from the client is replaced.

Then name the headers:

```php
'edge' => [
    'cloudflare' => [
        'score_header' => 'X-Edge-Bot-Score',
        'verified_bot_header' => 'X-Edge-Verified-Bot',
        'verified_bot_category_header' => null,
        'ja4_header' => 'X-Edge-Ja4',
    ],
],
```

- `score_header` holds an integer from 1 to 99. Lower means more bot-like. Anything else is ignored.
- `verified_bot_header` holds `true` or `1` for a verified bot.
- `verified_bot_category_header` is optional. A Transform Rule or Snippet can fill it from the verified bot category. It becomes part of the agent's identity.
- `ja4_header` is recorded as evidence only, as a keyed hash cut to 16 characters. A JA4 fingerprint is never a signal by itself.

## Vercel BotID

BotID is checked on your server with `checkBotId()` from the `botid` package, after the client calls `initBotId()` for the protected route.
The result has `isBot`, `isVerifiedBot`, `verifiedBotName` and `verifiedBotCategory`.
These fields were checked against the BotID documentation (vercel.com/docs/botid) when this adapter was written.
Check the pages on getting started and on verified bots again if your `botid` version is much newer.

BotID runs in your JavaScript code, so Form Shield cannot call it.
Your Vercel function or middleware calls `checkBotId()` and forwards the verdict as a header on the request it proxies to your Laravel app:

```ts
import { checkBotId } from 'botid/server';

const verdict = await checkBotId();

headers.set('X-Edge-Botid', verdict.isVerifiedBot ? 'verified-bot' : verdict.isBot ? 'bot' : 'human');
headers.set('X-Edge-Botid-Name', verdict.verifiedBotName ?? '');
```

Then name the headers:

```php
'edge' => [
    'vercel' => [
        'bot_header' => 'X-Edge-Botid',
        'verified_bot_name_header' => 'X-Edge-Botid-Name',
    ],
],
```

`bot_header` carries `bot`, `human` or `verified-bot`.
Any other value is ignored.
`verified_bot_name_header` is optional and becomes part of the agent's identity.

## What it does

`edge_bot_score` fires when the Cloudflare score is below `signals.edge_bot_score.options.max_score` (30), or when Vercel says `bot`.
Its weight is 2, and it ships in report mode, like the other signals that look at the request's headers.
Its evidence holds the score bucket (a band of ten, such as `10-19`), never the raw headers.

A verified bot never fires it.
It sets the verdict's actor instead: `agent:cloudflare-verified:<category>` or `agent:vercel-verified:<name>`.
The category or name is lowercased, reduced to `a-z`, `0-9` and `-`, and cut to 40 characters.
It is `unknown` when the header is missing.
A verified bot follows the form's agent policy, the same as a signed agent: see [agents](agents.md#what-a-form-does-with-a-verified-agent).

The headers survive a challenge replay the same way the forwarding headers do: the replay carries them only when the request that solved the challenge came through a trusted proxy.
A submission built from an array, without a request, carries no headers and stays silent.
