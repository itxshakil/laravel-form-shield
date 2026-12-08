# AI classifier

The AI classifier asks a language model for a second opinion on a borderline message.
It is off by default, and it is the only feature that sends the text of a message off your server.

The classifier is experimental: its prompt, the answer it expects and its config may change in a minor release.

It runs only in the queued re-score, after the response, so it never slows a visitor down while a queue worker runs your jobs.
On the `sync` queue connection, queued jobs run inside the request, so the call would hold up the response: `form-shield:doctor` warns about that.
It looks only at a submission whose score is in the grey zone: under the quarantine threshold by at most `classifier.grey_zone` (2 by default).
With the default threshold of 4, that is a score of 2 or 3.
A submission further under the threshold is left alone, and one at or over it is already quarantined, so a call could only agree with it.
A hard-flagged submission, such as a filled honeypot, is never classified.

Like the deferred signals, the re-score needs a stored verdict.
Turn on `store.auto`, or save the verdict with `createWithVerdict()`, `applyVerdict()` or `FormShield::record()`.
A verdict that is never stored is never classified.

## What it adds

The model answers with a spam probability between 0 and 1, and whether the message tries to steer an AI model.

| Answer | Finding |
|---|---|
| `spam_probability` of `classifier.spam_above` (0.8) or more | `classifier`, with the weight of `signals.classifier.weight` (3) |
| `injection` true | `injection_like` at its weight (0 by default), with `classifier` among its patterns, only when the policy runs `injection_like` |

The re-score then recomputes the action, saves it on the record, and dispatches `SubmissionRescored`.
A probability under `spam_above` adds nothing: the classifier never lowers a score.

`classifier` is not a signal of its own, but it has a `signals.classifier` block for its weight and mode.
Set its `mode` to `report` to record what it would have added as `would_classifier`, without counting it, and check its precision in `form-shield:report` before you enforce it.
Set its `enabled` to false in a profile to keep one form away from the classifier.

## Setup

Turn it on, say why, and pick a driver:

```dotenv
FORM_SHIELD_CLASSIFIER=true
FORM_SHIELD_CLASSIFIER_DRIVER=openai_compatible
```

```php
// config/form-shield.php
'classifier' => [
    'enabled' => (bool) env('FORM_SHIELD_CLASSIFIER', false),
    'reason' => 'A second opinion on borderline contact messages.',
    // ...
],
```

`form-shield:doctor` warns while `classifier.reason` is empty, fails when the driver cannot run, and warns once this month's cap is reached.

### The `openai_compatible` driver

This driver posts to any endpoint that speaks the OpenAI chat completions format, with Laravel's HTTP client.
It needs no extra package.

```dotenv
FORM_SHIELD_CLASSIFIER_URL=https://api.openai.com/v1
FORM_SHIELD_CLASSIFIER_MODEL=your-model-name
FORM_SHIELD_CLASSIFIER_KEY=sk-...
```

It calls `{url}/chat/completions` with `temperature` 0 and `response_format` set to `{"type": "json_object"}`, so pick a model and server that support JSON mode.
The key is sent as a bearer token, and is left out when empty.
The request times out after `classifier.timeout` seconds (15), and is never retried.

### The `laravel_ai` driver

This driver goes through the [Laravel AI SDK](https://laravel.com/docs/ai-sdk), so it works with any provider the SDK supports.
Form Shield does not require the SDK; install it yourself:

```bash
composer require laravel/ai
```

```dotenv
FORM_SHIELD_CLASSIFIER_DRIVER=laravel_ai
FORM_SHIELD_CLASSIFIER_PROVIDER=anthropic
FORM_SHIELD_CLASSIFIER_MODEL=your-model-name
```

The provider's key lives in the SDK's own `config/ai.php`.
An empty provider or model uses the SDK's defaults.

The driver prompts `Itxshakil\FormShield\Classifiers\SpamClassifierAgent`, an agent with structured output, so the SDK checks the answer's shape.
Fake it in your tests like any agent:

```php
use Itxshakil\FormShield\Classifiers\SpamClassifierAgent;

SpamClassifierAgent::fake([['spam_probability' => 0.95, 'injection' => false]]);
```

If the driver is selected without the SDK installed, every call fails with a message saying to install it, and the verdict stays as it was.

### Your own classifier

Bind your own implementation of `Itxshakil\FormShield\Contracts\Classifier` in a service provider, and the `driver` setting is ignored:

```php
use App\Classifiers\MyClassifier;
use Itxshakil\FormShield\Contracts\Classifier;

$this->app->bind(Classifier::class, MyClassifier::class);
```

It gets the redacted text and the policy, and returns a `ClassifierResult` with the probability, the injection flag, the model name and the cost in micros.

## A local model server

Any server with an OpenAI-compatible endpoint keeps the message on your own machines.
For example, with Ollama running on the same host:

```dotenv
FORM_SHIELD_CLASSIFIER=true
FORM_SHIELD_CLASSIFIER_DRIVER=openai_compatible
FORM_SHIELD_CLASSIFIER_URL=http://127.0.0.1:11434/v1
FORM_SHIELD_CLASSIFIER_MODEL=llama3.2
FORM_SHIELD_CLASSIFIER_KEY=
```

A local server reports token usage too, so set the `pricing` rates to 0 if its calls cost you nothing, or keep a flat price per call to cap how much work it does in a month.
The doctor still asks for a `reason`: a local model receives no data from a third party, but your privacy notice can still say that messages are checked automatically.

## Redaction

Only the message inputs (`inputs.message`) are sent.
The IP address, the user agent, the request headers, the email and name inputs and every other field stay on your server.

The re-score works from the redacted snapshot the log also uses, so fields in `store.redact` and the shield fields are already gone.
Before sending, the message text itself is cleaned:

- email addresses become `[email]`;
- phone numbers (7 digits or more, with spaces, dashes, dots, slashes or brackets between them) become `[phone]`;
- links keep only their scheme and host: the query string and fragment are cut, and a path becomes `[path]`, so `https://example.com/u/jane?ref=jane#top` becomes `https://example.com/[path]`;
- each word of the sender's name, read from the `inputs.name` inputs, becomes `[name]`, wherever it appears in the message.
  This applies only to a name input that looks like a person's name: at most 4 words, with no digit and no link or domain.
  Anything else is a pitch typed into the name field, and its words stay visible in the message, so the model can judge them.
  A name of five words or more, or with a digit, is therefore sent as written where it appears in the message.

Redaction is best effort.
It is pattern-based, and it cannot find everything.
A street address, an account number or a name the sender did not type in the name field is sent as written.
Tell your visitors in your privacy notice that their message may be sent to the provider.

## Cost cap

Spend is capped per calendar month at `classifier.monthly_cap_micros`, in micros: millionths of your currency.
The default, 5000000, is 5 units a month.

Each call's cost is the token usage the provider reported, priced at `pricing.input_micros_per_million_tokens` and `pricing.output_micros_per_million_tokens`, rounded up.
When the provider reports no usage, the call costs `pricing.flat_micros_per_call`.
A call whose answer could not be used still counts, since the provider charged for it.
A call that timed out or lost its connection counts at `pricing.flat_micros_per_call`, since the provider may have billed it.
A call answered with an error costs nothing.

Before each call, `pricing.flat_micros_per_call` is reserved against the cap in one atomic step, and after the call the reservation is replaced by the real cost.
Workers running at the same time therefore can't all pass the check and overspend together.
A call whose reservation would take the month past the cap is not made.

```php
'monthly_cap_micros' => 5_000_000,
'pricing' => [
    'input_micros_per_million_tokens' => 150_000,
    'output_micros_per_million_tokens' => 600_000,
    'flat_micros_per_call' => 200,
],
```

Set the rates to your provider's prices for the model you use; the defaults are only a starting point.

The month's spend is kept in the package's cache store (`cache_store`), under one key per month.
Once no further call fits under the cap, grey-zone submissions are scored without the classifier until the month rolls over, and `form-shield:doctor` says so.
Clearing the cache resets the month's count.
Several app servers count together only when they share that cache store.

## Errors

Any error leaves the verdict as the other signals made it: a timeout, an HTTP error, an answer that is not the expected JSON, an unknown driver or a missing SDK.
The error is logged as a warning with its class and, for an HTTP error, the status code.
The message text and the response body are never logged.
The re-score does not fail and is not retried, so the deferred signals' findings are still saved.

## Privacy

Turning the classifier on sends the text of borderline messages to the provider you configure.
With a hosted provider, that is a third party that receives what your visitors wrote, after redaction.
Check the provider's terms on retention and training, name it in your privacy notice, and give the reason in `classifier.reason`.
See [privacy](privacy.md#outbound-calls) for the other features that send data off the server.
