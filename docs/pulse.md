# Laravel Pulse

Form Shield ships a Pulse recorder and a Pulse card.
Both turn on by themselves when `laravel/pulse` is installed.
The recorder is registered only while `pulse.enabled` is true, and it records only while `form-shield.events` is on.
Without Pulse the package boots as usual and nothing here loads.

## Install

```bash
composer require laravel/pulse
php artisan vendor:publish --provider="Laravel\Pulse\PulseServiceProvider"
php artisan migrate
```

## What is recorded

The recorder listens to `SubmissionInspected` and counts three things:

| Pulse type | Key |
|---|---|
| `form_shield_action` | `<policy>:<action>`, for example `contact:quarantine` |
| `form_shield_reason` | each reason on the verdict, from `Verdict::reasons()` |
| `form_shield_campaign` | the campaign id, when a signal grouped the submission with others |

Only names are recorded.
No input, address or message text reaches Pulse.

The recorder sees what `SubmissionInspected` carries, so the card leaves out:

- everything, while `form-shield.events` is off (`form-shield:doctor` warns when Pulse is installed and events are off);
- requests the middleware's rate caps turn away before inspection;
- what a queued re-score changes later (that is `SubmissionRescored`).

If you list `Itxshakil\FormShield\Pulse\FormShieldRecorder` in `pulse.recorders` yourself, Form Shield leaves it alone and uses your settings.

## The card

Add the card to `resources/views/vendor/pulse/dashboard.blade.php`:

```blade
<livewire:form-shield-pulse cols="4" rows="2" />
```

It shows, for the period picked in Pulse:

- actions per policy;
- the top reasons;
- the top campaigns.

Pulse keeps its own retention, so the card covers as far back as Pulse does.
