# Tuning with the report

```bash
php artisan form-shield:report "App\Models\Inquiry"
php artisan form-shield:report "App\Models\Inquiry" --days=90 --profile=contact
php artisan form-shield:report          # the built-in form_shield_submissions log
```

`--profile` limits the report to the rows one policy judged, and reads the stored `spam_profile` column, so it needs the 2.0 columns.
Without it, every row counts.

`--json` prints the same numbers as JSON, for a CI check or a dashboard.
Each signal's `precision` is a fraction from 0 to 1, or `null` until someone has reviewed a row it fired on, and a hard signal's `weight` is `null`.

If your model hides quarantined rows behind a global scope, pass `--without-global-scopes`.
Without it the report reads only the rows the scope lets through, so it never sees the spam it is meant to measure.
The flag removes every global scope on the model, including a tenant or soft-delete scope, so run it where that is safe.

## Reading it

| Column | Meaning |
|---|---|
| Fired | Rows in the window where the signal fired. |
| Reviewed | Of those, how many a person labelled. |
| Reviewed as ham | Of those, how many the person said were legitimate. |
| Precision | `(Reviewed − Reviewed as ham) / Reviewed`: when this signal fires, how often it's right. |

Hard signals show `hard` in the Weight column, and only appear when they decided a verdict.

A signal in report mode is listed apart, in a "Report mode" table, because it never moved a score.
Its "Would add" column is the weight it would have added, and its rows are counted from the stored `would_<signal>` findings.
In `--json` these rows are under `report_mode`, and `signals` holds only the signals that counted.

Below the table:

- **Quarantined:** rows currently marked spam.
- **False positives:** reviewed ham that the detector had flagged.
- **Missed spam:** reviewed spam that the detector had passed.

Only reviewed rows count as ground truth.
Measuring the detector against its own unreviewed output would just confirm what it already believes.

If a challenge band, a ban or a rate limit is in [report-only mode](report-only.md), a second "Would have" table shows how often each would have fired and how precise it would have been.

## What to do with it

- **A soft signal at ~100% over a meaningful sample** (say 50+ reviewed): raise its weight, or make it a hard signal.
- **One below ~90%:** lower its weight, restrict it to the profiles where it works, or remove it.
- **Many misses:** look at their `spam_signals`.
  If they share a pattern, that's your next custom signal.
- **`busy_network` firing on real people:** a shared office or carrier network sends you a lot of genuine posts.
  Raise `signals.busy_network.options.after` on that profile, or narrow `rate_limits.network_prefix`.
- **`campaign` firing on real people:** the form pre-fills its message, so different people send the same text.
  Turn `campaign` off on that profile, or raise its `min_members`.
- **False positives clustering on one signal:** that signal has an innocent explanation you hadn't considered.
  Find it before changing numbers.

Change one thing at a time, and note the date in the config file.
You'll want to compare windows before and after.

## Letting it propose the changes

```bash
php artisan form-shield:tune "App\Models\Inquiry"
php artisan form-shield:tune --days=90 --min-reviewed=50
php artisan form-shield:tune --json
```

`form-shield:tune` reads the same precision numbers as the report, per policy, and prints the changes they justify.
Each line shows the old value, the new one, the precision, and the number of reviewed rows behind it.
It never changes anything unless you pass `--write`.

| Measured | Proposed |
|---|---|
| A soft signal at 98% or better | Weight up by 1, never to or above the policy's quarantine threshold. |
| A soft signal under 90% | Weight down by 1, never below 0. |
| A signal in `report` mode at 95% or better | Mode `enforce`. |
| A report-only rule (`challenge`, `ban`, `rate_limit`) whose `would_*` finding is at 95% or better | The rule removed from `report_only`, so it is applied. |

A signal needs at least `--min-reviewed` reviewed rows before anything is proposed, 30 by default.
A hard signal has no weight, so it is never proposed.
A signal that fired under a named policy is proposed for that policy, under `profiles.<name>`.
A table without the `spam_profile` column cannot tell policies apart, so every row counts under `default`.

## Writing the changes

```bash
php artisan form-shield:tune --write
php artisan config:clear
```

`--write` never touches `config/form-shield.php`.
It writes to `form-shield.v1-overrides.php`, beside `composer.json`, the file `form-shield:upgrade` generates and the config loads.
Before writing, it copies that file to `storage/app/form-shield/form-shield.v1-overrides.backup-<date>.php`.
Your `env()` calls in the file are kept.
The default policy's changes go under `profiles.default` when that profile holds settings, as after a 1.x upgrade, and at the top level otherwise.

Some changes are shown but marked "not writable", with the reason, and the others are still written:

- a change to a policy declared in code with `FormShield::policy()`, whose values outrank the config: change it there;
- a change to a policy that has no profile of its own and inherits a `profiles.default` with settings, since a new `profiles.<name>` would replace all of what it inherits: add the profile by hand first;
- a weight or mode for a policy whose `signals` key is a 1.x list: replace the list with a signals map first.

Before writing, it resolves each policy from the config with the new file laid over it, and writes nothing unless every change is the value the policy will use.

If the app has no overrides file, or its `config/form-shield.php` does not load one, `--write` prints the changes, explains how to wire the file in, and exits with a failure without writing.
It also refuses to change a value the overrides file binds to `env()`, since the environment would win again.
In that case, edit the value by hand.

`--json` prints the proposals, each with `blocked` set to the reason when it is not writable, with `written` set to `{"backup": "<path>"}` after a successful write, and `error` set when it could not write.

## Getting enough labels

The report is only as good as your labels:

1. Review the quarantine queue regularly.
   This is where false positives hide.
2. Spot-check clean rows too.
   This is where misses hide.
3. Leave unclear cases unreviewed.
   A wrong label is worse than none.
