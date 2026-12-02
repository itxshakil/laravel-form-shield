<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Notification;
use Itxshakil\FormShield\Console\Concerns\ResolvesVerdictModel;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Notifications\QuarantineDigest;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Reporting\Precision;
use Itxshakil\FormShield\Support\Value;
use Stringable;
use Symfony\Component\Console\Formatter\OutputFormatter;

/**
 * Mails a summary of the submissions quarantined in the last day, so a real
 * person caught by mistake gets found. Nothing is sent when nothing new was
 * quarantined.
 */
final class DigestCommand extends Command
{
    use ResolvesVerdictModel;

    protected $signature = 'form-shield:digest
        {model? : The Eloquent model that stores submissions (uses HasSpamVerdict). Defaults to the built-in log}
        {--hours=24 : How far back to look}
        {--to=* : Who gets it. Defaults to digest.to}
        {--without-global-scopes : Read every row, even ones a global scope on the model hides}
        {--dry-run : Print the summary instead of sending it}';

    protected $description = 'Mail a summary of recently quarantined submissions, so false positives get reviewed';

    public function handle(Config $config, FormShield $shield): int
    {
        $model = $this->verdictModel();

        if ($model === null) {
            return self::FAILURE;
        }

        $hours = max(1, (int) $this->option('hours'));
        $recipients = $this->recipients($config);

        if ($recipients === [] && ! $this->option('dry-run')) {
            $this->error('No recipients. Set FORM_SHIELD_DIGEST_TO (digest.to), or pass --to.');

            return self::FAILURE;
        }

        $instance = new $model;
        $since = Carbon::now()->subHours($hours);

        $reasons = [];
        $signals = [];
        $policies = [];
        $hasPolicy = ColumnProbe::has($instance, 'spam_profile');

        $this->waitingForReview($model)
            ->where($instance->qualifyColumn($instance->getCreatedAtColumn() ?? 'created_at'), '>=', $since)
            ->select([$instance->getKeyName(), 'spam_reason', 'spam_signals', ...($hasPolicy ? ['spam_profile'] : [])])
            ->chunkById(1000, function ($rows) use (&$reasons, &$signals, &$policies): void {
                foreach ($rows as $row) {
                    $reason = Value::string($row->getAttribute('spam_reason'), 'unknown');
                    $reasons[$reason] = ($reasons[$reason] ?? 0) + 1;
                    $policy = Value::string($row->getAttribute('spam_profile')) ?: Precision::DEFAULT_POLICY;
                    $policies[$policy] = ($policies[$policy] ?? 0) + 1;

                    if ($reason !== Reason::Score->value) {
                        continue;
                    }

                    foreach (Value::map($row->getAttribute('spam_signals')) as $signal => $weight) {
                        if (Value::int($weight) > 0 && Finding::reportedSignal((string) $signal) === null) {
                            $signals[(string) $signal] = ($signals[(string) $signal] ?? 0) + 1;
                        }
                    }
                }
            });

        $quarantined = array_sum($reasons);
        $wouldHave = $quarantined === 0 ? [] : $this->wouldHave($model, $instance, $since);

        if ($quarantined === 0) {
            $this->components->info(sprintf('Nothing quarantined in the last %d hours. No digest sent.', $hours));

            return self::SUCCESS;
        }

        arsort($reasons);
        arsort($signals);

        $digest = new QuarantineDigest(
            $quarantined,
            $this->waitingForReview($model)->count(),
            $reasons,
            $signals,
            $hours,
            Value::string($config->get('form-shield.digest.review_url')) ?: null,
            $wouldHave,
            $this->threats($shield, $policies),
        );

        if ($this->option('dry-run')) {
            $this->printSummary($digest);

            return self::SUCCESS;
        }

        Notification::route('mail', $recipients)->notify($digest);

        $this->components->info(sprintf('Digest of %d quarantined sent to %s.', $quarantined, implode(', ', $recipients)));

        return self::SUCCESS;
    }

    /**
     * How often each report-only rule fired in the window, over every row,
     * not only the quarantined ones: a would-be challenge or rate limit lets
     * the submission through.
     *
     * @param  class-string<Model>  $model
     * @return array<string, int>
     */
    private function wouldHave(string $model, Model $instance, Carbon $since): array
    {
        $counts = [];

        $model::query()
            ->when((bool) $this->option('without-global-scopes'), static fn (Builder $query): Builder => $query->withoutGlobalScopes())
            ->where($instance->qualifyColumn($instance->getCreatedAtColumn() ?? 'created_at'), '>=', $since)
            ->select([$instance->getKeyName(), 'spam_signals'])
            ->chunkById(1000, function ($rows) use (&$counts): void {
                foreach ($rows as $row) {
                    foreach (array_keys(Value::map($row->getAttribute('spam_signals'))) as $name) {
                        if (in_array($name, Finding::WOULD_HAVE, true)) {
                            $counts[$name] = ($counts[$name] ?? 0) + 1;
                        }
                    }
                }
            });

        arsort($counts);

        return $counts;
    }

    /**
     * Quarantined rows per OWASP threat their policy names, most first, or
     * none at all when no policy names one.
     *
     * @param  array<string, int>  $policies  Quarantined rows per policy.
     * @return array<string, int>
     */
    private function threats(FormShield $shield, array $policies): array
    {
        $threats = [];

        foreach ($policies as $policy => $count) {
            $id = $shield->profile((string) $policy)->threat();
            $label = $id === null ? Precision::NO_THREAT : $id.' '.Policy::THREATS[$id];
            $threats[$label] = ($threats[$label] ?? 0) + $count;
        }

        if (array_keys($threats) === [Precision::NO_THREAT]) {
            return [];
        }

        arsort($threats);

        return $threats;
    }

    /**
     * Quarantined rows nobody has ruled on.
     *
     * @param  class-string<Model>  $model
     * @return Builder<Model>
     */
    private function waitingForReview(string $model): Builder
    {
        return $model::query()
            ->when((bool) $this->option('without-global-scopes'), static fn (Builder $query): Builder => $query->withoutGlobalScopes())
            ->where('is_spam', true)
            ->whereNull('reviewed_at');
    }

    /** @return list<string> */
    private function recipients(Config $config): array
    {
        $option = Value::strings($this->option('to'));

        return array_values(array_filter(
            array_map(trim(...), $option !== [] ? $option : Value::strings($config->get('form-shield.digest.to'))),
            static fn (string $address): bool => $address !== '',
        ));
    }

    private function printSummary(QuarantineDigest $digest): void
    {
        $mail = $digest->toMail(null);

        $this->line('<comment>Subject:</comment> '.$mail->subject);
        $this->newLine();

        foreach ([...$mail->introLines, ...$mail->outroLines] as $line) {
            $this->line(OutputFormatter::escape(html_entity_decode($line instanceof Stringable || is_string($line) ? (string) $line : '', ENT_QUOTES)));
        }

        if ($mail->actionUrl !== null) {
            $this->line(sprintf('[%s] %s', $mail->actionText, $mail->actionUrl));
        }
    }
}
