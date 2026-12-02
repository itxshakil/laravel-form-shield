<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Console\Concerns\ResolvesVerdictModel;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Reporting\Precision;
use Itxshakil\FormShield\Reporting\SignalPrecision;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Upgrade\ConfigUpgrader;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

/**
 * Proposes weight changes from measured precision, per policy.
 *
 * Rules, applied to every signal with at least `--min-reviewed` reviewed rows:
 *
 * - precision of 98% or more raises a soft signal's weight by 1, never to or
 *   above the policy's quarantine threshold: one signal must not decide alone;
 * - precision under 90% lowers it by 1, never below 0;
 * - a signal in report mode, or a report-only rule, at 95% or more is proposed
 *   for enforcement;
 * - a hard signal has no weight and is never proposed.
 *
 * Nothing is written without `--write`, and then only to the overrides file
 * `form-shield:upgrade` generates, never to config/form-shield.php.
 *
 * @phpstan-type Proposal array{
 *     policy: string,
 *     path: list<string>,
 *     from: int|string|list<string>,
 *     to: int|string|list<string>,
 *     precision: float,
 *     reviewed: int,
 *     reason: string,
 * }
 */
final class TuneCommand extends Command
{
    use ResolvesVerdictModel;

    /** Precision from which a soft signal's weight is raised. */
    private const RAISE_AT = 98;

    /** Precision under which a soft signal's weight is lowered. */
    private const LOWER_UNDER = 90;

    /** Precision from which a report-mode signal or rule is proposed for enforcement. */
    private const ENFORCE_AT = 95;

    /** The report-only rule each `would_*` finding belongs to. */
    private const RULES = [
        Finding::WOULD_CHALLENGE => 'challenge',
        Finding::WOULD_BAN => 'ban',
        Finding::WOULD_RATE_LIMIT => 'rate_limit',
    ];

    protected $signature = 'form-shield:tune
        {model? : The Eloquent model that stores submissions (uses HasSpamVerdict). Defaults to the built-in log}
        {--days=30 : How far back to measure}
        {--min-reviewed=30 : Reviewed rows a signal needs before a change is proposed}
        {--without-global-scopes : Read every row, even ones a global scope on the model hides}
        {--write : Write the changes to form-shield.v1-overrides.php, after backing it up}
        {--json : Print the proposals as JSON}';

    protected $description = 'Propose signal weights from measured precision, and optionally write them to the overrides file';

    private ?string $writeError = null;

    public function handle(FormShield $shield): int
    {
        $model = $this->verdictModel();

        if ($model === null) {
            return self::FAILURE;
        }

        $days = max(1, (int) $this->option('days'));
        $min = max(1, (int) $this->option('min-reviewed'));
        $json = (bool) $this->option('json');

        $precision = Precision::measure($model, $days, null, (bool) $this->option('without-global-scopes'), $shield);
        $proposals = $this->proposals($precision, $shield, $min);
        $error = null;
        $written = null;

        if ($this->option('write') && $proposals !== []) {
            $written = $this->write($proposals);
            $error = $written === null ? $this->writeError : null;
        }

        if ($json) {
            $this->output->writeln(
                (string) json_encode([
                    'since' => $precision->since()->toIso8601String(),
                    'days' => $days,
                    'min_reviewed' => $min,
                    'proposals' => array_map($this->jsonRow(...), $proposals),
                    'written' => $written,
                    'error' => $error,
                ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                OutputInterface::OUTPUT_RAW,
            );

            return $error === null ? self::SUCCESS : self::FAILURE;
        }

        return $this->render($precision, $model, $proposals, $min, $written, $error);
    }

    /**
     * @return list<Proposal>
     */
    private function proposals(Precision $precision, FormShield $shield, int $min): array
    {
        $proposals = [];

        foreach ($precision->policies() as $name) {
            $policy = $shield->profile($name);
            $prefix = $name === Precision::DEFAULT_POLICY ? [] : ['profiles', $name];

            foreach ($precision->signals($name) as $row) {
                if ($row->reviewed < $min) {
                    continue;
                }

                $proposal = $this->signalProposal($row, $policy, $name, $prefix);

                if ($proposal !== null) {
                    $proposals[] = $proposal;
                }
            }

            $reportOnly = $policy->strings('report_only');

            foreach ($precision->wouldHave($name) as $row) {
                $rule = self::RULES[$row->signal] ?? null;

                if ($rule === null || $row->reviewed < $min || ! in_array($rule, $reportOnly, true) || ! self::atLeast($row, self::ENFORCE_AT)) {
                    continue;
                }

                $to = array_values(array_diff($reportOnly, [$rule]));
                $proposals[] = $this->proposal($name, [...$prefix, 'report_only'], $reportOnly, $to, $row, sprintf('enforce %s', $rule));
                $reportOnly = $to;
            }
        }

        return $proposals;
    }

    /**
     * @param  list<string>  $prefix
     * @return Proposal|null
     */
    private function signalProposal(SignalPrecision $row, Policy $policy, string $name, array $prefix): ?array
    {
        $signal = $row->signal;
        $weight = $policy->configuredWeight($signal);

        // A hard signal decides alone and has no weight to tune.
        if ($weight === null || $row->hard || ! $policy->runsSignal($signal)) {
            return null;
        }

        if ($policy->mode($signal) === SignalMode::Report) {
            return self::atLeast($row, self::ENFORCE_AT)
                ? $this->proposal($name, [...$prefix, 'signals', $signal, 'mode'], SignalMode::Report->value, SignalMode::Enforce->value, $row, 'enforce')
                : null;
        }

        if (self::atLeast($row, self::RAISE_AT) && $weight + 1 < $policy->quarantineThreshold()) {
            return $this->proposal($name, [...$prefix, 'signals', $signal, 'weight'], $weight, $weight + 1, $row, 'raise');
        }

        if ($row->precision() !== null && $row->confirmedSpam * 100 < self::LOWER_UNDER * $row->reviewed && $weight > 0) {
            return $this->proposal($name, [...$prefix, 'signals', $signal, 'weight'], $weight, $weight - 1, $row, 'lower');
        }

        return null;
    }

    private static function atLeast(SignalPrecision $row, int $percent): bool
    {
        return $row->reviewed > 0 && $row->confirmedSpam * 100 >= $percent * $row->reviewed;
    }

    /**
     * @param  list<string>  $path
     * @param  int|string|list<string>  $from
     * @param  int|string|list<string>  $to
     * @return Proposal
     */
    private function proposal(string $policy, array $path, int|string|array $from, int|string|array $to, SignalPrecision $row, string $reason): array
    {
        return [
            'policy' => $policy,
            'path' => $path,
            'from' => $from,
            'to' => $to,
            'precision' => round((float) $row->precision(), 4),
            'reviewed' => $row->reviewed,
            'reason' => $reason,
        ];
    }

    /**
     * @param  class-string<\Illuminate\Database\Eloquent\Model>  $model
     * @param  list<Proposal>  $proposals
     * @param  array{backup: string}|null  $written
     */
    private function render(Precision $precision, string $model, array $proposals, int $min, ?array $written, ?string $error): int
    {
        if (! $precision->hasPolicyColumn()) {
            $table = (new $model)->getTable();

            $this->line(sprintf(
                'Note: [%s] has no spam_profile column, so every row counts under the default policy. Add it with: php artisan form-shield:columns %s --upgrade',
                $table,
                $table,
            ));
        }

        if ($proposals === []) {
            $this->line(sprintf(
                'No changes proposed: nothing measured at %d or more reviewed rows has moved out of range. Label more submissions, or lower --min-reviewed.',
                $min,
            ));

            return self::SUCCESS;
        }

        $this->newLine();
        $this->line(sprintf('Proposed changes, from the last %d days (at least %d reviewed rows each):', $precision->days(), $min));

        $current = null;

        foreach ($proposals as $proposal) {
            if ($proposal['policy'] !== $current) {
                $current = $proposal['policy'];
                $this->newLine();
                $this->line(sprintf('<comment>[%s]</comment>', $current));
            }

            $this->line(sprintf(
                '  %s: %s -> %s   precision %.1f%% over %d reviewed',
                implode('.', $proposal['path']),
                self::show($proposal['from']),
                self::show($proposal['to']),
                $proposal['precision'] * 100,
                $proposal['reviewed'],
            ));
        }

        $this->newLine();

        if ($error !== null) {
            $this->error($error);

            return self::FAILURE;
        }

        if ($written !== null) {
            $this->info(sprintf('Wrote %d change(s) to [%s].', count($proposals), ConfigUpgrader::OVERRIDES));
            $this->line(sprintf('The previous file is saved as [%s]. Run `php artisan config:clear` to apply.', $written['backup']));

            return self::SUCCESS;
        }

        $this->line(sprintf('Nothing was changed. Re-run with --write to put these in [%s].', ConfigUpgrader::OVERRIDES));

        return self::SUCCESS;
    }

    /** @param int|string|list<string> $value */
    private static function show(int|string|array $value): string
    {
        return is_array($value) ? '['.implode(', ', $value).']' : (string) $value;
    }

    /**
     * @param  Proposal  $proposal
     * @return array<string, mixed>
     */
    private function jsonRow(array $proposal): array
    {
        return [
            'policy' => $proposal['policy'],
            'key' => implode('.', $proposal['path']),
            'from' => $proposal['from'],
            'to' => $proposal['to'],
            'precision' => $proposal['precision'],
            'reviewed' => $proposal['reviewed'],
            'reason' => $proposal['reason'],
        ];
    }

    /**
     * Lay the proposals over the overrides file, after saving a copy of it.
     *
     * @param  list<Proposal>  $proposals
     * @return array{backup: string}|null Null, with `$writeError` set, when nothing was written.
     */
    private function write(array $proposals): ?array
    {
        $overridesPath = base_path(ConfigUpgrader::OVERRIDES);
        $configPath = config_path('form-shield.php');

        if (! is_file($overridesPath) || ! is_file($configPath) || ! ConfigUpgrader::isUpgraded((string) file_get_contents($configPath))) {
            $this->writeError = sprintf(
                'Not written: this app has no [%1$s] that config/form-shield.php loads. '
                .'Tune never edits config/form-shield.php. To wire one: create [%1$s] beside composer.json, returning an array of the settings to override, '
                ."and end config/form-shield.php with: \$config = [...]; return is_file(\$file = __DIR__.'/../%1\$s') ? "
                .'\Itxshakil\FormShield\Support\ConfigOverlay::apply($config, require $file) : $config; '
                .'Then run this again, or apply the changes above by hand.',
                ConfigUpgrader::OVERRIDES,
            );

            return null;
        }

        try {
            $source = (string) file_get_contents($overridesPath);
            $current = (static fn (): mixed => require $overridesPath)();

            if (! is_array($current)) {
                $this->writeError = sprintf('Not written: [%s] does not return an array.', ConfigUpgrader::OVERRIDES);

                return null;
            }

            $merged = $current;
            $expected = [];

            foreach ($proposals as $proposal) {
                $merged = self::set($merged, $proposal['path'], $proposal['to']);
                $expected[implode("\0", $proposal['path'])] = $proposal;
            }

            $rendered = (new ConfigUpgrader)->renderOverrides($merged, $source);
        } catch (Throwable $e) {
            $this->writeError = 'Not written: could not read the overrides file: '.$e->getMessage();

            return null;
        }

        $problem = $this->verify($rendered, array_values($expected));

        if ($problem !== null) {
            $this->writeError = $problem;

            return null;
        }

        $backup = $this->backupPath();

        if ((! is_dir(dirname($backup)) && ! mkdir(dirname($backup), 0755, true))
            || file_put_contents($backup, $source) === false
            || file_put_contents($overridesPath, $rendered) === false) {
            $this->writeError = 'Not written: could not save the backup or the overrides file. Check the permissions on storage/app/ and the project root.';

            return null;
        }

        return ['backup' => 'storage/app/form-shield/'.basename($backup)];
    }

    /**
     * Loads the rendered file and checks it holds what was proposed. A value
     * bound to `env()` keeps its call when the file is rewritten, and would
     * silently ignore the change.
     *
     * @param  list<Proposal>  $proposals
     */
    private function verify(string $rendered, array $proposals): ?string
    {
        $file = tempnam(sys_get_temp_dir(), 'fs-tune');

        if ($file === false || file_put_contents($file, $rendered) === false) {
            return 'Not written: could not check the new overrides file.';
        }

        try {
            $loaded = (static fn (): mixed => require $file)();
        } catch (Throwable $e) {
            return 'Not written: the new overrides file does not load: '.$e->getMessage();
        } finally {
            unlink($file);
        }

        foreach ($proposals as $proposal) {
            if (self::get($loaded, $proposal['path']) !== $proposal['to']) {
                return sprintf('Not written: [%s] is set through env() in the overrides file, so it cannot be changed here. Edit it by hand.', implode('.', $proposal['path']));
            }
        }

        return null;
    }

    /** A copy beside the upgrade tool's own backup, never over an earlier one. */
    private function backupPath(): string
    {
        $stamp = Carbon::now()->format('Ymd-His');
        $base = storage_path('app/form-shield/form-shield.v1-overrides.backup-'.$stamp);
        $path = $base.'.php';

        for ($i = 2; is_file($path); $i++) {
            $path = $base.'-'.$i.'.php';
        }

        return $path;
    }

    /**
     * @param  array<array-key, mixed>  $array
     * @param  list<string>  $path
     * @return array<array-key, mixed>
     */
    private static function set(array $array, array $path, mixed $value): array
    {
        $key = array_shift($path);

        $array[$key] = $path === [] ? $value : self::set(Value::map($array[$key] ?? null), $path, $value);

        return $array;
    }

    /** @param list<string> $path */
    private static function get(mixed $value, array $path): mixed
    {
        foreach ($path as $key) {
            if (! is_array($value) || ! array_key_exists($key, $value)) {
                return null;
            }

            $value = $value[$key];
        }

        return $value;
    }
}
