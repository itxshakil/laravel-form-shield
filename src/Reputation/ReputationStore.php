<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Reputation;

use DateTimeInterface;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Lottery;
use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Enums\SpamSource;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\PolicyRegistry;
use Itxshakil\FormShield\Storage\SubmissionRecorder;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\EmailDomain;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Throwable;

/**
 * Local reputation, learned from review labels.
 *
 * Each reviewed record adds a spam or a ham count to every identifier it
 * carries: its `ip`, `network`, `email`, `email_domain`, the `url_host` of
 * each link in its message, and its campaign `fingerprint`. The counts live in
 * `form_shield_reputation` under keyed hashes (see Hasher), never raw values,
 * in rows whose `policy` is null, apart from the rows the `campaign` signal
 * keeps per policy.
 *
 * A key's score is `spam - ham`, halved every `reputation.half_life_days`
 * (30). Counts are stored decayed to their `updated_at`, and decayed again on
 * every read and write.
 *
 * Only a reviewer's label teaches. Labelling a record again with the same
 * label changes nothing, and flipping it takes back what is left of the old
 * label (decayed since `reviewed_at`) before adding the new one.
 *
 * A row whose decayed spam and ham have both faded under 0.05 is deleted,
 * on about one label in a hundred, so the table needs no scheduled job.
 *
 * Until the table exists, nothing is learned or read.
 */
final class ReputationStore
{
    public const KINDS = ['ip', 'network', 'email', 'email_domain', 'url_host', 'fingerprint'];

    public const HALF_LIFE_DAYS = 30;

    /** A message with more links than this teaches its first ones only. */
    private const MAX_HOSTS = 20;

    /** Beyond ten half-lives, less than a thousandth of a count is left. */
    private const READ_HALF_LIVES = 10;

    /** The most labelled fingerprints one lookup reads: the most recently labelled. */
    public const MAX_SCAN = 1000;

    /** A row whose decayed spam and ham are both under this is pruned. */
    public const PRUNE_BELOW = 0.05;

    /** How many times a label's transaction is tried when it deadlocks. */
    private const ATTEMPTS = 3;

    /** One write in this many prunes, on its way out. */
    private const PRUNE_ODDS = 100;

    /** The most rows one prune deletes. */
    private const PRUNE_BATCH = 1000;

    /** Rows with a count of 2^20 or more are never pruned: they take years to fade. */
    private const PRUNE_MAX_BITS = 20;

    public function __construct(
        private readonly DatabaseManager $db,
        private readonly Config $config,
        private readonly PolicyRegistry $policies,
    ) {}

    /**
     * Learn from a review label. Pass the record as it was before the label
     * is applied: its review state says whether this label is new, the same
     * as before, or a change of mind. Call it outside the review's own
     * transaction (HasSpamVerdict runs it once the review commits).
     */
    public function learn(Model $record, bool $spam): void
    {
        if (! ColumnProbe::hasTable(null, ReputationTable::NAME)) {
            return;
        }

        $attributes = $record->getAttributes();
        $source = $attributes['spam_source'] ?? null;
        $reviewedAt = $attributes['reviewed_at'] ?? null;
        $wasReviewed = $reviewedAt !== null || Value::string($source instanceof SpamSource ? $source->value : $source) === SpamSource::Reviewer->value;
        $wasSpam = (bool) ($attributes['is_spam'] ?? false);

        if ($wasReviewed && $wasSpam === $spam) {
            return;
        }

        $now = Carbon::now();
        $reviewed = $record->getAttribute('reviewed_at');
        $taken = match (true) {
            ! $wasReviewed => 0.0,
            $reviewed instanceof DateTimeInterface => $this->decay(1.0, Carbon::instance($reviewed), $now),
            default => 1.0,
        };

        $connection = $this->db->connection();

        $identifiers = $this->identifiers($record);

        // One transaction, reads included. The kinds come in a fixed order and
        // the keys of each are sorted, so two labels lock shared rows in the
        // same order. A deadlock is retried.
        $connection->transaction(function () use ($connection, $identifiers, $spam, $taken, $now): void {
            foreach ($identifiers as $kind => $values) {
                sort($values, SORT_STRING);

                foreach ($values as $key) {
                    $this->count($connection, $kind, $key, $spam, $taken, $now);
                }
            }
        }, self::ATTEMPTS);

        Lottery::odds(1, self::PRUNE_ODDS)->winner(fn () => $this->prune($connection, $now))->choose();
    }

    /**
     * Delete up to PRUNE_BATCH learned rows whose decayed spam and ham are
     * both under PRUNE_BELOW. Decay can't be computed portably in SQL, so
     * the rows are matched by size and age instead: a count under 2^n, last
     * written more than n + log2(1 / PRUNE_BELOW) half-lives ago, has decayed
     * under PRUNE_BELOW. Every row matched has faded, so a prune never
     * stalls on old rows that have not; a row is pruned at most one
     * half-life after it fades. In its own transaction: a failure is
     * reported, rolls back alone, and never undoes the label.
     */
    private function prune(ConnectionInterface $connection, Carbon $now): void
    {
        $halfLife = $this->halfLife() * 86400;
        $fadeHalfLives = log(1 / self::PRUNE_BELOW, 2);

        try {
            $connection->transaction(function () use ($connection, $now, $halfLife, $fadeHalfLives): void {
                $faded = $connection->table(ReputationTable::NAME)
                    ->whereNull('policy')
                    ->where(static function (Builder $query) use ($now, $halfLife, $fadeHalfLives): void {
                        for ($bits = 0; $bits <= self::PRUNE_MAX_BITS; $bits++) {
                            $before = $now->copy()->subSeconds((int) ceil(($bits + $fadeHalfLives) * $halfLife));
                            $below = 2 ** $bits;

                            $query->orWhere(static fn (Builder $query): Builder => $query
                                ->where('updated_at', '<', $before)
                                ->where('spam', '<', $below)
                                ->where('ham', '<', $below));
                        }
                    })
                    ->orderBy('id')
                    ->limit(self::PRUNE_BATCH)
                    ->pluck('id')
                    ->all();

                if ($faded !== []) {
                    $connection->table(ReputationTable::NAME)->whereIn('id', $faded)->delete();
                }
            });
        } catch (Throwable $e) {
            report($e);
        }
    }

    /**
     * The keyed identifiers of a submission, by kind, the same way they are
     * learned. The fingerprint is left out: it is compared by distance.
     *
     * @return array<string, list<string>>
     */
    public function keysFor(Submission $submission, Policy $policy): array
    {
        $ip = $submission->ip();
        $emails = $policy->emails($submission);
        $domains = array_filter(array_map(EmailDomain::of(...), $emails));

        return [
            'ip' => $ip !== null && $ip !== '' ? [Hasher::ip($ip)] : [],
            'network' => $ip !== null && $ip !== '' ? [Hasher::network($ip, $policy)] : [],
            'email' => array_values(array_unique(array_map(Hasher::email(...), $emails))),
            'email_domain' => array_values(array_unique(array_map(Hasher::domain(...), $domains))),
            'url_host' => array_map(Hasher::domain(...), self::hosts($policy->message($submission))),
        ];
    }

    /**
     * The decayed score of each kind: the highest of its keys. A stored
     * fingerprint counts when it is within `$maxDistance` bits of
     * `$fingerprint`; of those, at most `$maxScan` of the most recently
     * labelled are read. One query for the keys, one for the fingerprints.
     *
     * @param  array<string, list<string>>  $keys
     * @return array<string, float>
     */
    public function scores(array $keys, ?string $fingerprint, int $maxDistance, int $maxScan = self::MAX_SCAN): array
    {
        $keys = array_filter($keys);

        if (($keys === [] && $fingerprint === null) || ! ColumnProbe::hasTable(null, ReputationTable::NAME)) {
            return [];
        }

        $now = Carbon::now();
        $connection = $this->db->connection();
        $rows = [];

        if ($keys !== []) {
            $rows = $connection->table(ReputationTable::NAME)
                ->whereNull('policy')
                ->where(static function (Builder $query) use ($keys): void {
                    foreach ($keys as $kind => $values) {
                        $query->orWhere(static fn (Builder $query): Builder => $query->where('kind', $kind)->whereIn('key', $values));
                    }
                })
                ->get(['kind', 'key', 'spam', 'ham', 'updated_at'])
                ->all();
        }

        if ($fingerprint !== null) {
            $rows = [...$rows, ...$connection->table(ReputationTable::NAME)
                ->whereNull('policy')
                ->where('kind', 'fingerprint')
                ->where('seen_at', '>=', $now->copy()->subDays(self::READ_HALF_LIVES * $this->halfLife()))
                ->orderByDesc('seen_at')
                ->orderByDesc('id')
                ->limit(max(1, $maxScan))
                ->get(['kind', 'key', 'spam', 'ham', 'updated_at'])
                ->all()];
        }

        $sums = [];

        foreach ($rows as $row) {
            $kind = Value::string($row->kind);
            $key = Value::string($row->key);

            if ($kind === 'fingerprint' && ($fingerprint === null || SimHash::distance($fingerprint, $key) > $maxDistance)) {
                continue;
            }

            $sums[$kind][$key] = ($sums[$kind][$key] ?? 0.0)
                + $this->decay(Value::float($row->spam) - Value::float($row->ham), $this->updatedAt($row->updated_at, $now), $now);
        }

        return array_map(static fn (array $scores): float => max($scores), $sums);
    }

    /**
     * The hosts of the links in a text, lowercased and without `www.`.
     *
     * @return list<string>
     */
    public static function hosts(string $text): array
    {
        preg_match_all('~(?:https?://|www\.)[^\s<>"\'()\[\]{}]+~i', $text, $matches);

        $hosts = [];

        foreach ($matches[0] as $link) {
            $host = parse_url(preg_match('~^https?://~i', $link) === 1 ? $link : 'http://'.$link, PHP_URL_HOST);
            $host = is_string($host) ? mb_strtolower(rtrim($host, '.')) : '';
            $host = str_starts_with($host, 'www.') ? substr($host, 4) : $host;

            if (str_contains($host, '.') && filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) !== false) {
                $hosts[$host] = true;
            }
        }

        return array_slice(array_keys($hosts), 0, self::MAX_HOSTS);
    }

    /** Add the label to one key, and take back what is left of the label it replaces. */
    private function count(ConnectionInterface $connection, string $kind, string $key, bool $spam, float $taken, Carbon $now): void
    {
        // No unique index on (kind, key): two first labels at once can each
        // insert a row. Reads sum them, and the next write folds them into one.
        $rows = $connection->table(ReputationTable::NAME)
            ->where('kind', $kind)
            ->where('key', $key)
            ->whereNull('policy')
            ->orderBy('id')
            ->lockForUpdate()
            ->get(['id', 'spam', 'ham', 'updated_at']);

        $counts = ['spam' => 0.0, 'ham' => 0.0];

        foreach ($rows as $row) {
            $updated = $this->updatedAt($row->updated_at, $now);
            $counts['spam'] += $this->decay(Value::float($row->spam), $updated, $now);
            $counts['ham'] += $this->decay(Value::float($row->ham), $updated, $now);
        }

        [$added, $replaced] = $spam ? ['spam', 'ham'] : ['ham', 'spam'];
        $counts[$replaced] = max(0.0, $counts[$replaced] - $taken);
        $counts[$added] += 1.0;

        $first = $rows->first();

        if ($first === null) {
            $connection->table(ReputationTable::NAME)->insert([
                'kind' => $kind,
                'key' => $key,
                'spam' => $counts['spam'],
                'ham' => $counts['ham'],
                'seen_at' => $now,
                'updated_at' => $now,
            ]);

            return;
        }

        $connection->table(ReputationTable::NAME)->where('id', $first->id)->update([
            'spam' => $counts['spam'],
            'ham' => $counts['ham'],
            'seen_at' => $now,
            'updated_at' => $now,
        ]);

        if ($rows->count() > 1) {
            $connection->table(ReputationTable::NAME)->whereIn('id', $rows->skip(1)->pluck('id')->all())->delete();
        }
    }

    /**
     * Every identifier a record still holds, by kind: raw values hashed,
     * stored hashes as they are, and the hashes of the log rows linked to it.
     *
     * @return array<string, list<string>>
     */
    private function identifiers(Model $record): array
    {
        $attributes = $record->getAttributes();
        $policy = $this->policies->resolve(
            Value::string($attributes['spam_profile'] ?? null) ?: Value::string($attributes['profile'] ?? null, 'default'),
            Value::map($this->config->get('form-shield')),
        );

        $data = array_filter($attributes, is_string(...));
        unset($data['payload']);
        $ip = Value::string($attributes['ip'] ?? null);

        $keys = $this->keysFor(Submission::fromArray([...$data, ...$this->payload($record)], $ip === '' ? null : $ip), $policy);

        foreach ([$attributes, ...$this->linkedLogRows($record)] as $row) {
            foreach (['ip' => 'ip_hash', 'network' => 'network_hash', 'email' => 'email_hash'] as $kind => $column) {
                $hash = Value::string($row[$column] ?? null);

                if ($hash !== '') {
                    $keys[$kind][] = $hash;
                }
            }
        }

        $campaign = Value::string($attributes['spam_campaign'] ?? null);
        $keys['fingerprint'] = strlen($campaign) === 16 && ctype_xdigit($campaign) ? [$campaign] : [];

        return array_map(static fn (array $values): array => array_values(array_unique($values)), $keys);
    }

    /**
     * The logged input, for the email and message it holds. A payload that
     * no longer decrypts (APP_KEY rotated without the old key in
     * APP_PREVIOUS_KEYS) is reported and skipped.
     *
     * @return array<array-key, mixed>
     */
    private function payload(Model $record): array
    {
        if (! array_key_exists('payload', $record->getAttributes())) {
            return [];
        }

        try {
            $payload = $record->getAttribute('payload');
        } catch (Throwable $e) {
            report($e);

            return [];
        }

        return is_array($payload) ? $payload : [];
    }

    /**
     * The hashed identifiers of the built-in log rows linked to an app's
     * record with `FormShield::record($request, $verdict, $record)`: an app
     * table rarely keeps the address itself.
     *
     * @return list<array<string, mixed>>
     */
    private function linkedLogRows(Model $record): array
    {
        if ($record instanceof ShieldSubmission || $record->getKey() === null) {
            return [];
        }

        $class = app(SubmissionRecorder::class)->modelClass();
        $log = new $class;

        if (! ColumnProbe::has($log, 'ip_hash')) {
            return [];
        }

        return array_values($log->newQuery()
            ->where('subject_type', $record->getMorphClass())
            ->where('subject_id', $record->getKey())
            ->get(['ip_hash', 'network_hash', 'email_hash'])
            ->map(static fn (Model $row): array => $row->getAttributes())
            ->all());
    }

    private function decay(float $value, Carbon $since, Carbon $now): float
    {
        $days = max(0, $now->getTimestamp() - $since->getTimestamp()) / 86400;

        return $value * 0.5 ** ($days / $this->halfLife());
    }

    private function halfLife(): int
    {
        return max(1, Value::int($this->config->get('form-shield.reputation.half_life_days'), self::HALF_LIFE_DAYS));
    }

    private function updatedAt(mixed $value, Carbon $now): Carbon
    {
        return is_string($value) || $value instanceof DateTimeInterface ? Carbon::parse($value) : $now;
    }
}
