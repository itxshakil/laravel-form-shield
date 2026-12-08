<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Privacy;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\DatabaseManager;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder as QueryBuilder;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Database\SpamColumns;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\PolicyRegistry;
use Itxshakil\FormShield\Storage\SubmissionRecorder;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Throwable;

/**
 * Finds, exports and erases what Form Shield holds about one email address,
 * for form-shield:privacy:export and form-shield:privacy:erase.
 *
 * The address is matched the way it was stored: by its keyed hash
 * (`Hasher::email`), and by the raw value where a row still keeps one
 * (`store.raw_identifiers`, or a row from 1.x).
 *
 *   - Built-in log rows are exported whole and erased by deleting them.
 *   - Rows of an app model are matched on its email columns, and through the
 *     log rows linked to them. Only the spam columns are exported, and erase
 *     resets those columns, never deleting the app's own record.
 *   - Reputation rows of kind `email` under the address's hash are exported
 *     and deleted. Domain rows are shared with every sender at the domain,
 *     so they stay.
 *
 * @internal
 */
final class PersonalData
{
    /**
     * What erase writes to an app model's spam columns: null, or the column's
     * default where it can't be null. `spam_profile` is kept: it names the
     * form, not the person.
     */
    private const CLEARED = [
        'is_spam' => false,
        'spam_reason' => null,
        'spam_score' => 0,
        'spam_signals' => null,
        'spam_source' => 'detector',
        'reviewed_at' => null,
        'reviewed_by' => null,
        'spam_action' => null,
        'spam_actor' => null,
        'spam_campaign' => null,
        'spam_held' => null,
    ];

    private readonly string $email;

    private readonly string $hash;

    public function __construct(
        string $email,
        private readonly SubmissionRecorder $recorder,
        private readonly DatabaseManager $db,
        private readonly Config $config,
        private readonly PolicyRegistry $policies,
    ) {
        $this->email = mb_strtolower(trim($email));
        $this->hash = Hasher::email($this->email);
    }

    public static function for(string $email): self
    {
        return new self($email, app(SubmissionRecorder::class), app(DatabaseManager::class), app(Config::class), app(PolicyRegistry::class));
    }

    public function hash(): string
    {
        return $this->hash;
    }

    /**
     * The address's built-in log rows, as arrays. A payload that no longer
     * decrypts is reported, and left out with `payload_unreadable` set.
     *
     * @return list<array<string, mixed>>
     */
    public function logRows(): array
    {
        $query = $this->logQuery();

        if ($query === null) {
            return [];
        }

        $rows = [];

        foreach ($query->orderBy('id')->get() as $row) {
            $data = $row->setHidden(['payload', 'spam_held'])->toArray();

            try {
                $data['payload'] = $row->getAttribute('payload');
            } catch (Throwable $e) {
                report($e);
                $data['payload'] = null;
                $data['payload_unreadable'] = true;
            }

            $rows[] = $data;
        }

        return $rows;
    }

    /**
     * The spam columns of the address's rows in an app model.
     *
     * @param  class-string<Model>  $model
     * @param  list<string>  $columns  The email columns to match; empty for every `inputs.email` key.
     * @return list<array<string, mixed>>
     */
    public function modelRows(string $model, array $columns = []): array
    {
        $instance = new $model;
        // Held actions are signed, serialised code, not data about the sender.
        $visible = [$instance->getKeyName(), ...array_diff($this->spamColumns($instance), ['spam_held'])];

        $createdAt = $instance->usesTimestamps() ? $instance->getCreatedAtColumn() : null;

        if ($createdAt !== null) {
            $visible[] = $createdAt;
        }

        return array_values($this->modelQuery($model, $columns)
            ->orderBy($instance->getKeyName())
            ->get()
            ->map(static fn (Model $row): array => $row->setVisible($visible)->toArray())
            ->all());
    }

    /** @return list<array<string, mixed>> */
    public function reputationRows(): array
    {
        $query = $this->reputationQuery();

        return $query === null ? [] : array_values($query
            ->orderBy('id')
            ->get(['kind', 'key', 'spam', 'ham', 'policy', 'seen_at', 'updated_at'])
            ->map(static fn (object $row): array => Value::map((array) $row))
            ->all());
    }

    /**
     * Erase what is held about the address, and say how many rows changed.
     *
     * The app models go first: their rows are found partly through the log
     * rows linked to them, which are deleted next. Their spam columns are
     * reset without model events, so no re-score is queued.
     *
     * @param  list<class-string<Model>>  $models
     * @param  list<string>  $columns  The email columns to match on the models; empty for every `inputs.email` key.
     * @return array{models: array<class-string<Model>, int>, log: int, reputation: int}
     */
    public function erase(array $models, array $columns = []): array
    {
        $cleared = [];

        foreach ($models as $model) {
            $values = array_intersect_key(self::CLEARED, array_flip($this->spamColumns(new $model)));
            $cleared[$model] = $this->modelQuery($model, $columns)->toBase()->update($values);
        }

        return [
            'models' => $cleared,
            'log' => $this->logQuery()?->toBase()->delete() ?? 0,
            'reputation' => $this->reputationQuery()?->delete() ?? 0,
        ];
    }

    /** @return Builder<ShieldSubmission>|null Null when the log table doesn't exist. */
    private function logQuery(): ?Builder
    {
        $class = $this->recorder->modelClass();
        $log = new $class;

        if (! ColumnProbe::hasTable($log->getConnectionName(), $log->getTable())) {
            return null;
        }

        $hashed = ColumnProbe::has($log, 'email_hash');
        $raw = $this->rawMatches($log, 'email');

        return $class::query()->withoutGlobalScopes()->where(function (Builder $query) use ($log, $hashed, $raw): void {
            $query->whereIn($log->getQualifiedKeyName(), $raw);

            if ($hashed) {
                $query->orWhere($log->qualifyColumn('email_hash'), $this->hash);
            }
        });
    }

    /**
     * @param  class-string<Model>  $model
     * @param  list<string>  $columns
     * @return Builder<Model>
     */
    private function modelQuery(string $model, array $columns): Builder
    {
        $instance = new $model;
        $columns = array_values(array_filter(
            $columns === [] ? $this->emailInputs() : $columns,
            static fn (string $column): bool => ColumnProbe::has($instance, $column),
        ));
        $keys = $this->linkedKeys($instance);

        foreach ($columns as $column) {
            $keys = [...$keys, ...$this->rawMatches($instance, $column)];
        }

        return $model::query()->withoutGlobalScopes()->whereIn($instance->getQualifiedKeyName(), array_values(array_unique($keys)));
    }

    private function reputationQuery(): ?QueryBuilder
    {
        if (! ColumnProbe::hasTable(null, ReputationTable::NAME)) {
            return null;
        }

        // Their email's counts, and the campaign fingerprints of what they sent.
        return $this->db->connection()->table(ReputationTable::NAME)
            ->where(fn (QueryBuilder $query): QueryBuilder => $query->where('kind', 'email')->where('key', $this->hash))
            ->orWhere(fn (QueryBuilder $query): QueryBuilder => $query->where('kind', 'fingerprint')->where('sender', $this->hash));
    }

    /**
     * The keys of an app model's records linked to the address's log rows.
     *
     * @return list<int|string>
     */
    private function linkedKeys(Model $instance): array
    {
        $query = $this->logQuery();

        if ($query === null) {
            return [];
        }

        return array_values(array_filter(
            $query->where('subject_type', $instance->getMorphClass())->pluck('subject_id')->all(),
            static fn (mixed $key): bool => is_int($key) || (is_string($key) && $key !== ''),
        ));
    }

    /**
     * The keys of the rows whose raw email column holds the address, in any
     * case. A case-insensitive LIKE narrows the rows in the database; each is
     * then compared exactly, since `_` and `%` in an address are LIKE wildcards.
     *
     * @return list<int|string>
     */
    private function rawMatches(Model $model, string $column): array
    {
        $keys = [];
        $rows = $model->newQuery()->withoutGlobalScopes()
            ->whereLike($model->qualifyColumn($column), $this->email, caseSensitive: false)
            ->get([$model->getKeyName(), $column]);

        foreach ($rows as $row) {
            $key = $row->getKey();

            if ((is_int($key) || is_string($key)) && mb_strtolower(Value::string($row->getAttribute($column))) === $this->email) {
                $keys[] = $key;
            }
        }

        return $keys;
    }

    /**
     * The spam columns the model's table has.
     *
     * @return list<string>
     */
    private function spamColumns(Model $model): array
    {
        return array_values(array_filter(
            [...SpamColumns::COLUMNS, ...SpamColumns::V2_COLUMNS],
            static fn (string $column): bool => ColumnProbe::has($model, $column),
        ));
    }

    /**
     * The `inputs.email` keys of every declared policy: the columns an app
     * most likely stores the address in.
     *
     * @return list<string>
     */
    private function emailInputs(): array
    {
        $config = Value::map($this->config->get('form-shield'));
        $names = array_unique(['default', ...array_map(strval(...), array_keys(Value::map($config['profiles'] ?? null))), ...$this->policies->names()]);
        $keys = [];

        foreach ($names as $name) {
            foreach ($this->policies->resolve($name, $config)->inputKeys('email') as $key) {
                $keys[$key] = true;
            }
        }

        return array_map(strval(...), array_keys($keys));
    }
}
