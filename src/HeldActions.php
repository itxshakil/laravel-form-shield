<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Support\Value;
use Laravel\SerializableClosure\SerializableClosure;
use RuntimeException;

/**
 * Actions that wait on a quarantined record until a reviewer releases it.
 *
 * Each is stored in the `spam_held` column as `{type: 'closure'|'job',
 * payload: string}`. Closures go through Laravel's SerializableClosure, signed
 * with the app key, so a tampered column can't run arbitrary code. Jobs are
 * serialised with `serialize()` and dispatched on release.
 *
 * @internal
 */
final class HeldActions
{
    private static bool $warned = false;

    /**
     * Write the verdict's held actions onto a record that is about to be saved.
     * When the table has no `spam_held` column they can't be kept: dropped with
     * one warning per process.
     */
    public static function attach(Model $record, Verdict $verdict): void
    {
        $actions = $verdict->heldActions();

        if ($actions === []) {
            return;
        }

        if (! ColumnProbe::has($record, 'spam_held')) {
            if (! self::$warned) {
                self::$warned = true;
                Log::warning('Form Shield dropped a held action (Verdict::unlessSpam) because the table has no spam_held column. Run the 2.0 upgrade migration: php artisan vendor:publish --tag=form-shield-v2-migration && php artisan migrate');
            }

            return;
        }

        $record->forceFill(['spam_held' => self::encode($actions)]);
    }

    /**
     * @param  list<Closure(): mixed|ShouldQueue>  $actions
     * @return list<array{type: string, payload: string}>
     */
    public static function encode(array $actions): array
    {
        return array_map(
            static fn (Closure|ShouldQueue $action): array => $action instanceof Closure
                ? ['type' => 'closure', 'payload' => serialize(new SerializableClosure($action))]
                : ['type' => 'job', 'payload' => serialize($action)],
            $actions,
        );
    }

    /**
     * Run one stored action: a closure is called, a job is dispatched.
     *
     * @param  array<mixed>  $entry
     */
    public static function run(array $entry): void
    {
        $payload = Value::string($entry['payload'] ?? null);
        $value = unserialize($payload);

        if ($value instanceof SerializableClosure) {
            $value->getClosure()();

            return;
        }

        if ($value instanceof ShouldQueue) {
            dispatch($value);

            return;
        }

        throw new RuntimeException('A held action could not be restored.');
    }

    public static function flush(): void
    {
        self::$warned = false;
    }
}
