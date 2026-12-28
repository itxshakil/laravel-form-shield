<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Laravel\SerializableClosure\SerializableClosure;
use Laravel\SerializableClosure\Serializers\Native;
use Laravel\SerializableClosure\Serializers\Signed;
use RuntimeException;

/**
 * Actions that wait on a quarantined record until a reviewer releases it.
 *
 * Each is stored in the `spam_held` column as `{type: 'closure'|'job',
 * payload: string, mac: string}`. The payload is a closure wrapped in
 * Laravel's SerializableClosure, or a serialised job. The MAC covers the type
 * and the payload, keyed from FORM_SHIELD_HASH_KEY (see Hasher::mac()), and is
 * checked before anything is unserialised: a column written by anything but
 * this class, a mass assignment say, is reported and never run, and the
 * entry stays held.
 *
 * @internal
 */
final class HeldActions
{
    private const PURPOSE = 'held-action';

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
     * Whether the verdict's held actions are already in the subject's care: it
     * holds them, or a reviewer decided it and they ran or were discarded.
     * Any other subject never got them (a user, an order), so the log row
     * has to keep them.
     */
    public static function areWith(Model $subject): bool
    {
        // Read from the attributes: a model that has no such column may be strict about it.
        $attributes = $subject->getAttributes();

        return isset($attributes['reviewed_at']) || ! in_array($attributes['spam_held'] ?? null, [null, '', '[]', 'null'], true);
    }

    /**
     * @param  list<Closure(): mixed|ShouldQueue>  $actions
     * @return list<array{type: string, payload: string, mac: string}>
     */
    public static function encode(array $actions): array
    {
        return array_map(static function (Closure|ShouldQueue $action): array {
            [$type, $payload] = $action instanceof Closure
                ? ['closure', serialize(new SerializableClosure($action))]
                : ['job', serialize($action)];

            return ['type' => $type, 'payload' => $payload, 'mac' => self::mac($type, $payload)];
        }, $actions);
    }

    /**
     * Run one stored action: a closure is called, a job is dispatched.
     * Returns false for an entry whose signature doesn't verify: it is
     * reported and not run. An action that throws is left to the caller.
     *
     * @param  array<mixed>  $entry
     */
    public static function run(array $entry): bool
    {
        $type = Value::string($entry['type'] ?? null);
        $payload = Value::string($entry['payload'] ?? null);
        $mac = Value::string($entry['mac'] ?? null);

        if ($mac === '' || ! hash_equals(self::mac($type, $payload), $mac)) {
            report(new RuntimeException('A held action failed its signature check and was skipped: the spam_held column was not written by Form Shield.'));

            return false;
        }

        // A closure's outer object is known; a job's class graph is the app's own.
        $value = $type === 'closure'
            ? unserialize($payload, ['allowed_classes' => [SerializableClosure::class, Signed::class, Native::class]])
            : unserialize($payload);

        if ($type === 'closure' && $value instanceof SerializableClosure) {
            $value->getClosure()();

            return true;
        }

        if ($type === 'job' && $value instanceof ShouldQueue) {
            dispatch($value);

            return true;
        }

        throw new RuntimeException('A held action could not be restored.');
    }

    public static function flush(): void
    {
        self::$warned = false;
    }

    private static function mac(string $type, string $payload): string
    {
        return Hasher::mac($type."\0".$payload, self::PURPOSE);
    }
}
