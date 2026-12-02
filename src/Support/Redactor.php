<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

/**
 * The one set of rules for what leaves a submission's raw input: the log
 * payload and the event snapshot both go through here.
 */
final class Redactor
{
    private const ALWAYS_REDACTED = ['_token', '_method'];

    private const MAX_STRING = 10000;

    /**
     * Scalars and nested arrays only, so uploaded files and objects never
     * escape as anything but a type placeholder. Redacted keys are dropped at
     * any depth, so `user[password]` is dropped like `password`.
     *
     * @return array<array-key, mixed>
     */
    public static function payload(Submission $submission, Policy $policy): array
    {
        $redact = array_map('mb_strtolower', [
            ...self::ALWAYS_REDACTED,
            ...Value::strings(config('form-shield.store.redact')),
            $policy->field('honeypot'),
            $policy->field('timestamp'),
            $policy->field('js'),
            $policy->field('behaviour'),
        ]);

        /** @var array<array-key, mixed> */
        return self::clean($submission->all(), $redact);
    }

    /** @param list<string> $redact */
    private static function clean(mixed $value, array $redact): mixed
    {
        if (is_array($value)) {
            $cleaned = [];

            foreach ($value as $key => $item) {
                if (! in_array(mb_strtolower((string) $key), $redact, true)) {
                    $cleaned[$key] = self::clean($item, $redact);
                }
            }

            return $cleaned;
        }

        if (is_string($value)) {
            return mb_substr($value, 0, self::MAX_STRING);
        }

        return is_scalar($value) || $value === null ? $value : '['.get_debug_type($value).']';
    }
}
