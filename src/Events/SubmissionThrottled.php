<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Events;

/**
 * Dispatched when the rate caps turn a request away, from the middleware or
 * the inspector. It carries no input: a throttled request was never judged.
 */
final class SubmissionThrottled
{
    public function __construct(
        public readonly string $profile,
        public readonly int $retryAfter,
        public readonly ?string $ipHash,
    ) {}
}
