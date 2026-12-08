<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Itxshakil\FormShield\Agents\KeyDirectory;

/**
 * Fetches a Web Bot Auth agent's key directory after the response, so the
 * next signed request from that agent can verify from the cache.
 *
 * One attempt: a failure is cached for five minutes, and the next signed
 * request after that queues a new fetch.
 */
final class WarmKeyDirectory implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;

    public int $tries = 1;

    /** @param  string  $agent  The agent's directory URL. */
    public function __construct(public readonly string $agent) {}

    public function handle(KeyDirectory $directory): void
    {
        $directory->refresh($this->agent);
    }
}
