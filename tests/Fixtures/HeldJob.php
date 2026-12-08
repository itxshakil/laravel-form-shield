<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;

final class HeldJob implements ShouldQueue
{
    use Dispatchable;
    use Queueable;

    public function __construct(public readonly string $label = 'held') {}

    public function handle(): void {}
}
