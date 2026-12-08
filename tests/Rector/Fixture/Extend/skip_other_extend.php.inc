<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\Extend;

use Itxshakil\FormShield\Profile;

final class SkipOtherExtend
{
    public function register(\Illuminate\Support\Collection $macros): void
    {
        $macros->extend('x', fn (string $a, Profile $b) => true);
    }
}
