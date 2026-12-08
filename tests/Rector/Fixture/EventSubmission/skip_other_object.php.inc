<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\EventSubmission;

final class SkipOtherObject
{
    public function handle(object $order): void
    {
        logger($order->submission);
    }
}
