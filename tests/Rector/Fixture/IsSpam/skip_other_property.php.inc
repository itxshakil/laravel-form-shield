<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

final class SkipOtherProperty
{
    public function flag(object $row): bool
    {
        return ! $row->is_spam && $row->spam;
    }
}
