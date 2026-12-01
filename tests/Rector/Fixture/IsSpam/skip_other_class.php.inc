<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

final class Comment
{
    public bool $isSpam = false;
}

final class SkipOtherClass
{
    public function flag(Comment $comment): bool
    {
        return ! $comment->isSpam && $comment->isSpam === false;
    }
}
