<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletes;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

/** An inquiries model with soft deletes. Its table needs a `deleted_at` column. */
final class TrashableInquiry extends Model
{
    use HasSpamVerdict;
    use SoftDeletes;

    protected $table = 'inquiries';
}
