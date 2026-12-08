<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

final class OldLead extends Model
{
    use HasSpamVerdict;

    protected $table = 'old_leads';

    protected $guarded = [];
}
