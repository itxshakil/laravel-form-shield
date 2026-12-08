<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

/** A base model that uses the trait, for an app model that extends it. */
abstract class BaseInquiry extends Model
{
    use HasSpamVerdict;

    protected $table = 'inquiries';

    /** @var list<string> */
    protected $fillable = ['name', 'email', 'message'];
}
