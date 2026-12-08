<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

/** An app model with a global scope that a queue worker can't satisfy, as a tenant scope on the request would be. */
final class ScopedInquiry extends Model
{
    use HasSpamVerdict;

    protected $table = 'inquiries';

    /** @var list<string> */
    protected $fillable = ['name', 'email', 'message'];

    protected static function booted(): void
    {
        self::addGlobalScope('tenant', static function (Builder $query): void {
            $query->whereRaw('1 = 0');
        });
    }
}
