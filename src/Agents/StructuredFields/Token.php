<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents\StructuredFields;

/**
 * An RFC 8941 Token, kept apart from a String so it serializes unquoted.
 *
 * @internal
 */
final readonly class Token
{
    public function __construct(public string $value) {}
}
