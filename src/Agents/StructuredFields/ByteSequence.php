<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents\StructuredFields;

/**
 * An RFC 8941 Byte Sequence, held decoded.
 *
 * @internal
 */
final readonly class ByteSequence
{
    public function __construct(public string $bytes) {}
}
