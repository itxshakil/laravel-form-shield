<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use Psr\Http\Message\StreamInterface;
use RuntimeException;

/**
 * An in-memory response sink that refuses to grow past a byte cap.
 *
 * Guzzle's cURL handler writes the body here as it arrives. Past the cap,
 * write() reports zero bytes written, cURL aborts the transfer, and the
 * fetch fails: an oversized response is never downloaded in full.
 *
 * @internal
 */
final class LimitedSink implements StreamInterface
{
    private string $buffer = '';

    private int $position = 0;

    private bool $exceeded = false;

    public function __construct(private readonly int $cap) {}

    /** Whether a write was refused for passing the cap. */
    public function exceeded(): bool
    {
        return $this->exceeded;
    }

    public function write(string $string): int
    {
        if ($this->exceeded || strlen($this->buffer) + strlen($string) > $this->cap) {
            $this->exceeded = true;

            return 0;
        }

        $this->buffer .= $string;
        $this->position = strlen($this->buffer);

        return strlen($string);
    }

    public function __toString(): string
    {
        return $this->buffer;
    }

    public function close(): void {}

    public function detach()
    {
        return null;
    }

    public function getSize(): int
    {
        return strlen($this->buffer);
    }

    public function tell(): int
    {
        return $this->position;
    }

    public function eof(): bool
    {
        return $this->position >= strlen($this->buffer);
    }

    public function isSeekable(): bool
    {
        return true;
    }

    public function seek(int $offset, int $whence = SEEK_SET): void
    {
        $position = match ($whence) {
            SEEK_SET => $offset,
            SEEK_CUR => $this->position + $offset,
            SEEK_END => strlen($this->buffer) + $offset,
            default => -1,
        };

        if ($position < 0 || $position > strlen($this->buffer)) {
            throw new RuntimeException('Cannot seek to that position.');
        }

        $this->position = $position;
    }

    public function rewind(): void
    {
        $this->position = 0;
    }

    public function isWritable(): bool
    {
        return true;
    }

    public function isReadable(): bool
    {
        return true;
    }

    public function read(int $length): string
    {
        $chunk = substr($this->buffer, $this->position, max(0, $length));
        $this->position += strlen($chunk);

        return $chunk;
    }

    public function getContents(): string
    {
        return $this->read(strlen($this->buffer) - $this->position);
    }

    public function getMetadata(?string $key = null)
    {
        return $key === null ? [] : null;
    }
}
