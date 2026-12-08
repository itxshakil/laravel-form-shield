<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use RuntimeException;

/**
 * Spam campaigns as they arrive: one template rewritten a little for each
 * target, with the site, sender, link, numbers, greeting and a few words
 * changed. Beside them, unrelated messages, some on the same topics.
 */
final class ParaphrasedSpam
{
    /** @return array<string, list<string>> Each campaign's messages, in the order they arrive. */
    public static function campaigns(): array
    {
        /** @var array<string, list<string>> */
        return self::load()['campaigns'];
    }

    /** @return list<string> */
    public static function unrelated(): array
    {
        /** @var list<string> */
        return self::load()['unrelated'];
    }

    /** @return array{campaigns: mixed, unrelated: mixed} */
    private static function load(): array
    {
        $data = json_decode((string) file_get_contents(__DIR__.'/paraphrased-spam.json'), true);

        if (! is_array($data) || ! isset($data['campaigns'], $data['unrelated'])) {
            throw new RuntimeException('tests/Fixtures/paraphrased-spam.json is not a valid fixture.');
        }

        return ['campaigns' => $data['campaigns'], 'unrelated' => $data['unrelated']];
    }
}
