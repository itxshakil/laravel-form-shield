<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Content;

use Normalizer;

/**
 * A 64-bit locality-sensitive fingerprint of a message: messages that share
 * most of their wording land a few bits apart, so a campaign that rewrites
 * its template a little for each target still groups together.
 *
 * The message is normalised first: composed (NFC) and lowercased, with every
 * address, link and number replaced by a placeholder, since those are what a campaign changes
 * from one target to the next. Each word 3-shingle then votes on the 64 bits.
 */
final class SimHash
{
    public const BITS = 64;

    /** The most characters (code points) of a message that are fingerprinted. */
    public const MAX_LENGTH = 20_000;

    /**
     * Ordered by how specific the match is: an email address holds a domain,
     * and a domain may hold digits. The email and domain patterns start only
     * where a run begins, and their quantifiers are possessive where giving
     * back can't help, so a long run that never matches costs linear time.
     */
    private const PLACEHOLDERS = [
        '~(?<![^\s@])[^\s@]++@[^\s@]+\.[^\s@]+~u' => ' xemail ',
        '~(?:https?://|www\.)\S++~u' => ' xlink ',
        '~(?<![\pL\pN\p{Mn}\p{Pc}-])(?<![\pL\pN-]\.)-*+[\pL\pN][\pL\pN-]*+(?:\.[\pL\pN-]++)*\.\pL{2,}+(?:/\S*+)?~u' => ' xlink ',
        '~\pN++(?:[.,:/-]\pN++)*+~u' => ' xnum ',
    ];

    /** The 64-bit fingerprint as 16 hex digits. */
    public static function of(string $text): string
    {
        $votes = array_fill(0, self::BITS, 0);

        foreach (self::shingles($text) as $shingle) {
            $hash = self::int(hash('xxh64', $shingle, true));

            for ($bit = 0; $bit < self::BITS; $bit++) {
                $votes[$bit] += ($hash >> $bit) & 1 ? 1 : -1;
            }
        }

        $fingerprint = 0;

        foreach ($votes as $bit => $vote) {
            if ($vote > 0) {
                $fingerprint |= 1 << $bit;
            }
        }

        return sprintf('%016x', $fingerprint);
    }

    /** How many of the 64 bits two fingerprints differ in. */
    public static function distance(string $a, string $b): int
    {
        $diff = (string) hex2bin($a) ^ (string) hex2bin($b);
        $bits = 0;

        foreach (str_split($diff) as $byte) {
            $bits += substr_count(decbin(ord($byte)), '1');
        }

        return $bits;
    }

    /**
     * The distinct word 3-shingles of the normalised text. Too few of them
     * and a fingerprint says little: short messages are alike by chance.
     *
     * @return list<string>
     */
    public static function shingles(string $text): array
    {
        $words = self::words($text);
        $shingles = [];

        for ($i = 0, $last = count($words) - 3; $i <= $last; $i++) {
            $shingles[$words[$i].' '.$words[$i + 1].' '.$words[$i + 2]] = true;
        }

        return array_map(strval(...), array_keys($shingles));
    }

    /** Eight bytes as a 64-bit integer, big-endian. */
    private static function int(string $bytes): int
    {
        $value = unpack('J', $bytes);

        return is_array($value) && is_int($value[1] ?? null) ? $value[1] : 0;
    }

    /**
     * The words of the first MAX_LENGTH characters. A normalisation or PCRE
     * error gives no words, and so no shingles: the message isn't grouped.
     *
     * @return list<string>
     */
    private static function words(string $text): array
    {
        $text = Normalizer::normalize(mb_substr(mb_scrub($text, 'UTF-8'), 0, self::MAX_LENGTH, 'UTF-8'), Normalizer::FORM_C);

        if (! is_string($text)) {
            return [];
        }

        $text = preg_replace(array_keys(self::PLACEHOLDERS), array_values(self::PLACEHOLDERS), mb_strtolower($text));
        $text = $text === null ? null : preg_replace('~[^\pL\pN]+~u', ' ', $text);

        if ($text === null) {
            return [];
        }

        return array_values(array_filter(explode(' ', $text), static fn (string $word): bool => $word !== ''));
    }
}
