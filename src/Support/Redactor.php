<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

/**
 * The one set of rules for what leaves a submission's raw input: the log
 * payload and the event snapshot both go through here, and so does the text
 * the AI classifier sends out.
 */
final class Redactor
{
    private const ALWAYS_REDACTED = ['_token', '_method'];

    private const MAX_STRING = 10000;

    /** A link with a scheme or a leading `www.`, up to whitespace or a quote. */
    private const URL = '~(?:\bhttps?://|\bwww\.)[^\s<>"\']+~iu';

    private const EMAIL = '~[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)*\.\p{L}{2,}~u';

    /** A run of digits and separators; only one with 7 or more digits is a phone number, so prices and years stay. */
    private const PHONE = '~(?<![\p{L}\p{N}])\+?\(?\d[\d\s().\-/]{5,}\d(?![\p{L}\p{N}])~u';

    private const MIN_PHONE_DIGITS = 7;

    /** A bare domain, such as `seo-deals.example`. */
    private const DOMAIN = '~[\p{L}\p{N}-]\.\p{L}{2,}~u';

    private const MAX_NAME_WORDS = 4;

    /**
     * Scalars and nested arrays only, so uploaded files and objects never
     * escape as anything but a type placeholder. Redacted keys are dropped at
     * any depth, so `user[password]` is dropped like `password`.
     *
     * @return array<array-key, mixed>
     */
    public static function payload(Submission $submission, Policy $policy): array
    {
        $redact = array_map('mb_strtolower', [
            ...self::ALWAYS_REDACTED,
            ...Value::strings(config('form-shield.store.redact')),
            $policy->field('honeypot'),
            $policy->field('timestamp'),
            $policy->field('js'),
            $policy->field('behaviour'),
        ]);

        /** @var array<array-key, mixed> */
        return self::clean($submission->all(), $redact);
    }

    /**
     * The text the AI classifier may send: the message inputs only, with
     * emails and phone numbers replaced, links cut to their scheme and host
     * (a path becomes `[path]`), and each word of the sender's name (the
     * `inputs.name` values that look like a name, see nameLike()) replaced. Nothing else of the submission is
     * included. It is best effort: patterns can't find every personal detail.
     */
    public static function classifierText(Submission $submission, Policy $policy): string
    {
        $names = [];

        foreach ($submission->values($policy->inputKeys('name')) as $name) {
            $words = array_values(array_filter(preg_split('~[\s,]+~u', mb_scrub($name, 'UTF-8')) ?: [], static fn (string $word): bool => $word !== ''));

            if (! self::nameLike($name, $words)) {
                continue;
            }

            foreach ($words as $word) {
                if (mb_strlen($word) >= 2) {
                    $names[] = $word;
                }
            }
        }

        return self::personalData(implode("\n\n", $policy->messages($submission)), $names);
    }

    /**
     * Whether a name input looks like a person's name: at most 4 words, no
     * digit and no link or domain. Anything else is a pitch typed into the
     * name field, and its words stay visible in the message.
     *
     * @param  list<string>  $words
     */
    private static function nameLike(string $name, array $words): bool
    {
        return count($words) <= self::MAX_NAME_WORDS
            && preg_match('~\p{N}~u', $name) !== 1
            && preg_match(self::URL, $name) !== 1
            && preg_match(self::DOMAIN, $name) !== 1;
    }

    /** @param list<string> $names */
    private static function personalData(string $text, array $names): string
    {
        $text = (string) preg_replace_callback(self::URL, self::link(...), $text);
        $text = (string) preg_replace(self::EMAIL, '[email]', $text);
        $text = (string) preg_replace_callback(
            self::PHONE,
            static fn (array $match): string => preg_match_all('~\d~', $match[0]) >= self::MIN_PHONE_DIGITS ? '[phone]' : $match[0],
            $text,
        );

        // Longest first, so "Annabel" is replaced before "Ann" could split it.
        usort($names, static fn (string $a, string $b): int => mb_strlen($b) <=> mb_strlen($a));

        foreach (array_unique($names) as $name) {
            $text = (string) preg_replace('~(?<![\p{L}\p{N}])'.preg_quote($name, '~').'(?![\p{L}\p{N}])~iu', '[name]', $text);
        }

        return $text;
    }

    /**
     * A link cut to its scheme and host: the query and fragment are dropped,
     * and a path, which can name the sender as well as a query can, becomes
     * `[path]`. Punctuation that ends the sentence stays.
     *
     * @param  array<array-key, string>  $match
     */
    private static function link(array $match): string
    {
        $url = $match[0];
        $trailing = preg_match('~[.,;:!?)\]}]+$~u', $url, $end) === 1 ? $end[0] : '';
        $url = (string) preg_replace('~[?#].*$~su', '', substr($url, 0, strlen($url) - strlen($trailing)));
        $slash = strpos($url, '/', str_contains($url, '://') ? strpos($url, '://') + 3 : 0);

        return ($slash === false || $slash === strlen($url) - 1 ? $url : substr($url, 0, $slash).'/[path]').$trailing;
    }

    /** @param list<string> $redact */
    private static function clean(mixed $value, array $redact): mixed
    {
        if (is_array($value)) {
            $cleaned = [];

            foreach ($value as $key => $item) {
                if (! in_array(mb_strtolower((string) $key), $redact, true)) {
                    $cleaned[$key] = self::clean($item, $redact);
                }
            }

            return $cleaned;
        }

        if (is_string($value)) {
            return mb_substr($value, 0, self::MAX_STRING);
        }

        return is_scalar($value) || $value === null ? $value : '['.get_debug_type($value).']';
    }
}
