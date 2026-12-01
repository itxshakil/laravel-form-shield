<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

/** @internal */
final class EmailDomain
{
    /**
     * The email's domain, or null when it isn't a valid hostname. Validating
     * here keeps NUL bytes and overlong names away from the DNS resolver, which
     * throws on the first and can't resolve the second. An internationalised
     * domain also reads as null, so neither domain check fires on it.
     */
    public static function of(string $email): ?string
    {
        $at = strrpos($email, '@');

        if ($at === false) {
            return null;
        }

        $domain = mb_strtolower(trim(substr($email, $at + 1), " \t\n\r\0\x0B."));

        if (! str_contains($domain, '.') || filter_var($domain, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
            return null;
        }

        return $domain;
    }
}
