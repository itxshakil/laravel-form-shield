<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\EmailDomain;
use Itxshakil\FormShield\Support\Value;

/** The email's domain, or a parent of it, is on the disposable list. */
final class DisposableEmail implements Evaluates
{
    /**
     * Parsed lists keyed by path, size and mtime, so an edited file is reread
     * and a long-lived worker never serves a stale list. One entry per path.
     *
     * @var array<string, array{0: string, 1: array<string, true>}>
     */
    private static array $fileCache = [];

    public function name(): string
    {
        return 'disposable_email';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Policy $profile): bool
    {
        $listed = null;

        foreach ($profile->emails($submission) as $email) {
            $domain = EmailDomain::of($email);

            if ($domain !== null && $this->isListed($domain, $listed ??= $this->domains($profile))) {
                return true;
            }
        }

        return false;
    }

    /** @param array<string, true> $listed */
    private function isListed(string $domain, array $listed): bool
    {
        // mail.mailinator.com is as disposable as mailinator.com.
        $parts = explode('.', $domain);

        while (count($parts) >= 2) {
            if (isset($listed[implode('.', $parts)])) {
                return true;
            }

            array_shift($parts);
        }

        return false;
    }

    /** @return array<string, true> */
    private function domains(Policy $profile): array
    {
        $domains = array_fill_keys(array_map(
            static fn (string $domain): string => mb_strtolower(trim($domain)),
            Value::strings($profile->option('disposable_email', 'domains')),
        ), true);

        $file = Value::string($profile->option('disposable_email', 'file'));

        if ($file !== '') {
            $domains += $this->fromFile($file);
        }

        unset($domains['']);

        return $domains;
    }

    /** @return array<string, true> */
    private function fromFile(string $path): array
    {
        clearstatcache(true, $path);

        $mtime = is_readable($path) ? @filemtime($path) : false;
        $size = $mtime === false ? false : @filesize($path);

        if ($mtime === false || $size === false) {
            unset(self::$fileCache[$path]);

            return [];
        }

        $stamp = $mtime.'|'.$size;

        if ((self::$fileCache[$path][0] ?? null) === $stamp) {
            return self::$fileCache[$path][1];
        }

        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);

        // Unreadable after all: serve nothing now and retry on the next inspection.
        if ($lines === false) {
            unset(self::$fileCache[$path]);

            return [];
        }

        $domains = [];

        foreach ($lines as $line) {
            $line = mb_strtolower(trim($line));

            if ($line !== '' && ! str_starts_with($line, '#')) {
                $domains[$line] = true;
            }
        }

        self::$fileCache[$path] = [$stamp, $domains];

        return $domains;
    }

    /** @internal Forgets every parsed list, for tests. */
    public static function flush(): void
    {
        self::$fileCache = [];
    }
}
