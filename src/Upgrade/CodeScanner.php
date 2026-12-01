<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Upgrade;

use Symfony\Component\Finder\Finder;

/**
 * Finds app code that still uses 1.x names, with a one-line fix for each.
 *
 * @internal
 */
final class CodeScanner
{
    private const EVENT_FILE = '/\b(SubmissionInspected|SubmissionQuarantined)\b/';

    private const PROFILE_HINT = 'a signal closure now receives a Policy: type it as Itxshakil\FormShield\Policy';

    /** @var list<array{pattern: string, hint: string}> */
    private const RULES = [
        ['pattern' => '/->isSpam\b/', 'hint' => 'use $verdict->passes(), or $verdict->action->isQuarantinedOrBanned()'],
        ['pattern' => '/->isExpired\b/', 'hint' => 'compare $verdict->action with Action::Expired'],
        ['pattern' => '/->isRateLimited\b/', 'hint' => 'compare $verdict->action with Action::RateLimited'],
        ['pattern' => '/\bVerdictStatus::/', 'hint' => 'match on $verdict->action (the Action enum) instead of VerdictStatus'],
        ['pattern' => '/FormShield::extend\(/', 'hint' => 'the closure gets (Submission, Policy) and may return a Finding; a weight can also be set at signals.<name>.weight'],
        ['pattern' => '/Itxshakil\\\\FormShield\\\\Profile\b/', 'hint' => self::PROFILE_HINT],
        ['pattern' => '/->inspectFormShield\(\s*[\'"]/', 'hint' => 'recommended: name the policy in a formShieldProfile() method on the component, so its tokens are bound to it, then call inspectFormShield() without it'],
    ];

    /** A `Profile $x` parameter, reported only in a file that imports the package's Profile. */
    private const PROFILE_PARAMETER = '/\bProfile\s+\$/';

    private const PROFILE_IMPORT = '/^use\s+Itxshakil\\\\FormShield\\\\Profile\s*;/m';

    /**
     * @param  list<string>  $directories  Absolute paths to scan.
     * @return list<array{file: string, line: int, hint: string}>
     */
    public function scan(string $base, array $directories): array
    {
        $found = [];

        foreach ($this->files($directories) as $path) {
            $source = (string) file_get_contents($path);
            $file = ltrim(substr($path, strlen($base)), '/');
            $listensToEvents = preg_match(self::EVENT_FILE, $source) === 1;
            $importsProfile = preg_match(self::PROFILE_IMPORT, $source) === 1;

            foreach (explode("\n", $source) as $index => $text) {
                foreach (self::RULES as $rule) {
                    if (preg_match($rule['pattern'], $text) === 1) {
                        $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => $rule['hint']];
                    }
                }

                if ($importsProfile && preg_match(self::PROFILE_PARAMETER, $text) === 1 && ! str_contains($text, 'Itxshakil\\FormShield\\Profile')) {
                    $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => self::PROFILE_HINT];
                }

                if ($listensToEvents && preg_match('/->submission\b(?!_)/', $text) === 1) {
                    $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => '$event->submission is a SubmissionSnapshot now: read what you need from it, not the live Submission'];
                }
            }
        }

        usort($found, static fn (array $a, array $b): int => [$a['file'], $a['line']] <=> [$b['file'], $b['line']]);

        return $found;
    }

    /**
     * Models using HasSpamVerdict, found by reading the files so it works
     * before the app autoloads anything.
     *
     * @return array<string, string> Table by class name.
     */
    public function modelTables(string $directory): array
    {
        $tables = [];

        foreach ($this->files([$directory]) as $path) {
            $source = (string) file_get_contents($path);

            if (! str_contains($source, 'HasSpamVerdict') || preg_match('/^(?:final\s+|abstract\s+)?class\s+(\w+)/m', $source, $class) !== 1) {
                continue;
            }

            $namespace = preg_match('/^namespace\s+([^;]+);/m', $source, $space) === 1 ? $space[1].'\\' : '';
            $name = $namespace.$class[1];

            $tables[$name] = $this->tableOf($name, $class[1], $source);
        }

        return $tables;
    }

    private function tableOf(string $name, string $short, string $source): string
    {
        if (class_exists($name) && is_subclass_of($name, \Illuminate\Database\Eloquent\Model::class)) {
            return (new $name)->getTable();
        }

        if (preg_match('/\$table\s*=\s*[\'"]([A-Za-z0-9_]+)[\'"]/', $source, $table) === 1) {
            return $table[1];
        }

        return \Illuminate\Support\Str::snake(\Illuminate\Support\Str::pluralStudly($short));
    }

    /**
     * @param  list<string>  $directories
     * @return list<string>
     */
    private function files(array $directories): array
    {
        $directories = array_values(array_filter($directories, is_dir(...)));

        if ($directories === []) {
            return [];
        }

        $paths = [];

        foreach ((new Finder)->files()->in($directories)->name('*.php') as $file) {
            $paths[] = $file->getPathname();
        }

        sort($paths);

        return $paths;
    }
}
