<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Upgrade;

use Symfony\Component\Finder\Finder;

/**
 * Finds app code that still uses 1.x names, with a one-line fix for each,
 * and notes forms that do not name their policy. Those still work (any
 * policy accepts a token minted for `default`) but their tokens are not
 * bound to the form, so they are notes, not changes.
 *
 * @internal
 */
final class CodeScanner
{
    private const EVENT_FILE = '/\b(SubmissionInspected|SubmissionQuarantined)\b/';

    private const PROFILE_HINT = 'a signal closure now receives a Policy: type it as Itxshakil\FormShield\Policy';

    /** A parameter typed as an event whose `isSpam` is a real 2.0 property, not the Verdict shim. */
    private const REVIEWED_PARAMETER = '/\bSubmissionReviewed\s+\$(\w+)/';

    private const IS_SPAM = '/->isSpam\b/';

    /** @var list<array{pattern: string, hint: string}> */
    private const RULES = [
        ['pattern' => self::IS_SPAM, 'hint' => 'use $verdict->passes(), or $verdict->action->isQuarantinedOrBanned()'],
        ['pattern' => '/->isExpired\b/', 'hint' => 'compare $verdict->action with Action::Expired'],
        ['pattern' => '/->isRateLimited\b/', 'hint' => 'compare $verdict->action with Action::RateLimited'],
        ['pattern' => '/\bVerdictStatus::/', 'hint' => 'match on $verdict->action (the Action enum) instead of VerdictStatus'],
        ['pattern' => '/FormShield::extend\(/', 'hint' => 'the closure gets (Submission, Policy) and may return a Finding; a weight can also be set at signals.<name>.weight'],
        ['pattern' => '/Itxshakil\\\\FormShield\\\\Profile\b/', 'hint' => self::PROFILE_HINT],
        ['pattern' => '/->inspectFormShield\(\s*[\'"]/', 'hint' => 'recommended: name the policy in a formShieldProfile() method on the component, so its tokens are bound to it, then call inspectFormShield() without it'],
    ];

    private const UNBOUND_HINT = 'note: this form mints its token for default, which any policy accepts. Name its policy so the token is bound to it';

    /** @var list<array{pattern: string, hint: string}> Advisory notes for PHP and Blade files. */
    private const NOTES = [
        ['pattern' => '/FormShield::(?:fields|fieldSet)\(\s*\)/', 'hint' => self::UNBOUND_HINT.': FormShield::fieldSet(\'contact\')'],
    ];

    /** A whole `<x-form-shield>` tag, over as many lines as it takes; a quoted `>` doesn't end it. */
    private const COMPONENT_TAG = '/<x-form-shield(?![\w-])(?:"[^"]*"|\'[^\']*\'|[^\'">])*>/';

    private const COMPONENT_NOTE = self::UNBOUND_HINT.': <x-form-shield profile="contact" />';

    /** A script reading the shield fields the server passed it. */
    private const SCRIPT_NOTE = ['pattern' => '/\bformShield\b/', 'hint' => self::UNBOUND_HINT.' in the FormShield::fieldSet() call that feeds this script'];

    /** Script files read for SCRIPT_NOTE. */
    private const SCRIPT_EXTENSIONS = ['*.js', '*.jsx', '*.ts', '*.tsx', '*.vue', '*.svelte'];

    /** A `Profile $x` parameter, reported only in a file that imports the package's Profile. */
    private const PROFILE_PARAMETER = '/\bProfile\s+\$/';

    private const PROFILE_IMPORT = '/^use\s+Itxshakil\\\\FormShield\\\\Profile\s*;/m';

    /**
     * @param  list<string>  $directories  Absolute paths to scan for PHP and Blade files.
     * @param  list<string>  $scriptDirectories  Absolute paths to scan for scripts reading the shield fields.
     * @return list<array{file: string, line: int, hint: string, note: bool}>
     */
    public function scan(string $base, array $directories, array $scriptDirectories = []): array
    {
        $found = [];

        foreach ($this->files($scriptDirectories, self::SCRIPT_EXTENSIONS) as $path) {
            foreach (explode("\n", (string) file_get_contents($path)) as $index => $text) {
                if (preg_match(self::SCRIPT_NOTE['pattern'], $text) === 1) {
                    $found[] = ['file' => ltrim(substr($path, strlen($base)), '/'), 'line' => $index + 1, 'hint' => self::SCRIPT_NOTE['hint'], 'note' => true];

                    // One note per script is enough.
                    break;
                }
            }
        }

        foreach ($this->files($directories) as $path) {
            $source = (string) file_get_contents($path);
            $file = ltrim(substr($path, strlen($base)), '/');
            $listensToEvents = preg_match(self::EVENT_FILE, $source) === 1;
            $importsProfile = preg_match(self::PROFILE_IMPORT, $source) === 1;
            $reviewed = preg_match_all(self::REVIEWED_PARAMETER, $source, $parameters) > 0 ? $parameters[1] : [];

            foreach ($this->unboundComponents($source) as $line) {
                $found[] = ['file' => $file, 'line' => $line, 'hint' => self::COMPONENT_NOTE, 'note' => true];
            }

            foreach (explode("\n", $source) as $index => $text) {
                foreach (self::RULES as $rule) {
                    if (preg_match($rule['pattern'], $text) === 1 && ($rule['pattern'] !== self::IS_SPAM || ! self::onlyReviewedIsSpam($text, $reviewed))) {
                        $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => $rule['hint'], 'note' => false];
                    }
                }

                foreach (self::NOTES as $rule) {
                    if (preg_match($rule['pattern'], $text) === 1) {
                        $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => $rule['hint'], 'note' => true];
                    }
                }

                if ($importsProfile && preg_match(self::PROFILE_PARAMETER, $text) === 1 && ! str_contains($text, 'Itxshakil\\FormShield\\Profile')) {
                    $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => self::PROFILE_HINT, 'note' => false];
                }

                if ($listensToEvents && preg_match('/->submission\b(?!_)/', $text) === 1) {
                    $found[] = ['file' => $file, 'line' => $index + 1, 'hint' => '$event->submission is a SubmissionSnapshot now: read what you need from it, not the live Submission', 'note' => false];
                }
            }
        }

        usort($found, static fn (array $a, array $b): int => [$a['file'], $a['line']] <=> [$b['file'], $b['line']]);

        return $found;
    }

    /**
     * Whether every `->isSpam` on the line reads it from a SubmissionReviewed
     * parameter, where it is the event's own property.
     *
     * @param  list<string>  $reviewed  The names of the file's SubmissionReviewed parameters.
     */
    private static function onlyReviewedIsSpam(string $text, array $reviewed): bool
    {
        if ($reviewed === [] || preg_match_all('/(\$\w+)?->isSpam\b/', $text, $reads) === 0) {
            return false;
        }

        foreach ($reads[1] as $receiver) {
            if (! in_array(ltrim($receiver, '$'), $reviewed, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The lines where an `<x-form-shield>` tag that sets no `profile` starts.
     *
     * @return list<int>
     */
    private function unboundComponents(string $source): array
    {
        if (preg_match_all(self::COMPONENT_TAG, $source, $tags, PREG_OFFSET_CAPTURE) === false) {
            return [];
        }

        $lines = [];

        foreach ($tags[0] as [$tag, $offset]) {
            if (preg_match('/(?<![\w-])profile=/', $tag) !== 1) {
                $lines[] = substr_count($source, "\n", 0, $offset) + 1;
            }
        }

        return $lines;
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
     * @param  list<string>  $names  File name patterns.
     * @return list<string>
     */
    private function files(array $directories, array $names = ['*.php']): array
    {
        $directories = array_values(array_filter($directories, is_dir(...)));

        if ($directories === []) {
            return [];
        }

        $paths = [];

        // Files git ignores are generated or vendored, such as route helpers
        // written by a build step: the app never edits them by hand.
        foreach ((new Finder)->files()->in($directories)->name($names)->ignoreVCSIgnored(true) as $file) {
            $paths[] = $file->getPathname();
        }

        sort($paths);

        return $paths;
    }
}
