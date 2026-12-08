<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Facades;

use Illuminate\Support\Facades\Facade;
use Itxshakil\FormShield\FormShield as Manager;

/**
 * @method static \Itxshakil\FormShield\Verdict inspect(\Illuminate\Http\Request|\Itxshakil\FormShield\Submission $submission, string $profile = 'default')
 * @method static \Itxshakil\FormShield\Verdict|null verdict(\Illuminate\Http\Request $request)
 * @method static \Illuminate\Database\Eloquent\Model|null record(\Illuminate\Http\Request|\Itxshakil\FormShield\Submission $submission, \Itxshakil\FormShield\Verdict $verdict, ?\Illuminate\Database\Eloquent\Model $subject = null)
 * @method static \Illuminate\Database\Eloquent\Model|null recorded(\Illuminate\Http\Request $request)
 * @method static \Symfony\Component\HttpFoundation\Response|null respond(\Itxshakil\FormShield\Verdict $verdict, \Illuminate\Http\Request $request)
 * @method static bool challengeSolved(\Illuminate\Http\Request $request, string $profile, ?array<array-key, mixed> $input = null)
 * @method static int|null throttle(\Illuminate\Http\Request $request, string $profile = 'default')
 * @method static bool isExpired(\Illuminate\Http\Request $request, string $profile = 'default')
 * @method static array<string, string> fields(?string $profile = null)
 * @method static array{names: array{honeypot: string, timestamp: string, js: string}, values: array<string, string>, expires_at: int} fieldSet(?string $profile = null)
 * @method static array{honeypot: string, timestamp: string, js: string, behaviour: string} fieldNames(?string $profile = null)
 * @method static void extend(string $name, string|\Itxshakil\FormShield\Contracts\Evaluates|\Itxshakil\FormShield\Contracts\Signal|(\Closure(\Itxshakil\FormShield\Submission, \Itxshakil\FormShield\Policy): (bool|\Itxshakil\FormShield\Finding|null)) $signal, ?int $weight = null)
 * @method static void extendHard(string $name, string|\Itxshakil\FormShield\Contracts\Evaluates|\Itxshakil\FormShield\Contracts\Signal|(\Closure(\Itxshakil\FormShield\Submission, \Itxshakil\FormShield\Policy): (bool|\Itxshakil\FormShield\Finding|null)) $signal)
 * @method static void forget(string $name)
 * @method static \Itxshakil\FormShield\SignalRegistry signals()
 * @method static \Itxshakil\FormShield\Policy profile(string $name = 'default')
 * @method static \Itxshakil\FormShield\Policy policy(string $name)
 * @method static \Itxshakil\FormShield\Agents\FormDescription|null description(string $name)
 * @method static \Illuminate\Support\HtmlString toolAttributes(string $policy, bool $autosubmit = false)
 * @method static \Illuminate\Support\HtmlString toolParamAttribute(string $policy, string $field)
 * @method static void policyUsing(\Closure(\Illuminate\Http\Request): string $resolver)
 * @method static void cachePrefixUsing(\Closure(): string $resolver)
 * @method static string policyName(\Illuminate\Http\Request $request, string $profile = 'default')
 * @method static \Itxshakil\FormShield\Testing\FormShieldFake fake(?\Itxshakil\FormShield\Verdict $verdict = null)
 *
 * @see Manager
 */
final class FormShield extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return Manager::class;
    }
}
