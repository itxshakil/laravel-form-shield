<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Contracts\Container\Container;
use InvalidArgumentException;
use Itxshakil\FormShield\Contracts\DeferredSignal;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\HardSignal;
use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Enums\SignalKind;
use Itxshakil\FormShield\Signals\ClosureSignal;
use Itxshakil\FormShield\Signals\LegacySignal;
use Itxshakil\FormShield\Signals\UnresolvedSignal;
use Throwable;

/**
 * Every signal the inspector knows about, built-in and custom. Entries are
 * class names resolved from the container, or ready instances. Registrations
 * are configuration and outlive the request; instances do not, so a class name
 * is resolved afresh for every inspection and holds no worker-lifetime state.
 *
 * A 1.x `Signal` (`fires()`) is wrapped into an `Evaluates` when resolved. The
 * weight given to `extend()` is kept here, as a fallback for a signal whose
 * weight the config does not set; the config always wins.
 */
final class SignalRegistry
{
    /** @var array<string, class-string<Evaluates|Signal>|Evaluates|Signal> */
    private array $signals = [];

    /** @var array<string, SignalKind> */
    private array $kinds = [];

    /** @var array<string, int> */
    private array $weights = [];

    public function __construct(private readonly Container $container) {}

    /**
     * @param  class-string<Evaluates|Signal>|Evaluates|Signal  $signal
     * @param  SignalKind|null  $kind  Null derives it from a 1.x `HardSignal` or `DeferredSignal`, else soft.
     */
    public function register(string $name, string|Evaluates|Signal $signal, ?SignalKind $kind = null, ?int $weight = null): void
    {
        $this->signals[$name] = $signal;
        $this->kinds[$name] = $kind ?? $this->kindOf($signal);
        unset($this->weights[$name]);

        if ($weight !== null) {
            $this->weights[$name] = $weight;
        }
    }

    /**
     * @param  class-string<Evaluates|Signal>|Evaluates|Signal|Closure(Submission, Policy): (bool|Finding|null)  $signal
     */
    public function extend(string $name, string|Evaluates|Signal|Closure $signal, bool $hard = false, ?int $weight = null): void
    {
        if ($signal instanceof Closure) {
            $signal = new ClosureSignal($name, $signal, $weight);
        }

        $this->register($name, $signal, $hard ? SignalKind::Hard : null, $weight);
    }

    public function forget(string $name): void
    {
        unset($this->signals[$name], $this->kinds[$name], $this->weights[$name]);
    }

    public function has(string $name): bool
    {
        return isset($this->signals[$name]);
    }

    /** @return list<string> */
    public function names(): array
    {
        return array_keys($this->signals);
    }

    /** The weight given to `extend()`, used only when the config sets none. */
    public function defaultWeight(string $name): ?int
    {
        return $this->weights[$name] ?? null;
    }

    /** @return array<string, Evaluates> */
    public function hard(): array
    {
        return $this->ofKind(SignalKind::Hard);
    }

    /** @return array<string, Evaluates> Soft, non-deferred signals. */
    public function soft(): array
    {
        return $this->ofKind(SignalKind::Soft);
    }

    /** @return array<string, Evaluates> */
    public function deferred(): array
    {
        return $this->ofKind(SignalKind::Deferred);
    }

    /** @return array<string, Evaluates> */
    private function ofKind(SignalKind $kind): array
    {
        $matching = [];

        foreach ($this->kinds as $name => $signalKind) {
            if ($signalKind === $kind) {
                $matching[$name] = $this->resolve($name, $this->signals[$name]);
            }
        }

        return $matching;
    }

    /**
     * A signal that can't be built fails open like one that throws: it is
     * stood in for by one that rethrows when evaluated.
     *
     * @param  class-string<Evaluates|Signal>|Evaluates|Signal  $signal
     */
    private function resolve(string $name, string|Evaluates|Signal $signal): Evaluates
    {
        try {
            $instance = is_string($signal) ? $this->container->make($signal) : $signal;
        } catch (Throwable $e) {
            return new UnresolvedSignal($name, $e);
        }

        if ($instance instanceof Evaluates) {
            return $instance;
        }

        if ($instance instanceof Signal) {
            return new LegacySignal($name, $instance, $this->weights[$name] ?? null);
        }

        throw new InvalidArgumentException(sprintf(
            'Form Shield signal [%s] must implement %s.',
            $name,
            Evaluates::class,
        ));
    }

    /** @param class-string|object $signal */
    private function kindOf(string|object $signal): SignalKind
    {
        return match (true) {
            is_a($signal, HardSignal::class, true) => SignalKind::Hard,
            is_a($signal, DeferredSignal::class, true) => SignalKind::Deferred,
            default => SignalKind::Soft,
        };
    }
}
