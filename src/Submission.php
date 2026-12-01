<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Http\Request;

/**
 * A read-only, hostile-input-safe view of one form submission.
 *
 * Reads never cast. Posting `email[]=x` gives an array where a string is
 * expected, and this class exists to survive exactly that kind of input, so
 * anything that isn't a string reads as ''.
 */
final class Submission
{
    /**
     * @param  array<array-key, mixed>  $data
     */
    public function __construct(
        private readonly array $data,
        private readonly ?string $ip = null,
        private readonly ?string $userAgent = null,
        private readonly bool $attemptCounted = false,
        private readonly bool $deferredQueued = false,
        private readonly bool $challengeSolved = false,
        private readonly bool $policyResolved = false,
    ) {}

    public static function fromRequest(Request $request): self
    {
        return new self($request->all(), $request->ip(), $request->userAgent());
    }

    /**
     * @param  array<array-key, mixed>  $data
     */
    public static function fromArray(array $data, ?string $ip = null, ?string $userAgent = null): self
    {
        return new self($data, $ip, $userAgent);
    }

    /** The trimmed string value of a key, or '' for anything else. */
    public function string(string $key): string
    {
        $value = $this->data[$key] ?? null;

        return is_string($value) ? trim($value) : '';
    }

    /**
     * The first non-empty string among the given keys.
     *
     * @param  list<string>  $keys
     */
    public function first(array $keys): string
    {
        foreach ($keys as $key) {
            $value = $this->string($key);

            if ($value !== '') {
                return $value;
            }
        }

        return '';
    }

    /**
     * Every non-empty string among the given keys, in order.
     *
     * @param  list<string>  $keys
     * @return list<string>
     */
    public function values(array $keys): array
    {
        return array_values(array_filter(
            array_map($this->string(...), $keys),
            static fn (string $value): bool => $value !== '',
        ));
    }

    public function filled(string $key): bool
    {
        $value = $this->data[$key] ?? null;

        if (is_string($value)) {
            return trim($value) !== '';
        }

        return $value !== null && $value !== [] && $value !== false;
    }

    /** @return list<string> */
    public function keys(): array
    {
        return array_map(strval(...), array_keys($this->data));
    }

    /** @return array<array-key, mixed> */
    public function all(): array
    {
        return $this->data;
    }

    /**
     * A copy marked as already counted against the rate caps, e.g. by the
     * middleware, so the inspector doesn't count it a second time.
     */
    public function withAttemptCounted(): self
    {
        return new self($this->data, $this->ip, $this->userAgent, true, $this->deferredQueued, $this->challengeSolved, $this->policyResolved);
    }

    /**
     * A copy marked as one whose deferred (networked) signals a queued
     * re-score will run, so the inspector leaves them out of this pass.
     */
    public function withDeferredQueued(): self
    {
        return new self($this->data, $this->ip, $this->userAgent, $this->attemptCounted, true, $this->challengeSolved, $this->policyResolved);
    }

    /**
     * A copy marked as the replay or resubmission of a challenge the sender
     * solved. The inspector treats its sender as human, skips the token
     * checks the first pass already made, and allows it unless a hard
     * finding fires.
     *
     * @internal Set by FormShield after consuming a single-use solved marker.
     */
    public function withChallengeSolved(): self
    {
        return new self($this->data, $this->ip, $this->userAgent, $this->attemptCounted, $this->deferredQueued, true, $this->policyResolved);
    }

    /**
     * A copy marked as inspected under the policy `FormShield::policyUsing()`
     * picked, not one the app named. Its token may still be one minted for
     * `default` before the resolver was added, and that is accepted.
     *
     * @internal Set by FormShield when the resolver chose the policy.
     */
    public function withPolicyResolved(): self
    {
        return new self($this->data, $this->ip, $this->userAgent, $this->attemptCounted, $this->deferredQueued, $this->challengeSolved, true);
    }

    public function policyResolved(): bool
    {
        return $this->policyResolved;
    }

    public function challengeSolved(): bool
    {
        return $this->challengeSolved;
    }

    public function deferredQueued(): bool
    {
        return $this->deferredQueued;
    }

    public function attemptCounted(): bool
    {
        return $this->attemptCounted;
    }

    public function ip(): ?string
    {
        return $this->ip;
    }

    public function userAgent(): ?string
    {
        return $this->userAgent;
    }
}
