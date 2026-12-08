<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Http;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Contracts\Routing\UrlGenerator;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Http\Exceptions\ThrottleRequestsException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HtmlResponse;
use Itxshakil\FormShield\Challenges\Challenge;
use Itxshakil\FormShield\Challenges\ChallengeManager;
use Itxshakil\FormShield\Challenges\ParkedSubmission;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turns a verdict into the response the visitor should get, when the
 * package has one to give. See FormShield::respond().
 *
 * @internal
 */
final class Responder
{
    /** The response already produced for a request, so it is never parked twice. */
    public const RESPONSE_ATTRIBUTE = 'form_shield.response';

    public function __construct(
        private readonly Config $config,
        private readonly ChallengeManager $drivers,
        private readonly ViewFactory $views,
        private readonly UrlGenerator $urls,
        private readonly ExceptionHandler $exceptions,
    ) {}

    public function respond(Verdict $verdict, Request $request): ?Response
    {
        $existing = $request->attributes->get(self::RESPONSE_ATTRIBUTE);

        if ($existing instanceof Response) {
            return $existing;
        }

        $response = match ($verdict->action) {
            Action::RateLimited => $this->tooManyAttempts($verdict, $request),
            Action::Challenge => $this->challengeResponse($verdict, $request),
            // Quarantine and Ban get the app's normal success, so a bot can't
            // tell it was caught. Allow and Expired are the app's to answer.
            default => null,
        };

        if ($response !== null) {
            $request->attributes->set(self::RESPONSE_ATTRIBUTE, $response);
        }

        return $response;
    }

    public function enabled(): bool
    {
        return Value::bool($this->config->get('form-shield.challenge.enabled'), true);
    }

    /**
     * Park the request and issue a challenge for it. What the client needs
     * to solve it and where to post the solution.
     *
     * @param  array<array-key, mixed>|null  $scored  The input that was scored, when it isn't the request body (Livewire).
     * @return array{parkedId: string, payload: array<string, mixed>, url: string, driver: string, expiresAt: int}
     */
    public function challenge(Request $request, string $policy, ?array $scored = null): array
    {
        return $this->describe($this->issue($request, $policy, $scored));
    }

    /** @param  array<array-key, mixed>|null  $scored */
    private function issue(Request $request, string $policy, ?array $scored = null): Challenge
    {
        return $this->drivers->forPolicy($policy)->issue(ParkedSubmission::park($request, $policy, $scored));
    }

    /** @return array{parkedId: string, payload: array<string, mixed>, url: string, driver: string, expiresAt: int} */
    private function describe(Challenge $challenge): array
    {
        return [
            'parkedId' => $challenge->parkedId,
            'payload' => $challenge->payload,
            'url' => $this->urls->route('form-shield.challenge', ['parkedId' => $challenge->parkedId]),
            'driver' => $challenge->driver,
            'expiresAt' => $challenge->expiresAt,
        ];
    }

    private function challengeResponse(Verdict $verdict, Request $request): ?Response
    {
        // Livewire: the WithFormShield trait dispatches the browser event itself.
        if (! $this->enabled() || $request->headers->has('X-Livewire')) {
            return null;
        }

        $challenge = $this->issue($request, $verdict->profile);
        $data = $this->describe($challenge);

        if ($request->expectsJson() || $request->headers->has('X-Inertia')) {
            return new JsonResponse(['form_shield' => ['challenge' => $data]], 409, self::noStore());
        }

        $view = $this->views->make($this->drivers->forPolicy($verdict->profile)->view(), [
            'challenge' => $challenge,
            'url' => $data['url'],
            'back' => $this->back($request),
        ]);

        return new HtmlResponse($view, 200, self::noStore());
    }

    /** The form's page, for the page's "back" link: the same-host referer, else the home page. */
    private function back(Request $request): string
    {
        $referer = Value::string($request->headers->get('Referer'));

        return in_array(parse_url($referer, PHP_URL_SCHEME), ['http', 'https'], true) && parse_url($referer, PHP_URL_HOST) === $request->getHost()
            ? $referer
            : $this->urls->to('/');
    }

    private function tooManyAttempts(Verdict $verdict, Request $request): Response
    {
        $headers = $verdict->retryAfter === null ? [] : ['Retry-After' => (string) $verdict->retryAfter];

        return $this->exceptions->render($request, new ThrottleRequestsException(
            Value::string(__('form-shield::messages.rate_limited')),
            null,
            $headers,
        ));
    }

    /** @return array<string, string> */
    public static function noStore(): array
    {
        return ['Cache-Control' => 'no-store, private'];
    }
}
