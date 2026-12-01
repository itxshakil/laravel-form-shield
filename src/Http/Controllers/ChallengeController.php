<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Http\Controllers;

use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HtmlResponse;
use Illuminate\Support\Facades\Facade;
use Itxshakil\FormShield\Challenges\ChallengeManager;
use Itxshakil\FormShield\Challenges\ParkedSubmission;
use Itxshakil\FormShield\Challenges\SolvedChallenges;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Http\Responder;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\HttpFoundation\Response;

/**
 * POST form-shield/challenge/{parkedId}: checks the visitor's solution, then
 * replays the parked submission through the HTTP kernel, so the app's route
 * runs as if the first post had passed. It returns the replay's response.
 *
 * The route sits outside the `web` group. The replay goes through the app
 * route's own middleware, session and CSRF included, and running them twice
 * (here and in the replay) would save the session twice, losing its flash
 * data, and encrypt the replay's cookies twice. The live request's cookies
 * and CSRF headers are passed to the replay untouched.
 *
 * The replay is marked as solved in-process, on the rebuilt request, so no
 * pass exists that another request could spend. A Livewire submission isn't
 * replayed: the component re-runs its action, and the pass written here
 * lets that run through for the same input. An upload can't be replayed
 * either, since files aren't parked: the visitor submits the same input again.
 */
final class ChallengeController
{
    public function __construct(
        private readonly ChallengeManager $drivers,
        private readonly SolvedChallenges $solved,
        private readonly Container $container,
        private readonly ViewFactory $views,
    ) {}

    public function __invoke(Request $request, string $parkedId): Response
    {
        $solution = $request->input('solution');
        $found = ParkedSubmission::find($parkedId);

        // Nothing parked under this id: no provider is asked about it.
        if ($found === null) {
            return $this->notice($request, 'expired', null, 410);
        }

        // Verify before taking the submission out: a wrong guess leaves it parked.
        if (! is_string($solution) || ! $this->drivers->forPolicy($found->policy)->verify($parkedId, $solution)) {
            return $this->notice($request, 'invalid', $found, 422);
        }

        $parked = ParkedSubmission::pull($parkedId);

        if ($parked === null) {
            return $this->notice($request, 'expired', null, 410);
        }

        if ($parked->isLivewire()) {
            $this->solved->mark($parked);

            return new JsonResponse(['form_shield' => ['solved' => true]], 200, Responder::noStore());
        }

        if ($parked->filesPresent) {
            $this->solved->mark($parked);

            return $this->notice($request, 'resubmit', $parked, 200);
        }

        return $this->replay($parked, $request);
    }

    private function replay(ParkedSubmission $parked, Request $request): Response
    {
        $replay = $parked->toRequest($request);
        $replay->attributes->set(FormShield::REPLAY_ATTRIBUTE, ['policy' => $parked->policy, 'parked' => $parked->id]);

        try {
            return $this->container->make(Kernel::class)->handle($replay);
        } finally {
            // The kernel swapped the bound request for the replay; put the live one back.
            $this->container->instance('request', $request);
            Facade::clearResolvedInstance('request');
        }
    }

    /** A short page (or JSON) for the outcomes that end here rather than in the app. */
    private function notice(Request $request, string $outcome, ?ParkedSubmission $parked, int $status): Response
    {
        if ($request->expectsJson()) {
            $body = $outcome === 'resubmit'
                ? ['solved' => true, 'resubmit' => true]
                : ['solved' => false, 'error' => $outcome];

            return new JsonResponse(['form_shield' => $body], $status, Responder::noStore());
        }

        return new HtmlResponse($this->views->make('form-shield::challenge.notice', [
            'title' => Value::string(__('form-shield::messages.challenge_'.$outcome.'_title')),
            'message' => Value::string(__('form-shield::messages.challenge_'.$outcome)),
            'back' => $parked?->referer($request) ?? url('/'),
        ]), $status, Responder::noStore());
    }
}
