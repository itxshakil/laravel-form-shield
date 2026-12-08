<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Http\Controllers;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Routing\UrlGenerator;
use Illuminate\Http\JsonResponse;
use Illuminate\Routing\Router;
use Itxshakil\FormShield\Agents\FormDescription;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

/**
 * A described form, as JSON an agent can read: its purpose, fields, action,
 * and how a signed agent may submit it. Enable it with
 * `agents.descriptions.enabled`. Every name without a description is the
 * same 404, so the route never reveals which policies exist.
 *
 * Nothing secret is served: no shield field names, tokens, thresholds,
 * weights, allowed agent identities, or whether any are listed.
 */
final class FormDescriptionController
{
    public const FORMAT = 'form-shield-form-description';

    public const VERSION = '1-experimental';

    public const SPECIFICATION = 'https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/';

    public const TOKEN_WAIVER = 'Signed agents may submit without a browser token when this form allows agents.';

    public function __invoke(string $policy, FormShield $shield, Config $config, UrlGenerator $url, Router $router): JsonResponse
    {
        $description = $shield->description($policy);

        if ($description === null) {
            throw new NotFoundHttpException;
        }

        $body = [
            'format' => self::FORMAT,
            'version' => self::VERSION,
            'policy' => $policy,
            'description' => $description->purpose,
            'action' => $this->action($description, $url, $router, Value::string($config->get('app.url'))),
            'method' => $description->method,
            'fields' => $description->schema([...array_values($shield->fieldNames($policy)), '_token', '_method']),
            'agents' => $this->agents($shield->profile($policy), $config),
        ];

        $maxAge = max(0, Value::int($config->get('form-shield.agents.descriptions.max_age'), 300));

        return (new JsonResponse($body, 200, [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))
            ->setPublic()
            ->setMaxAge($maxAge);
    }

    /**
     * An absolute URL from a URL, a path or a route name. A path or a route
     * is resolved against `app.url`, never the request's host: the response
     * is cached publicly, so a forged Host header must not choose where
     * agents post. Without an `app.url` it stays a root-relative path.
     */
    private function action(FormDescription $description, UrlGenerator $url, Router $router, string $appUrl): ?string
    {
        $action = $description->action;

        if ($action === null || $url->isValidUrl($action)) {
            return $action;
        }

        $path = $router->has($action) ? $url->route($action, [], false) : $action;

        return rtrim($appUrl, '/').'/'.ltrim($path, '/');
    }

    /**
     * What this form does with a verified agent. A `block` is served as
     * `score`, so a blocked agent is not told to look elsewhere, and nothing
     * says whether `allowed_agents` or `agents.origins` list anyone.
     *
     * @return array<string, mixed>
     */
    private function agents(Policy $policy, Config $config): array
    {
        $verifies = Value::bool($config->get('form-shield.agents.enabled'));
        $rule = $policy->agentPolicyInEffect() === Policy::AGENTS_ALLOW ? Policy::AGENTS_ALLOW : Policy::AGENTS_SCORE;

        $agents = [
            'policy' => $rule,
            'authentication' => $verifies ? [
                'scheme' => 'web-bot-auth',
                'specification' => self::SPECIFICATION,
                'tag' => 'web-bot-auth',
                'algorithm' => 'ed25519',
                'parameters' => ['created', 'expires', 'keyid', 'tag'],
                'covered_components' => ['all_of' => ['signature-agent'], 'one_of' => ['@authority', '@target-uri']],
                'max_validity_seconds' => 86400,
                'max_age_seconds' => max(0, Value::int($config->get('form-shield.agents.max_signature_age'), 300)),
            ] : null,
        ];

        if ($verifies && $rule === Policy::AGENTS_ALLOW) {
            $agents['browser_token'] = self::TOKEN_WAIVER;
        }

        return $agents;
    }
}
