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
 * weights or allowed agent identities.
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
            'action' => $this->action($description, $url, $router),
            'method' => $description->method,
            'fields' => $description->schema([...array_values($shield->fieldNames()), '_token', '_method']),
            'agents' => $this->agents($shield->profile($policy), $config),
        ];

        $maxAge = max(0, Value::int($config->get('form-shield.agents.descriptions.max_age'), 300));

        return (new JsonResponse($body, 200, [], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE))
            ->setPublic()
            ->setMaxAge($maxAge);
    }

    /** An absolute URL from a URL, a path or a route name. */
    private function action(FormDescription $description, UrlGenerator $url, Router $router): ?string
    {
        $action = $description->action;

        return match (true) {
            $action === null => null,
            $url->isValidUrl($action) => $action,
            $router->has($action) => $url->route($action),
            default => $url->to($action),
        };
    }

    /**
     * What this form does with a verified agent. `restricted` is true when
     * only some agents get that treatment, without naming them.
     *
     * @return array<string, mixed>
     */
    private function agents(Policy $policy, Config $config): array
    {
        $verifies = Value::bool($config->get('form-shield.agents.enabled'));
        $rule = $policy->agentPolicyInEffect();

        $agents = [
            'policy' => $rule,
            'restricted' => ($rule === Policy::AGENTS_ALLOW && $policy->strings('allowed_agents') !== []) || ($verifies && Value::strings($config->get('form-shield.agents.origins')) !== []),
            'authentication' => $verifies ? [
                'scheme' => 'web-bot-auth',
                'specification' => self::SPECIFICATION,
                'tag' => 'web-bot-auth',
                'algorithm' => 'ed25519',
                'parameters' => ['created', 'expires', 'keyid', 'tag'],
                'covered_components' => ['all_of' => ['signature-agent'], 'one_of' => ['@authority', '@target-uri']],
                'max_validity_seconds' => 86400,
            ] : null,
        ];

        if ($verifies && $rule === Policy::AGENTS_ALLOW) {
            $agents['browser_token'] = self::TOKEN_WAIVER;
        }

        return $agents;
    }
}
