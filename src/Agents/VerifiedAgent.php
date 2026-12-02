<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

/**
 * An agent whose Web Bot Auth signature verified against a key its
 * Signature-Agent directory publishes.
 */
final readonly class VerifiedAgent
{
    public function __construct(
        /**
         * The lowercase host of the Signature-Agent URL, e.g. `agent.example`,
         * followed by the path when the directory is not at the well-known
         * path, e.g. `agent.example/keys.json`.
         */
        public string $identity,
        /** The key's RFC 7638 JWK thumbprint, as the signature's `keyid`. */
        public string $keyId,
    ) {}
}
