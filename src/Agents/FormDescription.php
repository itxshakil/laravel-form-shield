<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use InvalidArgumentException;
use Itxshakil\FormShield\Support\Value;

/**
 * What one form is for and which fields it takes, for agents: declared with
 * `FormShield::policy('contact')->describe(...)` or a profile's `description`
 * block, served by the opt-in `/.well-known/form-shield/{policy}` route and
 * the WebMCP Blade directives. See docs/agents.md.
 *
 * A field is a type name, such as 'email', or an array with `type`,
 * `required`, `max_length` and `description`.
 */
final readonly class FormDescription
{
    /** The field types, as the JSON Schema each becomes. */
    public const TYPES = [
        'string' => ['type' => 'string'],
        'email' => ['type' => 'string', 'format' => 'email'],
        'url' => ['type' => 'string', 'format' => 'uri'],
        'integer' => ['type' => 'integer'],
        'number' => ['type' => 'number'],
        'boolean' => ['type' => 'boolean'],
    ];

    public const METHODS = ['GET', 'POST'];

    /**
     * @param  array<string, array{type: string, required: bool, max_length: int|null, description: string|null}>  $fields
     */
    private function __construct(
        public string $purpose,
        public array $fields,
        public ?string $action,
        public string $method,
    ) {}

    /**
     * @param  array<array-key, mixed>  $fields
     *
     * @throws InvalidArgumentException When the purpose is empty, a field is malformed or the method is not GET or POST.
     */
    public static function make(string $policy, string $purpose, array $fields, ?string $action = null, string $method = 'POST'): self
    {
        $purpose = trim($purpose);
        $method = mb_strtoupper(trim($method));
        $action = $action === null || trim($action) === '' ? null : trim($action);

        if ($purpose === '') {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] describes its form with an empty purpose.', $policy));
        }

        if (! in_array($method, self::METHODS, true)) {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] describes its form with method [%s]; use GET or POST.', $policy, $method));
        }

        $normalized = [];

        foreach ($fields as $name => $spec) {
            if (is_int($name)) {
                throw new InvalidArgumentException(sprintf(
                    'Form Shield policy [%s] describes field [%d] with an integer-like name, which PHP stores as an integer key; give the input a name that is not a whole number.',
                    $policy,
                    $name,
                ));
            }

            if (trim($name) === '') {
                throw new InvalidArgumentException(sprintf('Form Shield policy [%s] describes a field without a name; key each field by its input name.', $policy));
            }

            $normalized[$name] = self::field($policy, $name, $spec);
        }

        return new self($purpose, $normalized, $action, $method);
    }

    /**
     * A profile's `description` block: `purpose`, `fields`, `action` and `method`.
     *
     * @throws InvalidArgumentException When the block is malformed.
     */
    public static function fromArray(string $policy, mixed $block): self
    {
        if (! is_array($block)) {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] has a description that is not an array.', $policy));
        }

        $action = $block['action'] ?? null;
        $fields = $block['fields'] ?? [];

        if (! is_array($fields)) {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] has description fields that are not an array.', $policy));
        }

        return self::make(
            $policy,
            Value::string($block['purpose'] ?? null),
            $fields,
            is_string($action) ? $action : null,
            Value::string($block['method'] ?? null, 'POST'),
        );
    }

    /**
     * The block `fromArray()` reads back.
     *
     * @return array{purpose: string, fields: array<string, array{type: string, required: bool, max_length: int|null, description: string|null}>, action: string|null, method: string}
     */
    public function toArray(): array
    {
        return ['purpose' => $this->purpose, 'fields' => $this->fields, 'action' => $this->action, 'method' => $this->method];
    }

    /**
     * The fields as a JSON Schema object, leaving out the names given.
     *
     * @param  list<string>  $without  Names never to describe, such as the shield fields.
     * @return array{type: 'object', properties: array<string, array<string, mixed>>|object, required?: list<string>}
     */
    public function schema(array $without): array
    {
        $properties = [];
        $required = [];

        foreach ($this->fields as $name => $field) {
            if (in_array($name, $without, true)) {
                continue;
            }

            $property = self::TYPES[$field['type']];

            if ($field['max_length'] !== null) {
                $property['maxLength'] = $field['max_length'];
            }

            if ($field['description'] !== null) {
                $property['description'] = $field['description'];
            }

            $properties[$name] = $property;

            if ($field['required']) {
                $required[] = $name;
            }
        }

        $schema = ['type' => 'object', 'properties' => $properties === [] ? (object) [] : $properties];

        if ($required !== []) {
            $schema['required'] = $required;
        }

        return $schema;
    }

    /** The description of one field, or null when it has none or is not described. */
    public function fieldDescription(string $name): ?string
    {
        return $this->fields[$name]['description'] ?? null;
    }

    /**
     * @return array{type: string, required: bool, max_length: int|null, description: string|null}
     */
    private static function field(string $policy, string $name, mixed $spec): array
    {
        $spec = is_string($spec) ? ['type' => $spec] : $spec;

        if (! is_array($spec)) {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] describes field [%s] with neither a type name nor an array.', $policy, $name));
        }

        $type = mb_strtolower(trim(Value::string($spec['type'] ?? null, 'string')));

        if (! array_key_exists($type, self::TYPES)) {
            throw new InvalidArgumentException(sprintf(
                'Form Shield policy [%s] describes field [%s] with unknown type [%s]; use one of %s.',
                $policy,
                $name,
                $type,
                implode(', ', array_keys(self::TYPES)),
            ));
        }

        $maxLength = $spec['max_length'] ?? null;

        if ($maxLength !== null && (! is_int($maxLength) || $maxLength < 1)) {
            throw new InvalidArgumentException(sprintf('Form Shield policy [%s] describes field [%s] with a max_length that is not a positive integer.', $policy, $name));
        }

        $description = trim(Value::string($spec['description'] ?? null));

        return [
            'type' => $type,
            'required' => Value::bool($spec['required'] ?? null),
            'max_length' => $maxLength,
            'description' => $description === '' ? null : $description,
        ];
    }
}
