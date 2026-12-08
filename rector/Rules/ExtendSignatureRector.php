<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Rector\Rules;

use Itxshakil\FormShield\Facades\FormShield as FormShieldFacade;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Profile;
use PhpParser\Node;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Name\FullyQualified;
use PHPStan\Type\ObjectType;
use Rector\Rector\AbstractRector;
use Symplify\RuleDocGenerator\ValueObject\CodeSample\CodeSample;
use Symplify\RuleDocGenerator\ValueObject\RuleDefinition;

/**
 * A closure signal now receives the resolved Policy, not the 1.x Profile:
 * `FormShield::extend('x', fn (Submission $s, Profile $p) => ...)`.
 * The weight argument is unchanged, and the closure may now also return a
 * Finding or null, which needs no edit.
 */
final class ExtendSignatureRector extends AbstractRector
{
    public function getRuleDefinition(): RuleDefinition
    {
        return new RuleDefinition('Type the second parameter of an extend() closure as Policy', [
            new CodeSample(
                "FormShield::extend('x', fn (Submission \$s, Profile \$p) => true, 2);",
                "FormShield::extend('x', fn (Submission \$s, \\Itxshakil\\FormShield\\Policy \$p) => true, 2);",
            ),
        ]);
    }

    /** @return array<class-string<Node>> */
    public function getNodeTypes(): array
    {
        return [StaticCall::class, MethodCall::class];
    }

    public function refactor(Node $node): ?Node
    {
        if (! $node instanceof StaticCall && ! $node instanceof MethodCall) {
            return null;
        }

        if (! $this->isName($node->name, 'extend') || ! $this->isFormShield($node)) {
            return null;
        }

        $argument = $node->getArgs()[1] ?? null;
        $closure = $argument?->value;

        if (! $closure instanceof Closure && ! $closure instanceof ArrowFunction) {
            return null;
        }

        $parameter = $closure->params[1] ?? null;

        if ($parameter === null || $parameter->type === null || ! $this->isName($parameter->type, Profile::class)) {
            return null;
        }

        $parameter->type = new FullyQualified(Policy::class);

        return $node;
    }

    private function isFormShield(StaticCall|MethodCall $call): bool
    {
        if ($call instanceof StaticCall) {
            return $this->isNames($call->class, [FormShieldFacade::class, FormShield::class]);
        }

        return $this->isObjectType($call->var, new ObjectType(FormShield::class));
    }
}
