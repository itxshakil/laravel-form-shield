<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Rector\Rules;

use Itxshakil\FormShield\Verdict;
use PhpParser\Node;
use PhpParser\Node\Expr\BooleanNot;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Identifier;
use PHPStan\Type\ObjectType;
use Rector\Rector\AbstractRector;
use Symplify\RuleDocGenerator\ValueObject\CodeSample\CodeSample;
use Symplify\RuleDocGenerator\ValueObject\RuleDefinition;

/**
 * `! $verdict->isSpam` becomes `$verdict->passes()`, and a bare
 * `$verdict->isSpam` becomes `$verdict->action->isQuarantinedOrBanned()`.
 * Only on a Verdict: any other object's `isSpam` is left alone.
 *
 * `passes()` is true for Allow only, so an expired or rate-limited verdict,
 * which `! isSpam` let through, no longer passes.
 */
final class IsSpamToActionRector extends AbstractRector
{
    public function getRuleDefinition(): RuleDefinition
    {
        return new RuleDefinition('Replace the 1.x `isSpam` verdict property with the 2.0 action', [
            new CodeSample(
                'if (! $verdict->isSpam) { save(); }',
                'if ($verdict->passes()) { save(); }',
            ),
            new CodeSample(
                '$flagged = $verdict->isSpam;',
                '$flagged = $verdict->action->isQuarantinedOrBanned();',
            ),
        ]);
    }

    /** @return array<class-string<Node>> */
    public function getNodeTypes(): array
    {
        return [BooleanNot::class, PropertyFetch::class];
    }

    public function refactor(Node $node): ?Node
    {
        if ($node instanceof BooleanNot) {
            if (! $node->expr instanceof PropertyFetch || ! $this->isIsSpam($node->expr)) {
                return null;
            }

            return new MethodCall($node->expr->var, new Identifier('passes'));
        }

        if (! $node instanceof PropertyFetch || ! $this->isIsSpam($node)) {
            return null;
        }

        return new MethodCall(new PropertyFetch($node->var, 'action'), new Identifier('isQuarantinedOrBanned'));
    }

    private function isIsSpam(PropertyFetch $fetch): bool
    {
        return $this->isName($fetch->name, 'isSpam') && $this->isObjectType($fetch->var, new ObjectType(Verdict::class));
    }
}
