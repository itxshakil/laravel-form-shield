<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Rector\Rules;

use Itxshakil\FormShield\Events\SubmissionInspected;
use Itxshakil\FormShield\Events\SubmissionQuarantined;
use PhpParser\Comment;
use PhpParser\Node;
use PhpParser\Node\Expr\PropertyFetch;
use PhpParser\Node\Stmt;
use PhpParser\Node\Stmt\Echo_;
use PhpParser\Node\Stmt\Expression;
use PhpParser\Node\Stmt\Return_;
use PhpParser\NodeFinder;
use PHPStan\Type\ObjectType;
use Rector\Rector\AbstractRector;
use Symplify\RuleDocGenerator\ValueObject\CodeSample\CodeSample;
use Symplify\RuleDocGenerator\ValueObject\RuleDefinition;

/**
 * In 2.0 `$event->submission` on SubmissionInspected and SubmissionQuarantined
 * is a SubmissionSnapshot, not the live Submission. The code keeps working
 * only for what the snapshot carries, so this leaves a TODO to check it.
 */
final class EventSubmissionPropertyRector extends AbstractRector
{
    public const COMMENT = '// TODO(form-shield 2.0): $event->submission is a SubmissionSnapshot';

    public function getRuleDefinition(): RuleDefinition
    {
        return new RuleDefinition('Flag listeners that read `$event->submission`', [
            new CodeSample(
                '$email = $event->submission->email();',
                "// TODO(form-shield 2.0): \$event->submission is a SubmissionSnapshot\n\$email = \$event->submission->email();",
            ),
        ]);
    }

    /** @return array<class-string<Node>> */
    public function getNodeTypes(): array
    {
        return [Expression::class, Return_::class, Echo_::class];
    }

    public function refactor(Node $node): ?Node
    {
        if (! $node instanceof Stmt) {
            return null;
        }

        foreach ($node->getComments() as $comment) {
            if (str_contains($comment->getText(), 'TODO(form-shield 2.0)')) {
                return null;
            }
        }

        $fetch = (new NodeFinder)->findFirst(
            $node,
            fn (Node $inner): bool => $inner instanceof PropertyFetch
                && $this->isName($inner->name, 'submission')
                && ($this->isObjectType($inner->var, new ObjectType(SubmissionInspected::class))
                    || $this->isObjectType($inner->var, new ObjectType(SubmissionQuarantined::class))),
        );

        if ($fetch === null) {
            return null;
        }

        $node->setAttribute('comments', [...$node->getComments(), new Comment(self::COMMENT)]);

        return $node;
    }
}
