<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\DependencyInjection;

use Symfony\Component\DependencyInjection\Argument\TaggedIteratorArgument;
use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\Compiler\PriorityTaggedServiceTrait;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Exception\InvalidArgumentException;
use Symfony\Component\DependencyInjection\Reference;

/**
 * Builds each type the "security_oauth" configuration names with the factory tagged with that name.
 *
 * The service of a configured type carries the "security_oauth.type" tag, with the tag of its factories and the path of its option.
 * A factory is named by the "type" attribute of its tag, or by #[AsTaggedItem] when autoconfigured.
 * The three tags of the factories are read even when no type uses them, so that two factories of one type are always refused, and an unused one is not reported as an unused tag.
 *
 * @author Florent Morselli <florent.morselli@spomky-labs.com>
 *
 * @internal
 */
final class ResolveTypeFactoriesPass implements CompilerPassInterface
{
    use PriorityTaggedServiceTrait;

    private const FACTORY_TAGS = [
        'security_oauth.access_token_type_factory',
        'security_oauth.client_authentication_factory',
        'security_oauth.grant_factory',
    ];

    public function process(ContainerBuilder $container): void
    {
        $factories = [];

        foreach (self::FACTORY_TAGS as $factoryTag) {
            $factories[$factoryTag] = $this->findFactories($factoryTag, $container);
        }

        foreach ($container->findTaggedServiceIds('security_oauth.type') as $id => $tags) {
            ['factory_tag' => $factoryTag, 'path' => $path] = $tags[0];
            $definition = $container->getDefinition($id);
            $type = $definition->getArgument(0);

            if (!isset($factories[$factoryTag][$type])) {
                $types = array_keys($factories[$factoryTag]);
                sort($types);

                throw new InvalidArgumentException(\sprintf('The "%s" type of the "%s" option has no factory tagged "%s". Known types are "%s".', $type, $path, $factoryTag, implode('", "', $types)));
            }

            $definition
                ->setFactory([new Reference($factories[$factoryTag][$type]), 'create'])
                ->clearTag('security_oauth.type');
        }
    }

    /**
     * Maps each type to the id of the factory tagged with it.
     *
     * Each factory is read on its own, so that two factories tagged with the same type are refused, and none silently replaces the other.
     *
     * @return array<string, string>
     */
    private function findFactories(string $tag, ContainerBuilder $container): array
    {
        $ids = array_keys($container->findTaggedServiceIds($tag));
        $factories = [];

        foreach ($ids as $id) {
            foreach (array_keys($this->findAndSortTaggedServices(new TaggedIteratorArgument($tag, 'type', true), $container, array_diff($ids, [$id]))) as $type) {
                if (isset($factories[$type])) {
                    throw new InvalidArgumentException(\sprintf('The "%s" and "%s" services are both tagged "%s" with the "%s" type.', $factories[$type], $id, $tag, $type));
                }

                $factories[$type] = $id;
            }
        }

        return $factories;
    }
}
