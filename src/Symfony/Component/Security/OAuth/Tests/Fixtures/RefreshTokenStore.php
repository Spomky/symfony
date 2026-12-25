<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\Fixtures;

use Symfony\Component\Security\OAuth\Grant\RefreshTokenStoreInterface;

final class RefreshTokenStore implements RefreshTokenStoreInterface
{
    /**
     * @var list<string>
     */
    public array $saved = [];

    public int $reads = 0;

    public function __construct(
        private readonly string $key,
        #[\SensitiveParameter] private string $refreshToken,
    ) {
    }

    public function getKey(): string
    {
        return $this->key;
    }

    public function getRefreshToken(): string
    {
        ++$this->reads;

        return $this->refreshToken;
    }

    public function saveRefreshToken(#[\SensitiveParameter] string $refreshToken): void
    {
        $this->saved[] = $this->refreshToken = $refreshToken;
    }
}
