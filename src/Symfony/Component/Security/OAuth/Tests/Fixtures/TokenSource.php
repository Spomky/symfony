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

use Symfony\Component\Security\OAuth\Grant\TokenSourceInterface;

final class TokenSource implements TokenSourceInterface
{
    public int $reads = 0;

    public function __construct(
        #[\SensitiveParameter] public string $token,
    ) {
    }

    public function getToken(): string
    {
        ++$this->reads;

        return $this->token;
    }
}
