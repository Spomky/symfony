<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\OAuth\AccessToken;

class AccessTokenTest extends TestCase
{
    public function testHoldsWhatTheResponseSaid()
    {
        $expiresAt = new \DateTimeImmutable('2026-12-24 11:00:00 UTC');
        $token = new AccessToken('access-123', 'DPoP', $expiresAt, ['read', 'write'], 'refresh-456', ['id_token' => 'id-token']);

        $this->assertSame('access-123', $token->getToken());
        $this->assertSame('DPoP', $token->getTokenType());
        $this->assertSame($expiresAt, $token->getExpiresAt());
        $this->assertSame(['read', 'write'], $token->getScopes());
        $this->assertSame('refresh-456', $token->getRefreshToken());
        $this->assertSame(['id_token' => 'id-token'], $token->getExtraParameters());
    }

    public function testNeedsOnlyTheTokenAndItsType()
    {
        $token = new AccessToken('access-123', 'Bearer');

        $this->assertNull($token->getExpiresAt());
        $this->assertSame([], $token->getScopes());
        $this->assertNull($token->getRefreshToken());
        $this->assertSame([], $token->getExtraParameters());
    }

    public function testKeepsTheTokensOutOfStackTraces()
    {
        $parameters = (new \ReflectionMethod(AccessToken::class, '__construct'))->getParameters();

        $this->assertNotEmpty($parameters[0]->getAttributes(\SensitiveParameter::class));
        $this->assertNotEmpty($parameters[4]->getAttributes(\SensitiveParameter::class));
    }
}
