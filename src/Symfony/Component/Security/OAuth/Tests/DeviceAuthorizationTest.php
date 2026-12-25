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
use Symfony\Component\Security\OAuth\DeviceAuthorization;

class DeviceAuthorizationTest extends TestCase
{
    public function testHoldsWhatTheResponseSaid()
    {
        $expiresAt = new \DateTimeImmutable('2026-12-25 10:30:00 UTC');
        $authorization = new DeviceAuthorization('device-code-1', 'WDJB-MJHT', 'https://as.example.com/device', $expiresAt, 10, 'https://as.example.com/device?user_code=WDJB-MJHT', ['message' => 'Enter the code.']);

        $this->assertSame('device-code-1', $authorization->getDeviceCode());
        $this->assertSame('WDJB-MJHT', $authorization->getUserCode());
        $this->assertSame('https://as.example.com/device', $authorization->getVerificationUri());
        $this->assertSame($expiresAt, $authorization->getExpiresAt());
        $this->assertSame(10, $authorization->getInterval());
        $this->assertSame('https://as.example.com/device?user_code=WDJB-MJHT', $authorization->getVerificationUriComplete());
        $this->assertSame(['message' => 'Enter the code.'], $authorization->getExtraParameters());
    }

    public function testWaitsFiveSecondsBetweenTwoPollsByDefault()
    {
        $authorization = new DeviceAuthorization('device-code-1', 'WDJB-MJHT', 'https://as.example.com/device', new \DateTimeImmutable());

        $this->assertSame(5, $authorization->getInterval());
        $this->assertNull($authorization->getVerificationUriComplete());
        $this->assertSame([], $authorization->getExtraParameters());
    }

    public function testKeepsTheDeviceCodeOutOfStackTraces()
    {
        $parameters = (new \ReflectionMethod(DeviceAuthorization::class, '__construct'))->getParameters();

        $this->assertSame('deviceCode', $parameters[0]->getName());
        $this->assertNotEmpty($parameters[0]->getAttributes(\SensitiveParameter::class));
    }
}
