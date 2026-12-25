<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\Grant;

use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\DeviceCodeGrant;

class DeviceCodeGrantTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    public function testHasTheGrantTypeOfRfc8628()
    {
        $this->assertSame('urn:ietf:params:oauth:grant-type:device_code', (new DeviceCodeGrant('device-code-1'))->getGrantType());
    }

    public function testSendsTheDeviceCodeAlone()
    {
        $this->assertSame(['device_code' => 'device-code-1'], (new DeviceCodeGrant('device-code-1'))->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testItsStableParametersHoldAHashOfTheDeviceCodeInPlaceOfTheCode()
    {
        $stable = (new DeviceCodeGrant('device-code-1'))->getStableParameters(self::TOKEN_ENDPOINT);

        $this->assertSame(['device_code' => ['sha256' => hash('sha256', 'device-code-1')]], $stable);
        $this->assertStringNotContainsString('device-code-1', json_encode($stable, \JSON_THROW_ON_ERROR));
    }

    public function testTwoDeviceCodesHaveDifferentStableParameters()
    {
        $this->assertNotSame((new DeviceCodeGrant('device-code-1'))->getStableParameters(self::TOKEN_ENDPOINT), (new DeviceCodeGrant('device-code-2'))->getStableParameters(self::TOKEN_ENDPOINT));
    }

    public function testRefusesAnEmptyDeviceCode()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The device code of an OAuth2 device authorization grant cannot be empty.');

        new DeviceCodeGrant('');
    }

    /**
     * The device code is replaced by a SensitiveParameterValue in the arguments of a stack trace, which PHP only records with zend.exception_ignore_args off.
     */
    public function testKeepsTheDeviceCodeOutOfStackTraces()
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');

        try {
            new DeviceCodeGrant('');
            $this->fail('The grant must refuse an empty device code.');
        } catch (InvalidArgumentException $e) {
            $frame = $e->getTrace()[0];
        } finally {
            ini_set('zend.exception_ignore_args', $ignoreArgs);
        }

        $this->assertSame([DeviceCodeGrant::class, '__construct'], [$frame['class'], $frame['function']]);
        $this->assertInstanceOf(\SensitiveParameterValue::class, $frame['args'][0]);
        $this->assertNotEmpty((new \ReflectionMethod(DeviceCodeGrant::class, '__construct'))->getParameters()[0]->getAttributes(\SensitiveParameter::class));
    }
}
