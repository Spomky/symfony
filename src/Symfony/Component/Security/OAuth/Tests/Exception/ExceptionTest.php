<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\Exception;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\Exception\AuthorizationServerMetadataException;
use Symfony\Component\Security\OAuth\Exception\ExceptionInterface;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;

class ExceptionTest extends TestCase
{
    /**
     * The classes deprecated in security-http threw the SPL exceptions, which code catching them still expects.
     */
    #[DataProvider('provideExceptions')]
    public function testExtendsTheSplException(string $exception, string $splException)
    {
        $this->assertTrue(is_subclass_of($exception, $splException));
        $this->assertTrue(is_subclass_of($exception, ExceptionInterface::class));
    }

    public static function provideExceptions(): iterable
    {
        yield [InvalidArgumentException::class, \InvalidArgumentException::class];
        yield [LogicException::class, \LogicException::class];
        yield [InvalidTokenResponseException::class, \RuntimeException::class];
        yield [TokenRequestException::class, \RuntimeException::class];
        yield [AuthorizationServerMetadataException::class, \RuntimeException::class];
    }

    public function testATokenRequestExceptionCarriesTheErrorOfTheServer()
    {
        $previous = new \RuntimeException('previous');
        $exception = new TokenRequestException('message', 'invalid_grant', 'The assertion expired.', $previous);

        $this->assertSame('message', $exception->getMessage());
        $this->assertSame('invalid_grant', $exception->getError());
        $this->assertSame('The assertion expired.', $exception->getErrorDescription());
        $this->assertSame($previous, $exception->getPrevious());
    }

    public function testATokenRequestExceptionCarriesNoErrorByDefault()
    {
        $exception = new TokenRequestException('message');

        $this->assertNull($exception->getError());
        $this->assertNull($exception->getErrorDescription());
        $this->assertNull($exception->getPrevious());
        $this->assertNull($exception->getResponse());
    }

    public function testATokenRequestExceptionCarriesTheResponse()
    {
        $response = new MockResponse();

        $this->assertSame($response, (new TokenRequestException('message', null, null, null, $response))->getResponse());
    }

    public function testAnInvalidTokenResponseExceptionCarriesTheResponse()
    {
        $previous = new \RuntimeException('previous');
        $response = new MockResponse();
        $exception = new InvalidTokenResponseException('message', $response, $previous);

        $this->assertSame('message', $exception->getMessage());
        $this->assertSame($response, $exception->getResponse());
        $this->assertSame($previous, $exception->getPrevious());
        $this->assertNull((new InvalidTokenResponseException('message'))->getResponse());
    }
}
