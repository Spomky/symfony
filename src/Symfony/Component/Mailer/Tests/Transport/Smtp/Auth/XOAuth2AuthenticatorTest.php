<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Tests\Transport\Smtp\Auth;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Mailer\Exception\LogicException;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mailer\Tests\Transport\Smtp\DummyStream;
use Symfony\Component\Mailer\Transport\Smtp\Auth\LoginAuthenticator;
use Symfony\Component\Mailer\Transport\Smtp\Auth\XOAuth2Authenticator;
use Symfony\Component\Mailer\Transport\Smtp\EsmtpTransport;
use Symfony\Component\Mime\Email;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;

class XOAuth2AuthenticatorTest extends TestCase
{
    public function testWithoutTokenProviderPresentsThePassword()
    {
        $stream = new XOAuth2Stream('p4ssw0rd');
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator()]);

        $transport->send($this->createEmail());

        $this->assertSame(self::authCommand('p4ssw0rd'), $stream->getCommands()[1]);
    }

    #[DataProvider('bearerTokenTypeProvider')]
    public function testPresentsTheTokenOfTheProviderInPlaceOfThePassword(string $tokenType)
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', $tokenType));
        $stream = new XOAuth2Stream('provider-token');
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator($tokenProvider)]);

        $transport->send($this->createEmail());

        $this->assertSame(self::authCommand('provider-token'), $stream->getCommands()[1]);
        $this->assertSame("MAIL FROM:<sender@example.org>\r\n", $stream->getCommands()[2]);
    }

    public static function bearerTokenTypeProvider(): iterable
    {
        yield ['Bearer'];
        yield ['bearer'];
    }

    public function testRefusedTokenIsInvalidatedWithoutRetryAndTheNextAuthenticatorIsTried()
    {
        $token = new AccessToken('provider-token', 'Bearer');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn($token);
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($token));
        $stream = new DummyStream();
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator($tokenProvider), new LoginAuthenticator()]);

        try {
            $transport->send($this->createEmail());
            $this->fail('The refusal of every authenticator fails the email.');
        } catch (TransportException $e) {
            $this->assertStringStartsWith('Failed to authenticate on SMTP server with username "testuser" using the following authenticators: "XOAUTH2", "LOGIN".', $e->getMessage());
        }

        $this->assertSame([
            "EHLO [127.0.0.1]\r\n",
            self::authCommand('provider-token'),
            "RSET\r\n",
            "AUTH LOGIN\r\n",
            "dGVzdHVzZXI=\r\n",
            "cDRzc3cwcmQ=\r\n",
            "RSET\r\n",
        ], $stream->getCommands());
    }

    public function testNextEmailPresentsTheTokenThatReplacesTheRefusedOne()
    {
        $refusedToken = new AccessToken('refused-token', 'Bearer');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->exactly(2))->method('getAccessToken')->willReturn($refusedToken, new AccessToken('provider-token', 'Bearer'));
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($refusedToken));
        $stream = new XOAuth2Stream('provider-token');
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator($tokenProvider)]);

        try {
            $transport->send($this->createEmail());
            $this->fail('A refused token fails the email.');
        } catch (TransportException) {
        }

        $stream->clearCommands();
        $transport->send($this->createEmail());

        $this->assertSame(self::authCommand('provider-token'), $stream->getCommands()[1]);
    }

    public function testFailureToGetATokenIsWrapped()
    {
        $exception = new TokenRequestException('The token endpoint refused the request: "invalid_client".', 'invalid_client');
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willThrowException($exception);
        $stream = new DummyStream();
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator($tokenProvider)]);

        try {
            $transport->send($this->createEmail());
            $this->fail('A token the provider cannot get fails the email.');
        } catch (TransportException $e) {
            $this->assertSame('Unable to get the XOAUTH2 access token: The token endpoint refused the request: "invalid_client".', $e->getMessage());
            $this->assertSame($exception, $e->getPrevious());
        }

        $this->assertSame(["EHLO [127.0.0.1]\r\n"], $stream->getCommands());
    }

    public function testTokenThatIsNotABearerTokenIsRefused()
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', 'DPoP'));
        $stream = new DummyStream();
        $transport = $this->createTransport($stream, [new XOAuth2Authenticator($tokenProvider)]);

        try {
            $transport->send($this->createEmail());
            $this->fail('A token XOAUTH2 cannot present fails the email.');
        } catch (LogicException $e) {
            $this->assertSame('The token provider gave a "DPoP" access token, and XOAUTH2 presents bearer tokens only.', $e->getMessage());
        }

        $this->assertSame(["EHLO [127.0.0.1]\r\n"], $stream->getCommands());
    }

    private function createTransport(DummyStream $stream, array $authenticators): EsmtpTransport
    {
        $transport = new EsmtpTransport('localhost', 0, null, null, null, $stream, $authenticators);
        $transport->setUsername('testuser');
        $transport->setPassword('p4ssw0rd');

        return $transport;
    }

    private function createEmail(): Email
    {
        return (new Email())->from('sender@example.org')->to('recipient@example.org')->text('.');
    }

    private static function authCommand(string $token): string
    {
        return 'AUTH XOAUTH2 '.base64_encode("user=testuser\1auth=Bearer {$token}\1\1")."\r\n";
    }
}

class XOAuth2Stream extends DummyStream
{
    private bool $accepted = false;

    public function __construct(
        private string $acceptedToken,
    ) {
    }

    public function write(string $bytes, $debug = true): void
    {
        parent::write($bytes, $debug);

        $this->accepted = 'AUTH XOAUTH2 '.base64_encode("user=testuser\1auth=Bearer {$this->acceptedToken}\1\1")."\r\n" === $bytes;
    }

    public function readLine(): string
    {
        return $this->accepted ? "235 2.7.0 Accepted\r\n" : parent::readLine();
    }
}
