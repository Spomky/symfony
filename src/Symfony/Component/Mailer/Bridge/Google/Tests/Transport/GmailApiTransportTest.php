<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Bridge\Google\Tests\Transport;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Mailer\Bridge\Google\TokenManager;
use Symfony\Component\Mailer\Bridge\Google\Transport\GmailApiTransport;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\Exception\HttpTransportException;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

class GmailApiTransportTest extends TestCase
{
    #[DataProvider('getTransportData')]
    public function testToString(GmailApiTransport $transport, string $expected)
    {
        $this->assertSame($expected, (string) $transport);
    }

    public static function getTransportData(): array
    {
        return [
            [
                new GmailApiTransport(self::createTokenProvider(), 'user@example.com'),
                'gmail+api://user@example.com',
            ],
        ];
    }

    public function testSend()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://gmail.googleapis.com/gmail/v1/users/fabpot@symfony.com/messages/send', $url);

            $this->assertNotEmpty($options['normalized_headers']['authorization']);
            $this->assertStringContainsString('Bearer ACCESSTOKEN', $options['normalized_headers']['authorization'][0]);

            $body = json_decode($options['body'], true);
            $this->assertArrayHasKey('raw', $body);

            // Decode the raw message and verify basic structure
            $rawMessage = $this->base64UrlDecode($body['raw']);
            $this->assertStringContainsString('From: Fabien <fabpot@symfony.com>', $rawMessage);
            $this->assertStringContainsString('To: Bob <bob@symfony.com>', $rawMessage);
            $this->assertStringContainsString('Subject: Hello!', $rawMessage);
            $this->assertStringContainsString('Hello There!', $rawMessage);

            return new JsonMockResponse(['id' => 'message-id-123', 'threadId' => 'thread-id-456'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $sentMessage = $transport->send($mail);
        $this->assertSame('message-id-123', $sentMessage->getMessageId());
    }

    public function testSendWithCc()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $body = json_decode($options['body'], true);
            $rawMessage = $this->base64UrlDecode($body['raw']);

            $this->assertStringContainsString('Cc: Alice <alice@symfony.com>', $rawMessage);

            return new JsonMockResponse(['id' => 'msg-123'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->cc(new Address('alice@symfony.com', 'Alice'))
            ->text('Hello There!');

        $transport->send($mail);
    }

    public function testSendWithBcc()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $body = json_decode($options['body'], true);
            $rawMessage = $this->base64UrlDecode($body['raw']);

            // the Gmail API takes the recipients from the raw message headers, honors
            // the "Bcc" header for delivery and strips it from the delivered message
            $this->assertStringContainsString('Bcc: ', $rawMessage);
            $this->assertStringContainsString('secret@symfony.com', $rawMessage);

            return new JsonMockResponse(['id' => 'msg-123'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->bcc(new Address('secret@symfony.com', 'Secret'))
            ->text('Hello There!');

        $transport->send($mail);
    }

    public function testSendHtmlEmail()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $body = json_decode($options['body'], true);
            $rawMessage = $this->base64UrlDecode($body['raw']);

            $this->assertStringContainsString('Content-Type: text/html', $rawMessage);
            $this->assertStringContainsString('<html>Hello World!</html>', $rawMessage);

            return new JsonMockResponse(['id' => 'msg-123'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('HTML Email')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->html('<html>Hello World!</html>');

        $transport->send($mail);
    }

    public function testSendWithAttachment()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $body = json_decode($options['body'], true);
            $rawMessage = $this->base64UrlDecode($body['raw']);

            $this->assertStringContainsString('Content-Disposition: attachment', $rawMessage);
            $this->assertStringContainsString('filename=test.txt', $rawMessage);

            return new JsonMockResponse(['id' => 'msg-123'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Email with attachment')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('See attached file.')
            ->attach('file content', 'test.txt', 'text/plain');

        $transport->send($mail);
    }

    public function testNonSuccessCodeThrown()
    {
        $client = new MockHttpClient(static fn (): ResponseInterface => new MockResponse('{"error": {"message": "Quota exceeded"}}', ['http_code' => 429]));

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $this->expectException(HttpTransportException::class);
        $this->expectExceptionMessageMatches('/^Unable to send email via Gmail API/');

        $transport->send($mail);
    }

    public function testCustomEnvelopeRecipientsAreDelivered()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $body = json_decode($options['body'], true);
            $rawMessage = $this->base64UrlDecode($body['raw']);

            $this->assertStringContainsString('To: Bob <bob@symfony.com>', $rawMessage);
            $this->assertStringContainsString('Bcc: ', $rawMessage);
            $this->assertStringContainsString('archive@symfony.com', $rawMessage);

            return new JsonMockResponse(['id' => 'msg-123'], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $envelope = new Envelope(new Address('fabpot@symfony.com'), [new Address('bob@symfony.com'), new Address('archive@symfony.com')]);

        $transport->send($mail, $envelope);
    }

    public function testEnvelopeRecipientsReplaceTheHeaderOnes()
    {
        $rawMessage = null;
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$rawMessage): ResponseInterface {
            if (!str_contains($url, 'oauth2')) {
                $rawMessage = $this->base64UrlDecode(json_decode($options['body'], true)['raw']);
            }

            return new JsonMockResponse(['id' => 'msg-123', 'access_token' => 'ACCESSTOKEN', 'expires_in' => 3600], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->cc(new Address('boss@symfony.com', 'Boss'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $transport->send($mail, new Envelope(new Address('fabpot@symfony.com'), [new Address('staging@symfony.com')]));

        $this->assertStringNotContainsString('bob@symfony.com', $rawMessage);
        $this->assertStringNotContainsString('boss@symfony.com', $rawMessage);
        $this->assertStringContainsString('Bcc: staging@symfony.com', $rawMessage);
    }

    public function testTheSentMessageIdIsTheOneOfTheRawMessage()
    {
        $rawMessage = null;
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$rawMessage): ResponseInterface {
            if (!str_contains($url, 'oauth2')) {
                $rawMessage = $this->base64UrlDecode(json_decode($options['body'], true)['raw']);
            }

            return new JsonMockResponse(['id' => 'msg-123', 'access_token' => 'ACCESSTOKEN', 'expires_in' => 3600], ['http_code' => 200]);
        });

        $transport = new GmailApiTransport(self::createTokenProvider(), 'fabpot@symfony.com', $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $sentMessage = $transport->send($mail);

        preg_match('/^Message-ID: (.*)$/mi', $rawMessage, $sent);
        preg_match('/^Message-ID: (.*)$/mi', $sentMessage->toString(), $reported);

        $this->assertSame(trim($reported[1]), trim($sent[1]));
    }

    #[Group('legacy')]
    #[IgnoreDeprecations]
    public function testSendsTheTokenOfADeprecatedTokenManager()
    {
        $this->expectUserDeprecationMessage(\sprintf('Since symfony/google-mailer 8.3: Passing a "%s" to "%s::__construct()" is deprecated, pass a "%s" instead.', TokenManager::class, GmailApiTransport::class, TokenProviderInterface::class));

        $tokenManager = new TokenManager(
            'service@example.iam.gserviceaccount.com',
            file_get_contents(__DIR__.'/../Fixtures/private_key.pem'),
            'user@example.com',
            new MockHttpClient(new JsonMockResponse(['access_token' => 'LEGACYTOKEN', 'expires_in' => 3600])),
        );
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('Authorization: Bearer LEGACYTOKEN', $options['normalized_headers']['authorization'][0]);

            return new JsonMockResponse(['id' => 'msg-123']);
        });

        (new GmailApiTransport($tokenManager, 'fabpot@symfony.com', $client))->send(self::createEmail());
    }

    public function testARefusedTokenRequestIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $tokenResponse = new MockResponse('{"error": "invalid_grant"}', ['http_code' => 400]);
        $client = new MockHttpClient(static fn (): never => throw new \LogicException('No email can be sent without a token.'));
        $transport = new GmailApiTransport(self::createFailingTokenProvider(new TokenRequestException('The token endpoint refused the request.', 'invalid_grant', null, null, $tokenResponse)), 'fabpot@symfony.com', $client);

        try {
            $transport->send(self::createEmail());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', HttpTransportException::class));
        } catch (HttpTransportException $e) {
            $this->assertSame('Unable to authenticate with Google: The token endpoint refused the request.', $e->getMessage());
            $this->assertSame($tokenResponse, $e->getResponse());
            $this->assertInstanceOf(TokenRequestException::class, $e->getPrevious());
        }
    }

    public function testAnUnusableTokenResponseIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $tokenResponse = new MockResponse('{}');
        $transport = new GmailApiTransport(self::createFailingTokenProvider(new InvalidTokenResponseException('The token endpoint answered without an "access_token".', $tokenResponse)), 'fabpot@symfony.com', new MockHttpClient());

        try {
            $transport->send(self::createEmail());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', HttpTransportException::class));
        } catch (HttpTransportException $e) {
            $this->assertSame($tokenResponse, $e->getResponse());
            $this->assertInstanceOf(InvalidTokenResponseException::class, $e->getPrevious());
        }
    }

    public function testATokenRequestThatGotNoResponseIsATransportFailure()
    {
        $transport = new GmailApiTransport(self::createFailingTokenProvider(new TokenRequestException('The token request failed.')), 'fabpot@symfony.com', new MockHttpClient());

        try {
            $transport->send(self::createEmail());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertNotInstanceOf(HttpTransportException::class, $e);
            $this->assertSame('Unable to authenticate with Google: The token request failed.', $e->getMessage());
            $this->assertInstanceOf(TokenRequestException::class, $e->getPrevious());
        }
    }

    private static function createTokenProvider(): TokenProviderInterface
    {
        return new class implements TokenProviderInterface {
            public function getAccessToken(): AccessToken
            {
                return new AccessToken('ACCESSTOKEN', 'Bearer');
            }

            public function invalidate(AccessToken $token): void
            {
            }
        };
    }

    private static function createFailingTokenProvider(\Throwable $exception): TokenProviderInterface
    {
        return new class($exception) implements TokenProviderInterface {
            public function __construct(
                private readonly \Throwable $exception,
            ) {
            }

            public function getAccessToken(): AccessToken
            {
                throw $this->exception;
            }

            public function invalidate(AccessToken $token): void
            {
            }
        };
    }

    private static function createEmail(): Email
    {
        return (new Email())
            ->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');
    }

    private function base64UrlDecode(string $data): string
    {
        return base64_decode(strtr($data, '-_', '+/'));
    }
}
