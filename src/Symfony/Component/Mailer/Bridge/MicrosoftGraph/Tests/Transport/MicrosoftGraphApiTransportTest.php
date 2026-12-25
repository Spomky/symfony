<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Mailer\Bridge\MicrosoftGraph\Tests\Transport;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\IgnoreDeprecations;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Mailer\Bridge\MicrosoftGraph\TokenManager;
use Symfony\Component\Mailer\Bridge\MicrosoftGraph\Transport\MicrosoftGraphApiTransport;
use Symfony\Component\Mailer\Envelope;
use Symfony\Component\Mailer\Exception\HttpTransportException;
use Symfony\Component\Mailer\Exception\TransportException;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Symfony\Component\Mime\Part\DataPart;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

class MicrosoftGraphApiTransportTest extends TestCase
{
    #[DataProvider('getTransportData')]
    public function testToString(MicrosoftGraphApiTransport $transport, string $expected)
    {
        $this->assertSame($expected, (string) $transport);
    }

    public static function getTransportData(): array
    {
        return [
            [
                new MicrosoftGraphApiTransport('graph.ms.com', self::createTokenProvider(), false),
                'microsoftgraph+api://graph.ms.com',
            ],
        ];
    }

    public function testSend()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $this->assertNotEmpty($options['normalized_headers']['authorization']);

            $message = json_decode($options['body'], true)['message'];

            $this->assertSame('Fabien', $message['sender']['emailAddress']['name']);
            $this->assertSame('fabpot@symfony.com', $message['sender']['emailAddress']['address']);

            $this->assertSame('Hello!', $message['subject']);

            $mailBody = $message['body'];
            $this->assertSame('Hello There!', $mailBody['content']);
            $this->assertSame('text', $mailBody['contentType']);

            $this->assertSame('normal', $message['importance']);

            $this->assertCount(1, $message['toRecipients']);
            $this->assertSame('Bob', $message['toRecipients'][0]['emailAddress']['name']);
            $this->assertSame('bob@symfony.com', $message['toRecipients'][0]['emailAddress']['address']);

            $this->assertCount(1, $message['replyTo']);
            $this->assertArrayNotHasKey('name', $message['replyTo'][0]['emailAddress']);
            $this->assertSame('bob@symfony.com', $message['replyTo'][0]['emailAddress']['address']);

            $attachment = $message['attachments'][0];
            $this->assertSame('#microsoft.graph.fileAttachment', $attachment['@odata.type']);
            $this->assertSame('Hello There!', $attachment['name']);
            $this->assertSame(base64_encode('content'), $attachment['contentBytes']);
            $this->assertSame('text/plain', $attachment['contentType']);
            $this->assertArrayNotHasKey('contentId', $attachment);
            $this->assertArrayNotHasKey('isInline', $attachment);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->replyTo('bob@symfony.com')
            ->text('Hello There!')
            ->attach('content', 'Hello There!', 'text/plain');

        $transport->send($mail);
    }

    public function testCcBcc()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $message = json_decode($options['body'], true)['message'];

            $this->assertCount(1, $message['ccRecipients']);
            $this->assertSame('Alice', $message['ccRecipients'][0]['emailAddress']['name']);
            $this->assertSame('alice-cc@symfony.com', $message['ccRecipients'][0]['emailAddress']['address']);

            $this->assertCount(1, $message['bccRecipients']);
            $this->assertSame('Alice', $message['bccRecipients'][0]['emailAddress']['name']);
            $this->assertSame('alice-bcc@symfony.com', $message['bccRecipients'][0]['emailAddress']['address']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->cc(new Address('alice-cc@symfony.com', 'Alice'))
            ->bcc(new Address('alice-bcc@symfony.com', 'Alice'))
            ->text('Hello world');

        $transport->send($mail);
    }

    public function testEnvelopeRecipientsAreUsedInsteadOfToHeader()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $message = json_decode($options['body'], true)['message'];

            $this->assertCount(1, $message['toRecipients']);
            $this->assertSame('override@symfony.com', $message['toRecipients'][0]['emailAddress']['address']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $transport->send($mail, new Envelope(new Address('fabpot@symfony.com'), [new Address('override@symfony.com')]));
    }

    public function testHtmlBody()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $message = json_decode($options['body'], true)['message'];

            $mailBody = $message['body'];
            $this->assertSame('<html>Hello There!</html>', $mailBody['content']);
            $this->assertSame('html', $mailBody['contentType']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->html('<html>Hello There!</html>');

        $transport->send($mail);
    }

    public function testEmbeddedAttachment()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $message = json_decode($options['body'], true)['message'];

            $attachment = $message['attachments'][0];
            $this->assertSame('Embedded content', $attachment['name']);
            $this->assertSame('Y29udGVudA==', $attachment['contentBytes']);
            $this->assertMatchesRegularExpression('/^[0-9a-f]{32}@symfony$/', $attachment['contentId']);
            $this->assertTrue($attachment['isInline']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->embed('content', 'Embedded content', 'text/plain');

        $transport->send($mail);
    }

    public function testInlineAttachmentWithContentId()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $message = json_decode($options['body'], true)['message'];

            $this->assertSame('logo.png', $message['attachments'][0]['name']);
            $this->assertSame('test_cid@symfony', $message['attachments'][0]['contentId']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->html('<img src="cid:test_cid@symfony">')
            ->addPart((new DataPart('content', 'logo.png', 'image/png'))->asInline()->setContentId('test_cid@symfony'));

        $transport->send($mail);
    }

    #[DataProvider('provideInlineAttachmentNames')]
    public function testInlineAttachmentWithoutContentId(?string $name, string $expectedContentId)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use ($expectedContentId): ResponseInterface {
            $message = json_decode($options['body'], true)['message'];

            $this->assertMatchesRegularExpression($expectedContentId, $message['attachments'][0]['contentId']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->html('<img src="cid:'.$name.'">')
            ->embed('content', $name, 'image/png');

        $transport->send($mail);
    }

    public static function provideInlineAttachmentNames(): iterable
    {
        yield 'word' => ['logo', '/^logo$/D'];
        yield 'file name' => ['my-logo.min-2.png', '/^my-logo\.min-2\.png$/D'];
        yield 'name with an at sign' => ['logo@2x-dark.min-2.png', '/^logo@2x-dark\.min-2\.png$/D'];
        yield 'no name' => [null, '/^[0-9a-f]{32}@symfony$/D'];
        yield 'name with a space' => ['my logo.png', '/^[0-9a-f]{32}@symfony$/D'];
        yield 'name with a trailing line feed' => ["logo.png\n", '/^[0-9a-f]{32}@symfony$/D'];
        yield 'name with consecutive dots' => ['logo..png', '/^[0-9a-f]{32}@symfony$/D'];
    }

    public function testRespectsNoSaveParameter()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $body = json_decode($options['body'], true);

            $this->assertFalse($body['saveToSentItems']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');

        $transport->send($mail);
    }

    public function testCustomHeader()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $message = json_decode($options['body'], true)['message'];

            $headers = $message['internetMessageHeaders'];
            $this->assertCount(1, $headers);
            $this->assertSame('X-Something', $headers[0]['name']);
            $this->assertSame('HeaderValue', $headers[0]['value']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');
        $mail->getHeaders()->addHeader('X-Something', 'HeaderValue');

        $transport->send($mail);
    }

    #[DataProvider('headersToByPassProvider')]
    public function testHeadersToBypass(string $header, string $value)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $message = json_decode($options['body'], true)['message'];

            $headers = $message['internetMessageHeaders'] ?? null;

            $this->assertNull($headers);

            return new MockResponse('', ['http_code' => 202]);
        });
        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);
        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');
        $mail->getHeaders()->addHeader($header, $value);
        $transport->send($mail);
    }

    public static function headersToByPassProvider()
    {
        return [
            ['x-ms-client-request-id', 'id'],
            ['operation-id', 'operation-id'],
            ['authorization', 'auth'],
            ['x-ms-content-sha256', 'hash'],
            ['received', 'from localhost'],
            ['dkim-signature', 'signature'],
            ['content-transfer-encoding', 'quoted-printable'],
            ['sender', 'hugo@example.com'],
            ['cc', 'alice@example.com'],
            ['bcc', 'bob@example.com'],
            ['content-type', 'text/plain'],
            ['reply-to', 'fabpot@symfony.com'],
            ['Return-Path', 'fabpot@symfony.com'],
            ['Content-Language', 'en-US'],
            ['In-Reply-To', '<abc@symfony.com>'],
            ['References', '<abc@symfony.com>'],
            ['Auto-Submitted', 'auto-generated'],
        ];
    }

    public function testOnlyXPrefixedHeadersAreForwarded()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $message = json_decode($options['body'], true)['message'];

            $this->assertSame([['name' => 'X-Something', 'value' => 'HeaderValue']], $message['internetMessageHeaders']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');
        $mail->getHeaders()->addHeader('Content-Language', 'en-US');
        $mail->getHeaders()->addHeader('X-Something', 'HeaderValue');

        $transport->send($mail);
    }

    #[DataProvider('importanceProvider')]
    public function testImportance(string $expected, int $priority)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use ($expected): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://graph/v1.0/users/fabpot@symfony.com/sendMail', $url);

            $message = json_decode($options['body'], true)['message'];

            $this->assertSame($expected, $message['importance']);

            return new MockResponse('', ['http_code' => 202]);
        });

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!')
            ->priority($priority);

        $transport->send($mail);
    }

    public static function importanceProvider(): iterable
    {
        yield ['high', Email::PRIORITY_HIGHEST];
        yield ['high', Email::PRIORITY_HIGH];
        yield ['normal', Email::PRIORITY_NORMAL];
        yield ['low', Email::PRIORITY_LOW];
        yield ['low', Email::PRIORITY_LOWEST];
    }

    public function testNonSuccessCodeThrown()
    {
        $client = new MockHttpClient(static fn (): ResponseInterface => new MockResponse('', ['http_code' => 503]));

        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), true, $client);

        $mail = new Email();
        $mail->subject('Hello!')
            ->to(new Address('bob@symfony.com', 'Bob'))
            ->from(new Address('fabpot@symfony.com', 'Fabien'))
            ->text('Hello There!');
        $mail->getHeaders()->addHeader('X-Prio', 1);

        $this->expectException(HttpTransportException::class);
        $this->expectExceptionMessageMatches('/^Unable to send an email/');

        $transport->send($mail);
    }

    public function testSendPutsTheSenderInOnePathSegment()
    {
        $requestedUrl = null;
        $client = new MockHttpClient(static function (string $method, string $url) use (&$requestedUrl): ResponseInterface {
            $requestedUrl = $url;

            return new MockResponse('', ['http_code' => 202]);
        });
        $transport = new MicrosoftGraphApiTransport('graph', self::createTokenProvider(), false, $client);
        $mail = (new Email())
            ->from('jane%40example.org/messages/1/forward#@symfony.com')
            ->to('bob@symfony.com')
            ->subject('Hello!')
            ->text('Hello There!');

        $transport->send($mail);

        $this->assertSame('https://graph/v1.0/users/jane%2540example.org%2Fmessages%2F1%2Fforward%23@symfony.com/sendMail', $requestedUrl);
    }

    #[Group('legacy')]
    #[IgnoreDeprecations]
    public function testSendsTheTokenOfADeprecatedTokenManager()
    {
        $this->expectUserDeprecationMessage(\sprintf('Since symfony/microsoft-graph-mailer 8.3: Passing a "%s" to "%s::__construct()" is deprecated, pass a "%s" instead.', TokenManager::class, MicrosoftGraphApiTransport::class, TokenProviderInterface::class));

        $tokenManager = new TokenManager('graph', 'auth', 'tenant', 'client', 'key', new MockHttpClient(new JsonMockResponse(['access_token' => 'LEGACYTOKEN', 'expires_in' => 3599])));
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('Authorization: Bearer LEGACYTOKEN', $options['normalized_headers']['authorization'][0]);

            return new MockResponse('', ['http_code' => 202]);
        });

        (new MicrosoftGraphApiTransport('graph', $tokenManager, false, $client))->send(self::createEmail());
    }

    public function testARefusedTokenRequestIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $tokenResponse = new MockResponse('{"error": "invalid_client"}', ['http_code' => 401]);
        $client = new MockHttpClient(static fn (): never => throw new \LogicException('No email can be sent without a token.'));
        $transport = new MicrosoftGraphApiTransport('graph', self::createFailingTokenProvider(new TokenRequestException('The token endpoint refused the request.', 'invalid_client', null, null, $tokenResponse)), false, $client);

        try {
            $transport->send(self::createEmail());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', HttpTransportException::class));
        } catch (HttpTransportException $e) {
            $this->assertSame('Unable to authenticate with Microsoft Graph: The token endpoint refused the request.', $e->getMessage());
            $this->assertSame($tokenResponse, $e->getResponse());
            $this->assertInstanceOf(TokenRequestException::class, $e->getPrevious());
        }
    }

    public function testAnUnusableTokenResponseIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $tokenResponse = new MockResponse('{}');
        $transport = new MicrosoftGraphApiTransport('graph', self::createFailingTokenProvider(new InvalidTokenResponseException('The token endpoint answered without an "access_token".', $tokenResponse)), false, new MockHttpClient());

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
        $transport = new MicrosoftGraphApiTransport('graph', self::createFailingTokenProvider(new TokenRequestException('The token request failed.')), false, new MockHttpClient());

        try {
            $transport->send(self::createEmail());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertNotInstanceOf(HttpTransportException::class, $e);
            $this->assertSame('Unable to authenticate with Microsoft Graph: The token request failed.', $e->getMessage());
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
}
