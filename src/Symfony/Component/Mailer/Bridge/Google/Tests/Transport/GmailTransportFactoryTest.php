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

use Psr\Log\NullLogger;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Mailer\Bridge\Google\Transport\GmailApiTransport;
use Symfony\Component\Mailer\Bridge\Google\Transport\GmailSmtpTransport;
use Symfony\Component\Mailer\Bridge\Google\Transport\GmailTransportFactory;
use Symfony\Component\Mailer\Exception\InvalidArgumentException;
use Symfony\Component\Mailer\Test\AbstractTransportFactoryTestCase;
use Symfony\Component\Mailer\Test\IncompleteDsnTestTrait;
use Symfony\Component\Mailer\Transport\Dsn;
use Symfony\Component\Mailer\Transport\TransportFactoryInterface;
use Symfony\Component\Mime\Email;

class GmailTransportFactoryTest extends AbstractTransportFactoryTestCase
{
    use IncompleteDsnTestTrait;

    private static string $testPrivateKey = '';
    private static string $testPrivateKeyBase64 = '';

    public static function setUpBeforeClass(): void
    {
        // Generate a test RSA private key
        self::$testPrivateKey = file_get_contents(__DIR__.'/../Fixtures/private_key.pem');
        self::$testPrivateKeyBase64 = base64_encode(self::$testPrivateKey);
    }

    public function getFactory(): TransportFactoryInterface
    {
        return new GmailTransportFactory(null, new MockHttpClient(), new NullLogger());
    }

    public static function supportsProvider(): iterable
    {
        yield [
            new Dsn('gmail', 'default'),
            true,
        ];

        yield [
            new Dsn('gmail+smtp', 'default'),
            true,
        ];

        yield [
            new Dsn('gmail+smtps', 'default'),
            true,
        ];

        yield [
            new Dsn('gmail+smtp', 'example.com'),
            true,
        ];

        yield [
            new Dsn('gmail+api', 'default'),
            true,
        ];
    }

    public static function createProvider(): iterable
    {
        yield [
            new Dsn('gmail', 'default', self::USER, self::PASSWORD),
            new GmailSmtpTransport(self::USER, self::PASSWORD, null, new NullLogger()),
        ];

        yield [
            new Dsn('gmail+smtp', 'default', self::USER, self::PASSWORD),
            new GmailSmtpTransport(self::USER, self::PASSWORD, null, new NullLogger()),
        ];

        yield [
            new Dsn('gmail+smtps', 'default', self::USER, self::PASSWORD),
            new GmailSmtpTransport(self::USER, self::PASSWORD, null, new NullLogger()),
        ];
    }

    public function testCreateGmailApiTransport()
    {
        $factory = $this->getFactory();
        $dsn = new Dsn('gmail+api', 'default', 'service@example.iam.gserviceaccount.com', self::$testPrivateKeyBase64, null, ['user' => 'sender@example.com']);

        $transport = $factory->create($dsn);

        $this->assertInstanceOf(GmailApiTransport::class, $transport);
        $this->assertSame('gmail+api://sender@example.com', (string) $transport);
    }

    public function testRequestsATokenAsTheServiceAccountImpersonatingTheUser()
    {
        $requests = [];
        $transport = (new GmailTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter()))->create(self::createApiDsn());

        $transport->send(self::createEmail());

        $this->assertCount(2, $requests);
        [$method, $url, $options] = $requests[0];
        $this->assertSame('POST', $method);
        $this->assertSame('https://oauth2.googleapis.com/token', $url);
        $this->assertSame('Content-Type: application/x-www-form-urlencoded', $options['normalized_headers']['content-type'][0]);
        $this->assertSame('Accept: application/json', $options['normalized_headers']['accept'][0]);
        $this->assertSame(0, $options['max_redirects']);
        $this->assertArrayNotHasKey('authorization', $options['normalized_headers']);
        parse_str($options['body'], $body);
        $this->assertSame(['grant_type', 'client_id', 'assertion'], array_keys($body));
        $this->assertSame('urn:ietf:params:oauth:grant-type:jwt-bearer', $body['grant_type']);
        $this->assertSame('service@example.iam.gserviceaccount.com', $body['client_id']);

        [$header, $claims, $signature] = explode('.', $body['assertion']);
        $this->assertSame(['alg' => 'RS256', 'typ' => 'JWT'], json_decode(self::decodeBase64Url($header), true));
        $claims = json_decode(self::decodeBase64Url($claims), true);
        $this->assertSame('service@example.iam.gserviceaccount.com', $claims['iss']);
        $this->assertSame('sender@example.com', $claims['sub']);
        $this->assertSame('https://www.googleapis.com/auth/gmail.send', $claims['scope']);
        $this->assertSame('https://oauth2.googleapis.com/token', $claims['aud']);
        $this->assertSame(3600, $claims['exp'] - $claims['iat']);
        $this->assertEqualsWithDelta(time(), $claims['iat'], 5);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $claims['jti']);
        $this->assertSame(['iss', 'sub', 'aud', 'jti', 'iat', 'exp', 'scope'], array_keys($claims));
        $publicKey = openssl_pkey_get_details(openssl_pkey_get_private(self::$testPrivateKey))['key'];
        $this->assertSame(1, openssl_verify($header.'.'.explode('.', $body['assertion'])[1], self::decodeBase64Url($signature), $publicKey, \OPENSSL_ALGO_SHA256));

        $this->assertSame('https://gmail.googleapis.com/gmail/v1/users/sender@example.com/messages/send', $requests[1][1]);
        $this->assertSame('Authorization: Bearer ya29.token-1', $requests[1][2]['normalized_headers']['authorization'][0]);
    }

    public function testSendsTwoEmailsWithOneToken()
    {
        $requests = [];
        $transport = (new GmailTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter()))->create(self::createApiDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
        $this->assertSame('Authorization: Bearer ya29.token-1', $requests[2][2]['normalized_headers']['authorization'][0]);
    }

    /**
     * A token is kept until 60 seconds before it expires, so one expiring within a minute is not kept.
     */
    public function testDoesNotKeepATokenExpiringWithinAMinute()
    {
        $requests = [];
        $transport = (new GmailTransportFactory(null, self::createHttpClient($requests, 60), null, new ArrayAdapter()))->create(self::createApiDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testTwoTransportsShareTheTokenOfThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();
        $first = (new GmailTransportFactory(null, self::createHttpClient($requests), null, $pool))->create(self::createApiDsn());
        $second = (new GmailTransportFactory(null, self::createHttpClient($requests), null, $pool))->create(self::createApiDsn());

        $first->send(self::createEmail());
        $second->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRequestsATokenForEachEmailWithoutAPool()
    {
        $requests = [];
        $transport = (new GmailTransportFactory(null, self::createHttpClient($requests)))->create(self::createApiDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testRequestsATokenUnderTheLock()
    {
        $requests = [];
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())->method('createLock')->willReturn((new LockFactory(new InMemoryStore()))->createLock('test'));
        $transport = (new GmailTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter(), $lockFactory))->create(self::createApiDsn());

        $transport->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRefusesAKeyThatIsNotAPrivateKey()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid service account provided for the "gmail+api" transport: the private key is not a PEM-encoded private key.');

        (new GmailTransportFactory(null, new MockHttpClient()))->create(new Dsn('gmail+api', 'default', 'service@example.iam.gserviceaccount.com', base64_encode('not a key'), null, ['user' => 'sender@example.com']));
    }

    public function testRefusesAKeyThatIsNotAnRsaPrivateKey()
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if (false === $key || !openssl_pkey_export($key, $pem)) {
            $this->markTestSkipped('This OpenSSL build cannot create an EC key.');
        }

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Invalid service account provided for the "gmail+api" transport: the private key must be an RSA private key.');

        (new GmailTransportFactory(null, new MockHttpClient()))->create(new Dsn('gmail+api', 'default', 'service@example.iam.gserviceaccount.com', base64_encode($pem), null, ['user' => 'sender@example.com']));
    }

    public static function unsupportedSchemeProvider(): iterable
    {
        yield [
            new Dsn('gmail+foo', 'default', self::USER, self::PASSWORD),
            'The "gmail+foo" scheme is not supported; supported schemes for mailer "gmail" are: "gmail", "gmail+smtp", "gmail+smtps", "gmail+api".',
        ];
    }

    private static function createApiDsn(): Dsn
    {
        return new Dsn('gmail+api', 'default', 'service@example.iam.gserviceaccount.com', self::$testPrivateKeyBase64, null, ['user' => 'sender@example.com']);
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function createHttpClient(array &$requests, int $expiresIn = 3599): MockHttpClient
    {
        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $expiresIn): MockResponse {
            $requests[] = [$method, $url, $options];

            if ('https://oauth2.googleapis.com/token' === $url) {
                return new JsonMockResponse(['access_token' => 'ya29.token-'.self::countTokenRequests($requests), 'expires_in' => $expiresIn, 'token_type' => 'Bearer']);
            }

            return new JsonMockResponse(['id' => 'message-'.\count($requests)]);
        });
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => 'https://oauth2.googleapis.com/token' === $request[1]));
    }

    private static function createEmail(): Email
    {
        return (new Email())->from('sender@example.com')->to('bob@example.com')->subject('Hello!')->text('Hello There!');
    }

    private static function decodeBase64Url(string $value): string
    {
        return base64_decode(strtr($value, '-_', '+/'), true);
    }

    public static function incompleteDsnProvider(): iterable
    {
        yield [new Dsn('gmail+smtp', 'default', self::USER)];

        yield [new Dsn('gmail+smtp', 'default', null, self::PASSWORD)];

        // gmail+api requires 'user' option
        yield [new Dsn('gmail+api', 'default', 'service@example.com', 'key')];
    }
}
