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
use Psr\Log\NullLogger;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Mailer\Bridge\MicrosoftGraph\Transport\MicrosoftGraphApiTransport;
use Symfony\Component\Mailer\Bridge\MicrosoftGraph\Transport\MicrosoftGraphTransportFactory;
use Symfony\Component\Mailer\Exception\InvalidArgumentException;
use Symfony\Component\Mailer\Test\AbstractTransportFactoryTestCase;
use Symfony\Component\Mailer\Test\IncompleteDsnTestTrait;
use Symfony\Component\Mailer\Transport\Dsn;
use Symfony\Component\Mailer\Transport\TransportFactoryInterface;
use Symfony\Component\Mime\Email;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;

class MicrosoftGraphTransportFactoryTest extends AbstractTransportFactoryTestCase
{
    use IncompleteDsnTestTrait;

    protected const TENANT = 't3nant';

    public function getFactory(): TransportFactoryInterface
    {
        return new MicrosoftGraphTransportFactory(null, new MockHttpClient(), new NullLogger());
    }

    public static function supportsProvider(): iterable
    {
        yield [
            new Dsn('microsoftgraph+api', 'default'),
            true,
        ];
    }

    public static function createProvider(): iterable
    {
        $mockClient = new MockHttpClient();

        yield [
            new Dsn('microsoftgraph+api', 'default', self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT]),
            new MicrosoftGraphApiTransport('graph.microsoft.com', self::createTokenProvider($mockClient, 'login.microsoftonline.com', 'graph.microsoft.com'), false, $mockClient, null, new NullLogger()),
        ];
        yield [
            new Dsn('microsoftgraph+api', 'other.ms.com', self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT, 'authEndpoint' => 'auth.ms.com']),
            new MicrosoftGraphApiTransport('other.ms.com', self::createTokenProvider($mockClient, 'auth.ms.com', 'other.ms.com'), false, $mockClient, null, new NullLogger()),
        ];
        yield [
            new Dsn('microsoftgraph+api', 'default', self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT, 'noSave' => true]),
            new MicrosoftGraphApiTransport('graph.microsoft.com', self::createTokenProvider($mockClient, 'login.microsoftonline.com', 'graph.microsoft.com'), true, $mockClient, null, new NullLogger()),
        ];
    }

    public function testRequestsATokenWithTheClientCredentialsGrantAndTheSecretInTheBody()
    {
        $requests = [];
        $transport = (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter()))->create(self::createDsn());

        $transport->send(self::createEmail());

        $this->assertCount(2, $requests);
        [$method, $url, $options] = $requests[0];
        $this->assertSame('POST', $method);
        $this->assertSame('https://login.microsoftonline.com/t3nant/oauth2/v2.0/token', $url);
        $this->assertSame('Content-Type: application/x-www-form-urlencoded', $options['normalized_headers']['content-type'][0]);
        $this->assertSame('Accept: application/json', $options['normalized_headers']['accept'][0]);
        $this->assertArrayNotHasKey('authorization', $options['normalized_headers']);
        $this->assertSame(0, $options['max_redirects']);
        parse_str($options['body'], $body);
        $this->assertSame([
            'grant_type' => 'client_credentials',
            'client_id' => self::USER,
            'scope' => 'https://graph.microsoft.com/.default',
            'client_secret' => self::PASSWORD,
        ], $body);
        $this->assertSame('https://graph.microsoft.com/v1.0/users/sender@example.com/sendMail', $requests[1][1]);
        $this->assertSame('Authorization: Bearer graph-token-1', $requests[1][2]['normalized_headers']['authorization'][0]);
    }

    public function testSendsTwoEmailsWithOneToken()
    {
        $requests = [];
        $transport = (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter()))->create(self::createDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    /**
     * A token is kept until 60 seconds before it expires, so one expiring within a minute is not kept.
     */
    public function testDoesNotKeepATokenExpiringWithinAMinute()
    {
        $requests = [];
        $transport = (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests, 60), null, new ArrayAdapter()))->create(self::createDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testTwoTransportsShareTheTokenOfThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();

        (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests), null, $pool))->create(self::createDsn())->send(self::createEmail());
        (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests), null, $pool))->create(self::createDsn())->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRequestsATokenForEachEmailWithoutAPool()
    {
        $requests = [];
        $transport = (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests)))->create(self::createDsn());

        $transport->send(self::createEmail());
        $transport->send(self::createEmail());

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testRequestsATokenUnderTheLock()
    {
        $requests = [];
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())->method('createLock')->willReturn((new LockFactory(new InMemoryStore()))->createLock('test'));

        (new MicrosoftGraphTransportFactory(null, self::createHttpClient($requests), null, new ArrayAdapter(), $lockFactory))->create(self::createDsn())->send(self::createEmail());

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    private static function createTokenProvider(MockHttpClient $client, string $authEndpoint, string $graphEndpoint): TokenProvider
    {
        return new TokenProvider(new TokenEndpoint($client, 'https://'.$authEndpoint.'/'.self::TENANT.'/oauth2/v2.0/token', self::USER, new ClientSecretPost(self::PASSWORD)), new ClientCredentialsGrant(['https://'.$graphEndpoint.'/.default']), null);
    }

    private static function createDsn(): Dsn
    {
        return new Dsn('microsoftgraph+api', 'default', self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT]);
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function createHttpClient(array &$requests, int $expiresIn = 3599): MockHttpClient
    {
        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $expiresIn): MockResponse {
            $requests[] = [$method, $url, $options];

            if (str_ends_with($url, '/oauth2/v2.0/token')) {
                return new JsonMockResponse(['token_type' => 'Bearer', 'expires_in' => $expiresIn, 'ext_expires_in' => $expiresIn, 'access_token' => 'graph-token-'.self::countTokenRequests($requests)]);
            }

            return new MockResponse('', ['http_code' => 202]);
        });
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => str_ends_with($request[1], '/oauth2/v2.0/token')));
    }

    private static function createEmail(): Email
    {
        return (new Email())->from('sender@example.com')->to('bob@example.com')->subject('Hello!')->text('Hello There!');
    }

    public static function unsupportedSchemeProvider(): iterable
    {
        yield [
            new Dsn('microsoft+foo', 'default', self::USER, self::PASSWORD),
            'The "microsoft+foo" scheme is not supported; supported schemes for mailer "microsoft graph api" are: "microsoftgraph+api".',
        ];
    }

    public static function incompleteDsnProvider(): iterable
    {
        yield [new Dsn('microsoftgraph+api', 'default')];
        yield [new Dsn('microsoftgraph+api', 'default', self::USER)];
        yield [new Dsn('microsoftgraph+api', 'default', null, self::PASSWORD)];
        yield [new Dsn('microsoftgraph+api', 'default', self::USER, self::PASSWORD)];
        yield [new Dsn('microsoftgraph+api', 'non-default', self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT])];
    }

    #[DataProvider('invalidHttpDsnProvider')]
    public function testValidatesHttpNotProvided(string $graph, string $auth, string $failingType)
    {
        $factory = $this->getFactory();
        $dsn = new Dsn('microsoftgraph+api', $graph, self::USER, self::PASSWORD, null, ['tenantId' => self::TENANT, 'authEndpoint' => $auth]);

        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($failingType.' endpoint needs to be provided without "http(s)://".');
        $factory->create($dsn);
    }

    public static function invalidHttpDsnProvider(): iterable
    {
        yield ['http://graph', 'auth', 'Graph'];
        yield ['https://graph', 'auth', 'Graph'];
        yield ['graph', 'http://auth', 'Auth'];
        yield ['graph', 'https://auth', 'Auth'];
    }
}
