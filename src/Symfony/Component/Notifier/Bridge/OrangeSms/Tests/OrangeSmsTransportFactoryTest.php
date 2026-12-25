<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Notifier\Bridge\OrangeSms\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Notifier\Bridge\OrangeSms\OrangeSmsTransportFactory;
use Symfony\Component\Notifier\Exception\InvalidArgumentException;
use Symfony\Component\Notifier\Message\SmsMessage;
use Symfony\Component\Notifier\Test\AbstractTransportFactoryTestCase;
use Symfony\Component\Notifier\Test\IncompleteDsnTestTrait;
use Symfony\Component\Notifier\Test\MissingRequiredOptionTestTrait;
use Symfony\Component\Notifier\Transport\Dsn;

final class OrangeSmsTransportFactoryTest extends AbstractTransportFactoryTestCase
{
    use IncompleteDsnTestTrait;
    use MissingRequiredOptionTestTrait;

    private const DSN = 'orange-sms://CLIENT_ID:CLIENT_SECRET@default?from=FROM';

    public function createFactory(): OrangeSmsTransportFactory
    {
        return new OrangeSmsTransportFactory();
    }

    public static function createProvider(): iterable
    {
        yield [
            'orange-sms://host.test?from=FROM&sender_name=SENDER_NAME',
            'orange-sms://CLIENT_ID:CLIENT_SECRET@host.test?from=FROM&sender_name=SENDER_NAME',
        ];
    }

    public static function supportsProvider(): iterable
    {
        yield [true, 'orange-sms://CLIENT_ID:CLIENT_SECRET@default?from=FROM&sender_name=SENDER_NAME'];
        yield [false, 'somethingElse://CLIENT_ID:CLIENT_SECRET@default'];
    }

    public static function incompleteDsnProvider(): iterable
    {
        yield 'missing credentials' => ['orange-sms://default?from=FROM&sender_name=SENDER_NAME'];
        yield 'missing CLIENT_ID' => ['orange-sms://:CLIENT_SECRET@default?from=FROM&sender_name=SENDER_NAME'];
        yield 'missing CLIENT_SECRET' => ['orange-sms://CLIENT_ID:@default?from=FROM&sender_name=SENDER_NAME'];
    }

    public static function missingRequiredOptionProvider(): iterable
    {
        yield 'missing option: from' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@default?sender_name=SENDER_NAME'];
    }

    public static function unsupportedSchemeProvider(): iterable
    {
        yield ['somethingElse://CLIENT_ID:CLIENT_SECRET@default?from=FROM&sender_name=SENDER_NAME'];
        yield ['somethingElse://CLIENT_ID:CLIENT_SECRET@host?sender_name=SENDER_NAME']; // missing "from" option
    }

    public function testSendsTwoSmsWithOneToken()
    {
        $requests = [];
        $transport = (new OrangeSmsTransportFactory(null, self::createHttpClient($requests), new ArrayAdapter()))->create(new Dsn(self::DSN));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
        $transport->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(1, self::countTokenRequests($requests));
        $this->assertSame('https://api.orange.com/oauth/v3/token', $requests[0][1]);
        $this->assertSame('Authorization: Basic '.base64_encode('CLIENT_ID:CLIENT_SECRET'), $requests[0][2]['normalized_headers']['authorization'][0]);
        $this->assertSame('grant_type=client_credentials&client_id=CLIENT_ID', $requests[0][2]['body']);
        $this->assertSame('Authorization: Bearer orange-token-1', $requests[2][2]['normalized_headers']['authorization'][0]);
    }

    /**
     * A token is kept until 60 seconds before it expires, so one expiring within a minute is not kept.
     */
    public function testDoesNotKeepATokenExpiringWithinAMinute()
    {
        $requests = [];
        $transport = (new OrangeSmsTransportFactory(null, self::createHttpClient($requests, 60), new ArrayAdapter()))->create(new Dsn(self::DSN));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
        $transport->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testTwoTransportsShareTheTokenOfThePool()
    {
        $requests = [];
        $pool = new ArrayAdapter();

        (new OrangeSmsTransportFactory(null, self::createHttpClient($requests), $pool))->create(new Dsn(self::DSN))->send(new SmsMessage('+243899999999', 'Hello World!'));
        (new OrangeSmsTransportFactory(null, self::createHttpClient($requests), $pool))->create(new Dsn(self::DSN))->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    public function testRequestsATokenForEachSmsWithoutAPool()
    {
        $requests = [];
        $transport = (new OrangeSmsTransportFactory(null, self::createHttpClient($requests)))->create(new Dsn(self::DSN));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
        $transport->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(2, self::countTokenRequests($requests));
    }

    public function testRequestsATokenUnderTheLock()
    {
        $requests = [];
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())->method('createLock')->willReturn((new LockFactory(new InMemoryStore()))->createLock('test'));

        (new OrangeSmsTransportFactory(null, self::createHttpClient($requests), new ArrayAdapter(), $lockFactory))->create(new Dsn(self::DSN))->send(new SmsMessage('+243899999999', 'Hello World!'));

        $this->assertSame(1, self::countTokenRequests($requests));
    }

    #[DataProvider('provideHostsThatAreNotLoopback')]
    public function testRefusesSslFalseOnAHostThatIsNotLoopback(string $dsn, string $host)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "orange-sms" transport cannot send the client credentials in clear to "%s": the "ssl=false" option is only accepted on a loopback host, such as "localhost".', $host));

        (new OrangeSmsTransportFactory(null, new MockHttpClient()))->create(new Dsn($dsn));
    }

    public static function provideHostsThatAreNotLoopback(): iterable
    {
        yield 'the default host' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@default?from=FROM&ssl=false', 'api.orange.com'];
        yield 'another host' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@sms.example.com?from=FROM&ssl=false', 'sms.example.com'];
        yield 'a name that only starts like localhost' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@localhost.example.com?from=FROM&ssl=false', 'localhost.example.com'];
    }

    #[DataProvider('provideLoopbackHosts')]
    public function testAcceptsSslFalseOnALoopbackHost(string $dsn, string $tokenUrl)
    {
        $requests = [];
        $transport = (new OrangeSmsTransportFactory(null, self::createHttpClient($requests)))->create(new Dsn($dsn));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));

        $this->assertSame($tokenUrl, $requests[0][1]);
        $this->assertStringStartsWith('http://', $requests[1][1]);
    }

    public static function provideLoopbackHosts(): iterable
    {
        yield 'localhost' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@localhost:8080?from=FROM&ssl=false', 'http://localhost:8080/oauth/v3/token'];
        yield 'IPv4' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@127.0.0.1?from=FROM&ssl=false', 'http://127.0.0.1/oauth/v3/token'];
        yield 'IPv6' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@[::1]:8080?from=FROM&ssl=false', 'http://[::1]:8080/oauth/v3/token'];
        yield 'a name under localhost' => ['orange-sms://CLIENT_ID:CLIENT_SECRET@orange.localhost?from=FROM&ssl=false', 'http://orange.localhost/oauth/v3/token'];
    }

    public function testKeepsHttpsWhenSslIsTrue()
    {
        $requests = [];

        (new OrangeSmsTransportFactory(null, self::createHttpClient($requests)))->create(new Dsn('orange-sms://CLIENT_ID:CLIENT_SECRET@sms.example.com?from=FROM&ssl=true'))->send(new SmsMessage('+243899999999', 'Hello World!'));

        $this->assertSame('https://sms.example.com/oauth/v3/token', $requests[0][1]);
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function createHttpClient(array &$requests, int $expiresIn = 3600): MockHttpClient
    {
        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests, $expiresIn): MockResponse {
            $requests[] = [$method, $url, $options];

            if (str_ends_with($url, '/oauth/v3/token')) {
                return new JsonMockResponse(['token_type' => 'Bearer', 'access_token' => 'orange-token-'.self::countTokenRequests($requests), 'expires_in' => $expiresIn]);
            }

            return new JsonMockResponse([], ['http_code' => 201]);
        });
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => str_ends_with($request[1], '/oauth/v3/token')));
    }
}
