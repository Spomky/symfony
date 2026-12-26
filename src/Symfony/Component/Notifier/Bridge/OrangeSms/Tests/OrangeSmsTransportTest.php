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
use Symfony\Component\HttpClient\Exception\TransportException as HttpClientTransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Notifier\Bridge\OrangeSms\OrangeSmsTransport;
use Symfony\Component\Notifier\Exception\InvalidArgumentException;
use Symfony\Component\Notifier\Exception\TransportException;
use Symfony\Component\Notifier\Message\ChatMessage;
use Symfony\Component\Notifier\Message\SmsMessage;
use Symfony\Component\Notifier\Test\TransportTestCase;
use Symfony\Component\Notifier\Tests\Transport\DummyMessage;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class OrangeSmsTransportTest extends TransportTestCase
{
    public static function createTransport(?HttpClientInterface $client = null): OrangeSmsTransport
    {
        return (new OrangeSmsTransport('CLIENT_ID', 'CLIENT_SECRET', 'FROM', 'SENDER_NAME', $client ?? new MockHttpClient()))->setHost('host.test');
    }

    public static function toStringProvider(): iterable
    {
        yield ['orange-sms://host.test?from=FROM&sender_name=SENDER_NAME', self::createTransport()];
    }

    public static function supportedMessagesProvider(): iterable
    {
        yield [new SmsMessage('+243899999999', 'Hello World!')];
    }

    public static function unsupportedMessagesProvider(): iterable
    {
        yield [new ChatMessage('Hello World!')];
        yield [new DummyMessage()];
    }

    public function testRequestsATokenWithTheClientCredentialsInBasicAndSendsTheSmsWithIt()
    {
        $requests = [];
        $transport = self::createTransport(self::createHttpClient($requests));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));

        $this->assertCount(2, $requests);
        [$method, $url, $options] = $requests[0];
        $this->assertSame('POST', $method);
        $this->assertSame('https://host.test/oauth/v3/token', $url);
        $this->assertSame('Authorization: Basic '.base64_encode('CLIENT_ID:CLIENT_SECRET'), $options['normalized_headers']['authorization'][0]);
        $this->assertSame('Content-Type: application/x-www-form-urlencoded', $options['normalized_headers']['content-type'][0]);
        $this->assertSame('Accept: application/json', $options['normalized_headers']['accept'][0]);
        $this->assertSame(0, $options['max_redirects']);
        $this->assertSame('grant_type=client_credentials&client_id=CLIENT_ID', $options['body']);

        $this->assertSame('https://host.test/smsmessaging/v1/outbound/tel%3AFROM/requests', $requests[1][1]);
        $this->assertSame('Authorization: Bearer orange-token-1', $requests[1][2]['normalized_headers']['authorization'][0]);
    }

    public function testRequestsATokenForEachSmsWithoutATokenProvider()
    {
        $requests = [];
        $transport = self::createTransport(self::createHttpClient($requests));

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
        $transport->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(2, self::countTokenRequests($requests));
        $this->assertSame('Authorization: Bearer orange-token-2', $requests[3][2]['normalized_headers']['authorization'][0]);
    }

    public function testSendsTheTokenOfTheTokenProvider()
    {
        $requests = [];
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->exactly(2))->method('getAccessToken')->willReturn(new AccessToken('provided-token', 'Bearer'));
        $transport = (new OrangeSmsTransport('CLIENT_ID', 'CLIENT_SECRET', 'FROM', null, self::createHttpClient($requests), null, $tokenProvider))->setHost('host.test');

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
        $transport->send(new SmsMessage('+243899999999', 'Hello again!'));

        $this->assertSame(0, self::countTokenRequests($requests));
        $this->assertSame('Authorization: Bearer provided-token', $requests[1][2]['normalized_headers']['authorization'][0]);
    }

    public function testInvalidatesTheTokenTheApiRefusesWithA401WithoutSendingAgain()
    {
        $token = new AccessToken('provided-token', 'Bearer');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn($token);
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($token));
        $client = new MockHttpClient([self::expiredCredentialsResponse()]);
        $transport = (new OrangeSmsTransport('CLIENT_ID', 'CLIENT_SECRET', 'FROM', null, $client, null, $tokenProvider))->setHost('host.test');

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertSame('Unable to send the SMS: "" ().', $e->getMessage());
            $this->assertSame(401, $e->getResponse()->getStatusCode());
        }

        $this->assertSame(1, $client->getRequestsCount());
    }

    #[DataProvider('provideErrorsThatAreNotA401')]
    public function testKeepsTheTokenOnAnotherError(int $statusCode)
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provided-token', 'Bearer'));
        $tokenProvider->expects($this->never())->method('invalidate');
        $client = new MockHttpClient([new JsonMockResponse(['requestError' => ['serviceException' => ['messageId' => 'SVC0004', 'text' => 'No valid addresses provided in message part 1']]], ['http_code' => $statusCode])]);
        $transport = (new OrangeSmsTransport('CLIENT_ID', 'CLIENT_SECRET', 'FROM', null, $client, null, $tokenProvider))->setHost('host.test');

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertSame('Unable to send the SMS: "SVC0004" (No valid addresses provided in message part 1).', $e->getMessage());
            $this->assertSame($statusCode, $e->getResponse()->getStatusCode());
        }

        $this->assertSame(1, $client->getRequestsCount());
    }

    public static function provideErrorsThatAreNotA401(): iterable
    {
        yield 'bad request' => [400];
        yield 'forbidden' => [403];
        yield 'service unavailable' => [503];
    }

    public function testReportsA401WithoutATokenProvider()
    {
        $client = new MockHttpClient([new JsonMockResponse(['token_type' => 'Bearer', 'access_token' => 'orange-token-1', 'expires_in' => 3600]), self::expiredCredentialsResponse()]);

        try {
            self::createTransport($client)->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertSame('Unable to send the SMS: "" ().', $e->getMessage());
            $this->assertSame(401, $e->getResponse()->getStatusCode());
        }

        $this->assertSame(2, $client->getRequestsCount());
    }

    public function testARefusedTokenRequestIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $transport = self::createTransport(new MockHttpClient(new JsonMockResponse(['error' => 'invalid_client'], ['http_code' => 401])));

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertSame('Failed to get Orange access token: The token endpoint "https://host.test/oauth/v3/token" refused the request with the "invalid_client" error.', $e->getMessage());
            $this->assertSame(401, $e->getResponse()->getStatusCode());
            $this->assertInstanceOf(TokenRequestException::class, $e->getPrevious());
        }
    }

    public function testAnUnusableTokenResponseIsReportedWithTheResponseOfTheTokenEndpoint()
    {
        $transport = self::createTransport(new MockHttpClient(new JsonMockResponse(['token_type' => 'Bearer'])));

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TransportException::class));
        } catch (TransportException $e) {
            $this->assertSame('Failed to get Orange access token: The token endpoint "https://host.test/oauth/v3/token" answered without an "access_token".', $e->getMessage());
            $this->assertSame(200, $e->getResponse()->getStatusCode());
        }
    }

    public function testATokenRequestTheHttpClientCouldNotSendIsReportedWithItsException()
    {
        $exception = new HttpClientTransportException('Unsupported option.');
        $transport = self::createTransport(new MockHttpClient(static fn (): never => throw $exception));

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', HttpClientTransportException::class));
        } catch (HttpClientTransportException $e) {
            $this->assertSame($exception, $e);
        }
    }

    public function testRefusesToSendTheClientCredentialsInClearToAHostThatIsNotLoopback()
    {
        $requests = [];
        $transport = self::createTransport(self::createHttpClient($requests))->setSsl(false);

        try {
            $transport->send(new SmsMessage('+243899999999', 'Hello World!'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidArgumentException::class));
        } catch (InvalidArgumentException $e) {
            $this->assertStringContainsString('"http://host.test/oauth/v3/token" must use HTTPS', $e->getMessage());
        }

        $this->assertSame([], $requests);
    }

    public function testSendsTheClientCredentialsInClearToALoopbackHost()
    {
        $requests = [];
        $transport = self::createTransport(self::createHttpClient($requests))->setHost('localhost')->setPort(8080)->setSsl(false);

        $transport->send(new SmsMessage('+243899999999', 'Hello World!'));

        $this->assertSame('http://localhost:8080/oauth/v3/token', $requests[0][1]);
        $this->assertSame('http://localhost:8080/smsmessaging/v1/outbound/tel%3AFROM/requests', $requests[1][1]);
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function createHttpClient(array &$requests): MockHttpClient
    {
        return new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$method, $url, $options];

            if (str_ends_with($url, '/oauth/v3/token')) {
                return new JsonMockResponse(['token_type' => 'Bearer', 'access_token' => 'orange-token-'.self::countTokenRequests($requests), 'expires_in' => 3600]);
            }

            return new JsonMockResponse([], ['http_code' => 201]);
        });
    }

    private static function expiredCredentialsResponse(): JsonMockResponse
    {
        return new JsonMockResponse(['code' => 42, 'message' => 'Expired credentials', 'description' => 'The requested service needs credentials, and the ones provided were out-of-date.'], ['http_code' => 401]);
    }

    /**
     * @param list<array{string, string, array<string, mixed>}> $requests
     */
    private static function countTokenRequests(array $requests): int
    {
        return \count(array_filter($requests, static fn (array $request): bool => str_ends_with($request[1], '/oauth/v3/token')));
    }
}
