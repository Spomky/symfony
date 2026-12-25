<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Notifier\Bridge\Firebase\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Notifier\Bridge\Firebase\FirebaseOptions;
use Symfony\Component\Notifier\Bridge\Firebase\FirebaseTransport;
use Symfony\Component\Notifier\Bridge\Firebase\TargetType;
use Symfony\Component\Notifier\Exception\IncompleteDsnException;
use Symfony\Component\Notifier\Exception\InvalidArgumentException;
use Symfony\Component\Notifier\Exception\LogicException;
use Symfony\Component\Notifier\Exception\RuntimeException;
use Symfony\Component\Notifier\Exception\TransportException;
use Symfony\Component\Notifier\Message\ChatMessage;
use Symfony\Component\Notifier\Message\SmsMessage;
use Symfony\Component\Notifier\Test\TransportTestCase;
use Symfony\Component\Notifier\Tests\Transport\DummyMessage;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * @author Oskar Stark <oskarstark@googlemail.com>
 * @author Vojtech Smejkal <https://vojtechsmejkal.cz>
 */
final class FirebaseTransportTest extends TransportTestCase
{
    private const PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAmU2f/GKCLuvw8NAl\nbqJW5RxhMrUrcampGQxz2F2OT3fqoyKBhAGzNhxbgPZYDeXp7WNNLTk9WLT7sDNM\ndjVUuQIDAQABAkAtOTX52QF4YAfKskxoj6E8oxuVPtabCCanCgJekHK7xDpYpYre\ncvxoPhw0c4McZiFoBOlr0TqyY9qpDWXDHLDFAiEAy9jNU/N438WrurUPuOfyqIYx\n25NJWQ7sgjfDJBMVHO8CIQDAhmed4Uih7QKZAMPeRayFeemdjcXNmN4wp/YjiLZ4\n1wIgaTWnnBnAnDYo0T+cMsI8QvCoEP0u0TFbrkXbiOX0cq8CIQCrg9GxrG75mt1y\nk2TrkuS0cLy4GQJ8PFDNxgSY+YWeNwIgavjv+v6MgyLrMTuZsAd67+5Z5axjdJL8\nbwLzq+QOXk8=\n-----END PRIVATE KEY-----\n";

    public static function createTransport(?HttpClientInterface $client = null): FirebaseTransport
    {
        return new FirebaseTransport('', 'test_project_id', 'firebase-adminsdk-test@test-project.iam.gserviceaccount.com', 'private_key_id', self::PRIVATE_KEY, $client ?? new MockHttpClient());
    }

    public static function toStringProvider(): iterable
    {
        yield ['firebase://fcm.googleapis.com', self::createTransport()];
    }

    public static function supportedMessagesProvider(): iterable
    {
        yield [new ChatMessage('Hello!')];
    }

    public static function unsupportedMessagesProvider(): iterable
    {
        yield [new SmsMessage('0611223344', 'Hello!')];
        yield [new DummyMessage()];
    }

    #[DataProvider('targetTypeProvider')]
    public function testSendUsesTargetTypeAsMessageKey(TargetType $targetType, string $target)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use ($targetType, $target): ResponseInterface {
            $this->assertSame('POST', $method);
            $this->assertSame('https://fcm.googleapis.com/v1/projects/test_project_id/messages:send', $url);

            $message = json_decode($options['body'], true, flags: \JSON_THROW_ON_ERROR)['message'];

            $this->assertSame($target, $message[$targetType->value]);
            foreach (TargetType::cases() as $otherTargetType) {
                if ($otherTargetType !== $targetType) {
                    $this->assertArrayNotHasKey($otherTargetType->value, $message);
                }
            }
            $this->assertSame('Hello!', $message['notification']['body']);

            return new MockResponse(json_encode(['name' => 'projects/test_project_id/messages/0:1500415314455276%31bd1c9631bd1c96']), ['response_headers' => ['content-type' => ['application/json']], 'http_code' => 200]);
        });

        $sentMessage = self::createTransport($client)->send(new ChatMessage('Hello!', new FirebaseOptions($target, [], [], $targetType)));

        $this->assertSame('projects/test_project_id/messages/0:1500415314455276%31bd1c9631bd1c96', $sentMessage->getMessageId());
    }

    public static function targetTypeProvider(): iterable
    {
        yield 'topic' => [TargetType::Topic, 'news'];
        yield 'token' => [TargetType::Token, 'registration-token'];
        yield 'fid' => [TargetType::Fid, 'installation-id'];
        yield 'condition' => [TargetType::Condition, "'news' in topics"];
    }

    public function testSendWithoutTargetThrows()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('requires the "token", "fid", "topic" or "condition" option to be set');

        self::createTransport()->send(new ChatMessage('Hello!'));
    }

    #[DataProvider('sendWithErrorThrowsExceptionProvider')]
    public function testSendWithErrorThrowsTransportException(ResponseInterface $response)
    {
        $this->expectException(TransportException::class);

        $client = new MockHttpClient(static fn (): ResponseInterface => $response);
        $options = new class('recipient-id', []) extends FirebaseOptions {};

        $transport = self::createTransport($client);

        $transport->send(new ChatMessage('Hello!', $options));
    }

    #[DataProvider('notificationBodyProvider')]
    public function testSendSetsTheNotificationBody(string $expectedBody, FirebaseOptions $options)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use ($expectedBody): ResponseInterface {
            $this->assertSame($expectedBody, json_decode($options['body'], true)['message']['notification']['body']);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        self::createTransport($client)->send(new ChatMessage('Hello!', $options));
    }

    public static function notificationBodyProvider(): iterable
    {
        yield 'subject' => ['Hello!', new FirebaseOptions('recipient-id')];
        yield 'body option' => ['body option', (new FirebaseOptions('recipient-id'))->body('body option')];
    }

    public function testSendOmitsEmptyData()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertObjectNotHasProperty('data', json_decode($options['body'])->message);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        self::createTransport($client)->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
    }

    #[DataProvider('messageDataProvider')]
    public function testSendKeepsData(array $data)
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options) use ($data): ResponseInterface {
            $this->assertEquals((object) $data, json_decode($options['body'])->message->data);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        self::createTransport($client)->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id', [], $data)));
    }

    public static function messageDataProvider(): iterable
    {
        yield 'string keys' => [['key' => 'value']];
        yield 'integer-like keys' => [['0' => 'zero', '1' => 'one']];
    }

    public function testSendWithoutTokenProviderPresentsTheSignedJwt()
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertMatchesRegularExpression('/^Authorization: Bearer [\w-]+\.[\w-]+\.[\w-]+$/', $options['normalized_headers']['authorization'][0]);
            [$header, $payload] = explode('.', substr($options['normalized_headers']['authorization'][0], 22));
            $this->assertSame(['alg' => 'RS256', 'typ' => 'JWT', 'kid' => 'private_key_id'], json_decode(base64_decode(strtr($header, '-_', '+/')), true));
            $this->assertSame('firebase-adminsdk-test@test-project.iam.gserviceaccount.com', json_decode(base64_decode(strtr($payload, '-_', '+/')), true)['iss']);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        self::createTransport($client)->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
    }

    public function testSendWithoutTokenProviderRequiresThePrivateKey()
    {
        try {
            (new FirebaseTransport('', 'test_project_id', 'firebase-adminsdk-test@test-project.iam.gserviceaccount.com', 'private_key_id', '', new MockHttpClient()))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A transport without a token provider needs the private key.');
        } catch (IncompleteDsnException $e) {
            $this->assertSame('The "Symfony\Component\Notifier\Bridge\Firebase\FirebaseTransport" transport requires project_id, private_key_id and private_key options to be specified in DSN.', $e->getMessage());
        }
    }

    #[DataProvider('bearerTokenTypeProvider')]
    public function testSendPresentsTheTokenOfTheProviderInPlaceOfTheSignedJwt(string $tokenType)
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', $tokenType));

        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame('https://fcm.googleapis.com/v1/projects/test_project_id/messages:send', $url);
            $this->assertSame(['Authorization: Bearer provider-token'], $options['normalized_headers']['authorization']);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        $transport = new FirebaseTransport('', 'test_project_id', 'firebase-adminsdk-test@test-project.iam.gserviceaccount.com', 'private_key_id', self::PRIVATE_KEY, $client, null, $tokenProvider);

        $this->assertSame('projects/test_project_id/messages/1', $transport->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')))->getMessageId());
    }

    public static function bearerTokenTypeProvider(): iterable
    {
        yield ['Bearer'];
        yield ['bearer'];
    }

    public function testSendWithTokenProviderDoesNotRequireTheServiceAccountKey()
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', 'Bearer'));

        $client = new MockHttpClient(function (string $method, string $url, array $options): ResponseInterface {
            $this->assertSame(['Authorization: Bearer provider-token'], $options['normalized_headers']['authorization']);

            return new MockResponse('{"name":"projects/test_project_id/messages/1"}', ['response_headers' => ['content-type' => ['application/json']]]);
        });

        $transport = new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider);

        $this->assertSame('projects/test_project_id/messages/1', $transport->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')))->getMessageId());
    }

    public function testSendWithTokenProviderRequiresTheProjectId()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->never())->method('getAccessToken');

        $client = new MockHttpClient(function (): ResponseInterface {
            $this->fail('No request is sent without a project ID.');
        });

        try {
            (new FirebaseTransport('', '', 'firebase-adminsdk-test@test-project.iam.gserviceaccount.com', 'private_key_id', self::PRIVATE_KEY, $client, null, $tokenProvider))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A transport with a token provider still needs the project ID.');
        } catch (IncompleteDsnException $e) {
            $this->assertSame('The "Symfony\Component\Notifier\Bridge\Firebase\FirebaseTransport" transport requires the project_id option to be specified.', $e->getMessage());
        }
    }

    public function testSendInvalidatesTheTokenFcmRefusesWithoutSendingAgain()
    {
        $token = new AccessToken('provider-token', 'Bearer');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn($token);
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($token));

        $client = new MockHttpClient([
            new MockResponse('{"error":{"code":401,"message":"Request had invalid authentication credentials."}}', ['http_code' => 401, 'response_headers' => ['content-type' => ['application/json']]]),
        ]);

        $transport = new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider);

        try {
            $transport->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A refused token fails the message.');
        } catch (TransportException $e) {
            $this->assertSame('Firebase server responded with error "Request had invalid authentication credentials."', $e->getMessage());
        }

        $this->assertSame(1, $client->getRequestsCount());
    }

    public function testSendKeepsTheTokenOnAnotherError()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', 'Bearer'));
        $tokenProvider->expects($this->never())->method('invalidate');

        $client = new MockHttpClient([
            new MockResponse('{"error":{"code":403,"message":"Permission denied."}}', ['http_code' => 403, 'response_headers' => ['content-type' => ['application/json']]]),
        ]);

        $this->expectException(TransportException::class);

        (new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
    }

    public function testSendWrapsTheRefusalOfTheTokenEndpoint()
    {
        $tokenResponse = (new MockHttpClient(new MockResponse('{"error":"invalid_client"}', ['http_code' => 401])))->request('POST', 'https://oauth2.example.com/token');
        $tokenResponse->getContent(false);
        $exception = new TokenRequestException('The token endpoint refused the request: "invalid_client".', 'invalid_client', null, null, $tokenResponse);
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willThrowException($exception);

        $client = new MockHttpClient(function (): ResponseInterface {
            $this->fail('No message is sent without a token.');
        });

        try {
            (new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A token the provider cannot get fails the message.');
        } catch (TransportException $e) {
            $this->assertSame('Failed to get the Firebase access token: The token endpoint refused the request: "invalid_client".', $e->getMessage());
            $this->assertSame($exception, $e->getPrevious());
            $this->assertSame($tokenResponse, $e->getResponse());
        }
    }

    public function testSendWrapsATokenFailureWithoutResponse()
    {
        $exception = new InvalidTokenResponseException('The token provider has no token.');
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willThrowException($exception);

        $client = new MockHttpClient(function (): ResponseInterface {
            $this->fail('No message is sent without a token.');
        });

        try {
            (new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A token the provider cannot get fails the message.');
        } catch (RuntimeException $e) {
            $this->assertSame('Failed to get the Firebase access token: The token provider has no token.', $e->getMessage());
            $this->assertSame($exception, $e->getPrevious());
        }
    }

    public function testSendRefusesATokenThatIsNotABearerToken()
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(new AccessToken('provider-token', 'DPoP'));

        $client = new MockHttpClient(function (): ResponseInterface {
            $this->fail('No message is sent with a token FCM does not accept.');
        });

        try {
            (new FirebaseTransport('', 'test_project_id', '', '', '', $client, null, $tokenProvider))->send(new ChatMessage('Hello!', new FirebaseOptions('recipient-id')));
            $this->fail('A token FCM does not accept fails the message.');
        } catch (LogicException $e) {
            $this->assertSame('The token provider gave a "DPoP" access token, and the "Symfony\Component\Notifier\Bridge\Firebase\FirebaseTransport" transport presents bearer tokens only.', $e->getMessage());
        }
    }

    public static function sendWithErrorThrowsExceptionProvider(): iterable
    {
        yield [new MockResponse(
            json_encode(['error' => ['message' => 'testErrorCode']]),
            ['response_headers' => ['content-type' => ['application/json']], 'http_code' => 200]
        )];

        yield [new MockResponse(
            json_encode(['error' => ['message' => 'testErrorCode']]),
            ['response_headers' => ['content-type' => ['application/json']], 'http_code' => 400]
        )];
    }
}
