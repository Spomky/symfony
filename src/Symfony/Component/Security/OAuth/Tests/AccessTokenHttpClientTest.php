<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests;

use Jose\Component\Core\JWK;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\Exception\InvalidArgumentException as HttpClientInvalidArgumentException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\AccessTokenHttpClient;
use Symfony\Component\Security\OAuth\AccessTokenType\AccessTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\TokenProviderInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;

#[RequiresPhpExtension('openssl')]
class AccessTokenHttpClientTest extends TestCase
{
    private const BASE_URI = 'https://api.example.com/v1/';

    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    /**
     * @var list<array{method: string, url: string, headers: array<string, list<string>>, body: string, max_redirects: ?int}>
     */
    private array $requests = [];

    #[DataProvider('provideUrlsUnderTheBaseUri')]
    public function testPresentsTheTokenOnARequestUnderTheBaseUri(string $url, string $sentUrl)
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createTokenProvider(self::bearer('token-a')), self::BASE_URI);

        $this->assertSame('ok', $client->request('GET', $url)->getContent());
        $this->assertSame($sentUrl, $this->requests[0]['url']);
        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
    }

    public static function provideUrlsUnderTheBaseUri(): iterable
    {
        yield 'absolute' => ['https://api.example.com/v1/items', 'https://api.example.com/v1/items'];
        yield 'relative' => ['items?page=2', 'https://api.example.com/v1/items?page=2'];
        yield 'absolute path' => ['/v1/items', 'https://api.example.com/v1/items'];
        yield 'the base path without its slash' => ['https://api.example.com/v1', 'https://api.example.com/v1'];
        yield 'a host in capitals' => ['https://API.Example.COM/v1/items', 'https://api.example.com/v1/items'];
        yield 'the default port' => ['https://api.example.com:443/v1/items', 'https://api.example.com/v1/items'];
        yield 'dot segments staying under the base path' => ['https://api.example.com/v1/a/../items', 'https://api.example.com/v1/items'];
    }

    #[DataProvider('provideUrlsOutsideTheBaseUri')]
    public function testSendsARequestOutsideTheBaseUriAsItIs(string $url, string $sentUrl)
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->never())->method('getAccessToken');
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $tokenProvider, self::BASE_URI);

        $this->assertSame('ok', $client->request('GET', $url, ['headers' => ['X-Request-Id' => 'abc'], 'max_redirects' => 3])->getContent());
        $this->assertSame($sentUrl, preg_replace('{^https://[^/]*@}', 'https://', $this->requests[0]['url']));
        $this->assertSame(['X-Request-Id: abc'], $this->requests[0]['headers']['x-request-id']);
        $this->assertSame(3, $this->requests[0]['max_redirects']);
        $this->assertArrayNotHasKey('dpop', $this->requests[0]['headers']);
        $this->assertStringNotContainsString('Bearer', implode("\n", $this->requests[0]['headers']['authorization'] ?? []));
    }

    public static function provideUrlsOutsideTheBaseUri(): iterable
    {
        yield 'another host ending like it' => ['https://api.example.com.evil.com/v1/items', 'https://api.example.com.evil.com/v1/items'];
        yield 'the host as user information' => ['https://api.example.com@evil.com/v1/items', 'https://evil.com/v1/items'];
        yield 'another port' => ['https://api.example.com:8443/v1/items', 'https://api.example.com:8443/v1/items'];
        yield 'http' => ['http://api.example.com/v1/items', 'http://api.example.com/v1/items'];
        yield 'a path sharing a prefix' => ['https://api.example.com/v10', 'https://api.example.com/v10'];
        yield 'dot segments leaving the base path' => ['https://api.example.com/v1/../admin', 'https://api.example.com/admin'];
        yield 'encoded dot segments' => ['https://api.example.com/v1/%2e%2e/admin', 'https://api.example.com/admin'];
        yield 'a relative URL leaving the base path' => ['../admin', 'https://api.example.com/admin'];
        yield 'an absolute path elsewhere' => ['/admin', 'https://api.example.com/admin'];
        yield 'another host' => ['https://other.example.com/v1/items', 'https://other.example.com/v1/items'];
    }

    public function testWithOptionsDoesNotWidenTheScope()
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createUnusedTokenProvider(), self::BASE_URI);

        $client->withOptions(['base_uri' => 'https://evil.example.com/v1/'])->request('GET', 'items')->getContent();

        $this->assertSame('https://evil.example.com/v1/items', $this->requests[0]['url']);
        $this->assertArrayNotHasKey('authorization', $this->requests[0]['headers']);
    }

    public function testTheBaseUriOptionDoesNotWidenTheScope()
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createUnusedTokenProvider(), self::BASE_URI);

        $client->request('GET', 'items', ['base_uri' => 'https://evil.example.com/v1/'])->getContent();

        $this->assertSame('https://evil.example.com/v1/items', $this->requests[0]['url']);
        $this->assertArrayNotHasKey('authorization', $this->requests[0]['headers']);
    }

    public function testTheBaseUriOptionResolvesARelativeUrlUnderTheBaseUri()
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok'), new MockResponse('ok')), $this->createTokenProvider(self::bearer('token-a')), self::BASE_URI);

        $client->request('GET', 'items', ['base_uri' => 'https://api.example.com/v1/users/'])->getContent();
        $client->withOptions(['base_uri' => 'https://api.example.com/v1/groups/'])->request('GET', 'items')->getContent();

        $this->assertSame('https://api.example.com/v1/users/items', $this->requests[0]['url']);
        $this->assertSame('https://api.example.com/v1/groups/items', $this->requests[1]['url']);
        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[1]['headers']['authorization']);
    }

    public function testA401ForgetsTheTokenAndSendsTheRequestAgainWithANewOne()
    {
        $tokenA = self::bearer('token-a');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn($tokenA, self::bearer('token-b'));
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($tokenA));
        $client = new AccessTokenHttpClient($this->createHttpClient(self::refusal(), new MockResponse('ok')), $tokenProvider, self::BASE_URI);

        $response = $client->request('GET', 'items');

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('ok', $response->getContent());
        $this->assertCount(2, $this->requests);
        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
        $this->assertSame(['Authorization: Bearer token-b'], $this->requests[1]['headers']['authorization']);
    }

    public function testASecond401IsReturnedAsItIs()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(self::bearer('token-a'), self::bearer('token-b'), self::bearer('token-c'));
        $tokenProvider->expects($this->once())->method('invalidate');
        $client = new AccessTokenHttpClient($this->createHttpClient(self::refusal(), self::refusal('still refused')), $tokenProvider, self::BASE_URI);

        $response = $client->request('GET', 'items');

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('still refused', $response->getContent(false));
        $this->assertCount(2, $this->requests);
    }

    public function testA401IsReturnedAsItIsWhenTheProviderGivesTheRefusedTokenAgain()
    {
        $tokenA = self::bearer('token-a');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn($tokenA, self::bearer('token-a'));
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($tokenA));
        $client = new AccessTokenHttpClient($this->createHttpClient(self::refusal()), $tokenProvider, self::BASE_URI);

        $response = $client->request('GET', 'items');

        $this->assertSame(401, $response->getStatusCode());
        $this->assertSame('refused', $response->getContent(false));
        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideStatusCodesOtherThan401')]
    public function testAnErrorOtherThanA401IsReturnedAsItIs(int $statusCode)
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn(self::bearer('token-a'));
        $tokenProvider->expects($this->never())->method('invalidate');
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('error', ['http_code' => $statusCode])), $tokenProvider, self::BASE_URI);

        $response = $client->request('GET', 'items');

        $this->assertSame($statusCode, $response->getStatusCode());
        $this->assertSame('error', $response->getContent(false));
        $this->assertCount(1, $this->requests);
    }

    public static function provideStatusCodesOtherThan401(): iterable
    {
        yield [400];
        yield [403];
        yield [500];
    }

    public function testANonceChallengeSendsTheRequestAgainWithTheSameTokenAndANewProof()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn(self::dpop('token-a'));
        $tokenProvider->expects($this->never())->method('invalidate');
        $client = $this->createDpopClient($tokenProvider, self::nonceChallenge('nonce-1'), new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'items')->getContent());

        $this->assertCount(2, $this->requests);
        $first = $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/items');
        $second = $this->assertDpopRequest(1, 'token-a', 'GET', 'https://api.example.com/v1/items');
        $this->assertArrayNotHasKey('nonce', $first);
        $this->assertSame('nonce-1', $second['nonce']);
        $this->assertNotSame($first['jti'], $second['jti']);
    }

    public function testANonceChallengeThenA401AreBothAnswered()
    {
        $tokenA = self::dpop('token-a');
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn($tokenA, self::dpop('token-b'));
        $tokenProvider->expects($this->once())->method('invalidate')->with($this->identicalTo($tokenA));
        $client = $this->createDpopClient($tokenProvider, self::nonceChallenge('nonce-1'), self::refusal(), new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'items')->getContent());

        $this->assertCount(3, $this->requests);
        $this->assertArrayNotHasKey('nonce', $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/items'));
        $this->assertSame('nonce-1', $this->assertDpopRequest(1, 'token-a', 'GET', 'https://api.example.com/v1/items')['nonce']);
        $this->assertSame('nonce-1', $this->assertDpopRequest(2, 'token-b', 'GET', 'https://api.example.com/v1/items')['nonce']);
    }

    public function testA401ThenANonceChallengeOnTheNewTokenAreBothAnswered()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(self::dpop('token-a'), self::dpop('token-b'));
        $tokenProvider->expects($this->once())->method('invalidate');
        $client = $this->createDpopClient($tokenProvider, self::refusal(), self::nonceChallenge('nonce-1'), new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'items')->getContent());

        $this->assertCount(3, $this->requests);
        $this->assertArrayNotHasKey('nonce', $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/items'));
        $this->assertArrayNotHasKey('nonce', $this->assertDpopRequest(1, 'token-b', 'GET', 'https://api.example.com/v1/items'));
        $this->assertSame('nonce-1', $this->assertDpopRequest(2, 'token-b', 'GET', 'https://api.example.com/v1/items')['nonce']);
    }

    /**
     * A second nonce challenge is still a nonce challenge, so it does not cost the token.
     */
    public function testASecondNonceChallengeIsReturnedAsItIs()
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->once())->method('getAccessToken')->willReturn(self::dpop('token-a'));
        $tokenProvider->expects($this->never())->method('invalidate');
        $client = $this->createDpopClient($tokenProvider, self::nonceChallenge('nonce-1'), self::nonceChallenge('nonce-2'));

        $this->assertSame(401, $client->request('GET', 'items')->getStatusCode());
        $this->assertCount(2, $this->requests);
    }

    public function testTheAccessTokenTypeReadsTheBodyOfARefusal()
    {
        $refusal = new MockResponse('{"error":"use_dpop_nonce"}', ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-1', 'Content-Type' => 'application/json']]);
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), $refusal, new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'items')->getContent());
        $this->assertSame('nonce-1', $this->assertDpopRequest(1, 'token-a', 'GET', 'https://api.example.com/v1/items')['nonce']);
    }

    /**
     * A challenge naming the Bearer scheme does not make a DPoP client present its token as a bearer token.
     */
    public function testA401NamingTheBearerSchemeDoesNotChangeHowADpopTokenIsPresented()
    {
        $refusal = new MockResponse('refused', ['http_code' => 401, 'response_headers' => ['WWW-Authenticate' => 'Bearer realm="api", error="invalid_token"']]);
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a'), self::dpop('token-b')), $refusal, new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'items')->getContent());

        $this->assertCount(2, $this->requests);
        $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/items');
        $this->assertDpopRequest(1, 'token-b', 'GET', 'https://api.example.com/v1/items');
    }

    public function testEachRequestCarriesAProofOfItsMethodAndUrl()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), new MockResponse('ok'));

        $client->request('POST', 'items?page=2', ['body' => 'payload'])->getContent();

        $proof = $this->assertDpopRequest(0, 'token-a', 'POST', 'https://api.example.com/v1/items');
        $this->assertSame(rtrim(strtr(base64_encode(hash('sha256', 'token-a', true)), '+/', '-_'), '='), $proof['ath']);
    }

    #[DataProvider('provideBodiesThatCannotBeReadAgain')]
    public function testABodyThatCannotBeReadAgainIsNotSentAgain(\Closure $body, MockResponse $refusal)
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a'), self::dpop('token-b')), $refusal);

        $this->assertSame($refusal->getInfo('http_code'), $client->request('POST', 'items', ['body' => $body()])->getStatusCode());
        $this->assertCount(1, $this->requests);
    }

    public static function provideBodiesThatCannotBeReadAgain(): iterable
    {
        $read = static function (): \Closure {
            $sent = false;

            return static function () use (&$sent): string {
                if ($sent) {
                    return '';
                }

                $sent = true;

                return 'payload';
            };
        };
        $generator = static fn (): \Generator => (static function () {
            yield 'payload';
        })();

        yield 'a closure and a 401' => [static fn () => $read(), self::refusal()];
        yield 'a generator and a 401' => [static fn () => $generator(), self::refusal()];
        yield 'a closure and a nonce challenge' => [static fn () => $read(), self::nonceChallenge('nonce-1')];
    }

    #[DataProvider('provideBodiesThatCanBeReadAgain')]
    public function testABodyIsSentAgainFromWhereItStarted(\Closure $body)
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(self::refusal(), new MockResponse('ok')), $this->createTokenProvider(self::bearer('token-a'), self::bearer('token-b')), self::BASE_URI);

        $this->assertSame('ok', $client->request('POST', 'items', ['body' => $body()])->getContent());

        $this->assertCount(2, $this->requests);
        $this->assertSame('payload', $this->requests[0]['body']);
        $this->assertSame('payload', $this->requests[1]['body']);
    }

    public static function provideBodiesThatCanBeReadAgain(): iterable
    {
        yield 'a string' => [static fn () => 'payload'];
        yield 'a seekable stream' => [static function () {
            $stream = fopen('php://temp', 'r+');
            fwrite($stream, 'skipped:payload');
            fseek($stream, 8);

            return $stream;
        }];
        yield 'a generator closure' => [static fn () => static function () {
            yield 'pay';
            yield 'load';
        }];
    }

    public function testFollowsARedirectUnderTheBaseUriWithTheTokenAndANewProof()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(302, '/v1/b?x=1'), new MockResponse('ok'));

        $response = $client->request('GET', 'a', ['query' => ['page' => 2]]);

        $this->assertSame('ok', $response->getContent());
        $this->assertSame(1, $response->getInfo('redirect_count'));
        $this->assertCount(2, $this->requests);
        $this->assertSame('https://api.example.com/v1/a?page=2', $this->requests[0]['url']);
        $this->assertSame('https://api.example.com/v1/b?x=1', $this->requests[1]['url']);
        $this->assertSame(0, $this->requests[0]['max_redirects']);
        $this->assertSame(0, $this->requests[1]['max_redirects']);
        $first = $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/a');
        $second = $this->assertDpopRequest(1, 'token-a', 'GET', 'https://api.example.com/v1/b');
        $this->assertNotSame($first['jti'], $second['jti']);
    }

    #[DataProvider('provideRedirectsOutsideTheBaseUri')]
    public function testFollowsARedirectOutsideTheBaseUriWithoutTheToken(string $location, string $sentUrl, bool $keepsCookies)
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(302, $location), new MockResponse('ok'));

        $this->assertSame('ok', $client->request('GET', 'a', ['headers' => ['Cookie' => 'session=1']])->getContent());

        $this->assertCount(2, $this->requests);
        $this->assertDpopRequest(0, 'token-a', 'GET', 'https://api.example.com/v1/a');
        $this->assertSame($sentUrl, $this->requests[1]['url']);
        $this->assertArrayNotHasKey('authorization', $this->requests[1]['headers']);
        $this->assertArrayNotHasKey('dpop', $this->requests[1]['headers']);
        $this->assertSame($keepsCookies, isset($this->requests[1]['headers']['cookie']));
        $this->assertSame(19, $this->requests[1]['max_redirects']);
    }

    public static function provideRedirectsOutsideTheBaseUri(): iterable
    {
        yield 'another host' => ['https://cdn.example.com/file', 'https://cdn.example.com/file', false];
        yield 'another path on the same origin' => ['/admin', 'https://api.example.com/admin', true];
    }

    #[DataProvider('provideRedirectBudgets')]
    public function testFollowsRedirectsWithinTheBudgetOfTheRequest(array $options, int $requests)
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(302, '/v1/b'), self::redirect(302, '/v1/c'), new MockResponse('ok'));

        $response = $client->request('GET', 'a', $options);

        $this->assertSame(3 === $requests ? 200 : 302, $response->getStatusCode());
        $this->assertCount($requests, $this->requests);
    }

    public static function provideRedirectBudgets(): iterable
    {
        yield 'none' => [['max_redirects' => 0], 1];
        yield 'one' => [['max_redirects' => 1], 2];
        yield 'the default' => [[], 3];
    }

    public function testTheRedirectBudgetCanBeGivenToWithOptions()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(302, '/v1/b'), self::redirect(302, '/v1/c'));

        $this->assertSame(302, $client->withOptions(['max_redirects' => 1])->request('GET', 'a')->getStatusCode());
        $this->assertCount(2, $this->requests);
    }

    #[DataProvider('provideRedirectsChangingTheMethod')]
    public function testFollowsARedirectWithTheMethodCurlAndBrowsersUse(int $statusCode, string $method, string $body)
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect($statusCode, '/v1/b'), new MockResponse('ok'));

        $client->request('POST', 'a', ['body' => 'payload', 'headers' => ['Content-Type' => 'text/plain']])->getContent();

        $this->assertCount(2, $this->requests);
        $this->assertDpopRequest(1, 'token-a', $method, 'https://api.example.com/v1/b');
        $this->assertSame($body, $this->requests[1]['body']);
        $this->assertSame('' !== $body, isset($this->requests[1]['headers']['content-type']));
    }

    public static function provideRedirectsChangingTheMethod(): iterable
    {
        yield '301' => [301, 'GET', ''];
        yield '302' => [302, 'GET', ''];
        yield '303' => [303, 'GET', ''];
        yield '307' => [307, 'POST', 'payload'];
        yield '308' => [308, 'POST', 'payload'];
    }

    public function testA303KeepsAHeadRequest()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(303, '/v1/b'), new MockResponse(''));

        $client->request('HEAD', 'a')->getContent();

        $this->assertDpopRequest(1, 'token-a', 'HEAD', 'https://api.example.com/v1/b');
    }

    public function testDoesNotFollowARedirectWithABodyThatCannotBeReadAgain()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(307, '/v1/b'));

        $this->assertSame(307, $client->request('POST', 'a', ['body' => (static fn () => yield 'payload')()])->getStatusCode());
        $this->assertCount(1, $this->requests);
    }

    public function testDoesNotFollowARedirectFromHttpsToHttp()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a')), self::redirect(302, 'http://api.example.com/v1/b'));

        $this->assertSame(302, $client->request('GET', 'a')->getStatusCode());
        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideTokensOfAnotherType')]
    public function testRefusesATokenOfAnotherType(?AccessTokenTypeInterface $accessTokenType, AccessToken $token)
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(), $this->createTokenProvider($token), self::BASE_URI, $accessTokenType);

        try {
            $client->request('GET', 'items');
            $this->fail('A token of another type must be refused.');
        } catch (LogicException $e) {
            $this->assertStringContainsString(\sprintf('"%s" access token', $token->getTokenType()), $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public static function provideTokensOfAnotherType(): iterable
    {
        yield 'a DPoP token to a bearer client' => [null, self::dpop('token-a')];
        yield 'a bearer token to a DPoP client' => [self::createDpopTokenType(), self::bearer('token-a')];
    }

    public function testAcceptsTheTokenTypeInAnyCase()
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createTokenProvider(new AccessToken('token-a', 'bearer')), self::BASE_URI);

        $client->request('GET', 'items')->getContent();

        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
    }

    /**
     * The token the provider gives after forgetting a refused one is checked too, so that a DPoP client never falls back to a bearer token.
     */
    public function testRefusesATokenOfAnotherTypeAfterA401()
    {
        $client = $this->createDpopClient($this->createTokenProvider(self::dpop('token-a'), self::bearer('token-b')), self::refusal(), new MockResponse('ok'));

        $response = $client->request('GET', 'items');

        try {
            $response->getStatusCode();
            $this->fail('A token of another type must be refused.');
        } catch (TransportExceptionInterface $e) {
            $this->assertInstanceOf(LogicException::class, $e->getPrevious());
        }

        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideCredentials')]
    public function testRefusesARequestUnderTheBaseUriCarryingCredentials(string $url, array $options, string $credential)
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(), $this->createUnusedTokenProvider(), self::BASE_URI);

        try {
            $client->request('GET', $url, $options);
            $this->fail('A request carrying credentials must be refused.');
        } catch (HttpClientInvalidArgumentException $e) {
            $this->assertStringContainsString(\sprintf('"%s"', $credential), $e->getMessage());
            $this->assertStringNotContainsString('secret', $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public static function provideCredentials(): iterable
    {
        yield 'auth_bearer' => ['items', ['auth_bearer' => 'secret'], 'auth_bearer'];
        yield 'auth_basic' => ['items', ['auth_basic' => 'user:secret'], 'auth_basic'];
        yield 'auth_basic as a list' => ['items', ['auth_basic' => ['user', 'secret']], 'auth_basic'];
        yield 'auth_ntlm' => ['items', ['auth_ntlm' => 'user:secret'], 'auth_ntlm'];
        yield 'an Authorization header' => ['items', ['headers' => ['authorization' => 'Basic secret']], 'Authorization'];
        yield 'a DPoP header line' => ['items', ['headers' => ['DPoP: secret']], 'DPoP'];
        yield 'user information' => ['https://user:secret@api.example.com/v1/items', [], 'userinfo'];
    }

    public function testRefusesCredentialsGivenToWithOptionsUnderTheBaseUriOnly()
    {
        $client = (new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createUnusedTokenProvider(), self::BASE_URI))->withOptions(['base_uri' => 'https://other.example.com/', 'auth_bearer' => 'secret']);

        $client->request('GET', 'items')->getContent();
        $this->assertSame('https://other.example.com/items', $this->requests[0]['url']);
        $this->assertSame(['Authorization: Bearer secret'], $this->requests[0]['headers']['authorization']);

        $this->expectException(HttpClientInvalidArgumentException::class);

        $client->request('GET', 'https://api.example.com/v1/items');
    }

    #[DataProvider('provideRemovedCredentials')]
    public function testAcceptsCredentialsThatAreRemoved(array $defaultOptions, array $options)
    {
        $client = (new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createTokenProvider(self::bearer('token-a')), self::BASE_URI))->withOptions($defaultOptions);

        $client->request('GET', 'items', $options)->getContent();

        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
    }

    public static function provideRemovedCredentials(): iterable
    {
        yield 'auth_bearer' => [[], ['auth_bearer' => null]];
        yield 'auth_basic' => [[], ['auth_basic' => '']];
        yield 'an Authorization header' => [[], ['headers' => ['Authorization' => null]]];
        yield 'credentials given to withOptions' => [['auth_bearer' => 'secret'], ['auth_bearer' => null]];
    }

    public function testStreamsResponsesTogetherWhileOneIsSentAgain()
    {
        $responses = [
            'https://api.example.com/v1/a' => [self::refusal(), new MockResponse('a')],
            'https://api.example.com/v1/b' => [new MockResponse('b')],
        ];
        $httpClient = new MockHttpClient(function (string $method, string $url) use (&$responses): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'headers' => [], 'body' => '', 'max_redirects' => 0];

            return array_shift($responses[$url]);
        });
        $client = new AccessTokenHttpClient($httpClient, $this->createTokenProvider(self::bearer('token-a'), self::bearer('token-a'), self::bearer('token-b')), self::BASE_URI);
        $a = $client->request('GET', 'a');
        $b = $client->request('GET', 'b');

        $contents = [];
        foreach ($client->stream([$a, $b]) as $response => $chunk) {
            $contents[$response->getInfo('url')] = ($contents[$response->getInfo('url')] ?? '').$chunk->getContent();
        }

        ksort($contents);

        $this->assertSame(['https://api.example.com/v1/a' => 'a', 'https://api.example.com/v1/b' => 'b'], $contents);
        $this->assertSame(200, $a->getStatusCode());
        $this->assertSame(200, $b->getStatusCode());
        $this->assertCount(3, $this->requests);
    }

    public function testReportsAProviderFailureBeforeSendingAnything()
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willThrowException(new TokenRequestException('The token endpoint refused the request.', 'invalid_client'));
        $client = new AccessTokenHttpClient($this->createHttpClient(), $tokenProvider, self::BASE_URI);

        try {
            $client->request('GET', 'items');
            $this->fail('A provider failure must be reported.');
        } catch (TransportExceptionInterface $e) {
            $this->assertInstanceOf(TokenRequestException::class, $e->getPrevious());
            $this->assertStringContainsString('The token endpoint refused the request.', $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public function testReportsAProviderFailureDuringA401WhenTheResponseIsRead()
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturnCallback(static function (): AccessToken {
            static $calls = 0;

            return 1 === ++$calls ? self::bearer('token-a') : throw new TokenRequestException('The token endpoint refused the request.', 'invalid_client');
        });
        $client = new AccessTokenHttpClient($this->createHttpClient(self::refusal()), $tokenProvider, self::BASE_URI);

        $response = $client->request('GET', 'items');

        try {
            $response->getStatusCode();
            $this->fail('A provider failure must be reported.');
        } catch (TransportExceptionInterface $e) {
            $this->assertStringContainsString('The token endpoint refused the request.', $e->getMessage());
        }

        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideInvalidBaseUris')]
    public function testRefusesABaseUri(string $baseUri)
    {
        $this->expectException(InvalidArgumentException::class);

        new AccessTokenHttpClient($this->createHttpClient(), $this->createUnusedTokenProvider(), $baseUri);
    }

    public static function provideInvalidBaseUris(): iterable
    {
        yield 'no scheme' => ['api.example.com/v1/'];
        yield 'a path' => ['/v1/'];
        yield 'a network path' => ['//api.example.com/v1/'];
        yield 'no host' => ['https://'];
        yield 'user information' => ['https://user:secret@api.example.com/v1/'];
        yield 'a user' => ['https://user@api.example.com/v1/'];
        yield 'a query' => ['https://api.example.com/v1/?tenant=1'];
        yield 'an empty query' => ['https://api.example.com/v1/?'];
        yield 'a fragment' => ['https://api.example.com/v1/#top'];
        yield 'http' => ['http://api.example.com/v1/'];
        yield 'http on a host starting like a loopback one' => ['http://localhost.example.com/'];
        yield 'another scheme' => ['ftp://api.example.com/'];
    }

    #[DataProvider('provideLoopbackBaseUris')]
    public function testAcceptsHttpOnALoopbackHost(string $baseUri, string $url)
    {
        $client = new AccessTokenHttpClient($this->createHttpClient(new MockResponse('ok')), $this->createTokenProvider(self::bearer('token-a')), $baseUri);

        $client->request('GET', 'items')->getContent();

        $this->assertSame($url, $this->requests[0]['url']);
        $this->assertSame(['Authorization: Bearer token-a'], $this->requests[0]['headers']['authorization']);
    }

    public static function provideLoopbackBaseUris(): iterable
    {
        yield 'localhost' => ['http://localhost:8080/v1/', 'http://localhost:8080/v1/items'];
        yield 'IPv4' => ['http://127.0.0.1/', 'http://127.0.0.1/items'];
        yield 'IPv6' => ['http://[::1]:8000/', 'http://[::1]:8000/items'];
        yield 'a name under localhost' => ['http://api.localhost/', 'http://api.localhost/items'];
    }

    private function createHttpClient(MockResponse ...$responses): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            $body = $options['body'] ?? '';

            if (\is_resource($body)) {
                $body = stream_get_contents($body);
            } elseif ($body instanceof \Closure) {
                for ($content = ''; '' !== $data = $body(16372); $content .= $data) {
                }
                $body = $content;
            }

            $this->requests[] = ['method' => $method, 'url' => $url, 'headers' => $options['normalized_headers'], 'body' => $body, 'max_redirects' => $options['max_redirects'] ?? null];

            return array_shift($responses) ?? throw new \LogicException(\sprintf('No response for the request to "%s".', $url));
        });
    }

    private function createDpopClient(TokenProviderInterface $tokenProvider, MockResponse ...$responses): AccessTokenHttpClient
    {
        return new AccessTokenHttpClient($this->createHttpClient(...$responses), $tokenProvider, self::BASE_URI, self::createDpopTokenType());
    }

    private function createTokenProvider(AccessToken ...$tokens): TokenProviderInterface
    {
        $tokenProvider = $this->createStub(TokenProviderInterface::class);
        $tokenProvider->method('getAccessToken')->willReturn(...$tokens);

        return $tokenProvider;
    }

    private function createUnusedTokenProvider(): TokenProviderInterface
    {
        $tokenProvider = $this->createMock(TokenProviderInterface::class);
        $tokenProvider->expects($this->never())->method('getAccessToken');

        return $tokenProvider;
    }

    /**
     * Checks a request presents the token under the DPoP scheme with a proof of its own method and URL, and returns the claims of the proof.
     *
     * @return array<string, mixed>
     */
    private function assertDpopRequest(int $index, string $token, string $method, string $url): array
    {
        $headers = $this->requests[$index]['headers'];
        $this->assertSame(['Authorization: DPoP '.$token], $headers['authorization'] ?? null);
        $this->assertCount(1, $headers['dpop'] ?? []);
        $claims = json_decode(base64_decode(strtr(explode('.', substr($headers['dpop'][0], 6))[1], '-_', '+/')), true);
        $this->assertSame($method, $claims['htm']);
        $this->assertSame($url, $claims['htu']);
        $this->assertSame($this->requests[$index]['method'], $claims['htm']);

        return $claims;
    }

    private static function createDpopTokenType(): DpopTokenType
    {
        return new DpopTokenType(new DpopProofFactory(new JWK(self::JWK)));
    }

    private static function bearer(string $token): AccessToken
    {
        return new AccessToken($token, 'Bearer');
    }

    private static function dpop(string $token): AccessToken
    {
        return new AccessToken($token, 'DPoP');
    }

    private static function refusal(string $body = 'refused'): MockResponse
    {
        return new MockResponse($body, ['http_code' => 401, 'response_headers' => ['WWW-Authenticate' => 'DPoP error="invalid_token"']]);
    }

    private static function nonceChallenge(string $nonce): MockResponse
    {
        return new MockResponse('', ['http_code' => 401, 'response_headers' => ['WWW-Authenticate' => 'DPoP error="use_dpop_nonce"', 'DPoP-Nonce' => $nonce]]);
    }

    private static function redirect(int $statusCode, string $location): MockResponse
    {
        return new MockResponse('', ['http_code' => $statusCode, 'response_headers' => ['Location' => $location]]);
    }
}
