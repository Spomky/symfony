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
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\Exception\TransportException as HttpClientTransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\ClientAuthentication\PrivateKeyJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\SelfSignedTlsClientAuth;
use Symfony\Component\Security\OAuth\ClientAuthentication\TlsClientAuth;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenGrant;
use Symfony\Component\Security\OAuth\Tests\Fixtures\RefreshTokenStore;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

#[RequiresPhpExtension('openssl')]
class TokenEndpointTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private const CERTIFICATE = ['local_cert' => '/path/to/client.pem', 'local_pk' => '/path/to/client.key', 'passphrase' => null];

    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    /**
     * @var list<array{method: string, url: string, options: array<string, mixed>}>
     */
    private array $requests = [];

    #[DataProvider('provideInsecureUrls')]
    public function testRefusesATokenEndpointThatIsNotHttps(string $url)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The OAuth endpoint "%s" must use HTTPS', $url));

        new TokenEndpoint($this->createHttpClient(), $url, 'client-id', new ClientSecretPost('client-secret'));
    }

    #[DataProvider('provideInsecureUrls')]
    public function testRefusesToSendARequestToAnEndpointThatIsNotHttps(string $url)
    {
        $endpoint = $this->createEndpoint();

        try {
            $endpoint->request(['token' => 'access-123'], [], $url);
            $this->fail('An endpoint over plain HTTP was accepted.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringStartsWith(\sprintf('The OAuth endpoint "%s" must use HTTPS', $url), $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public static function provideInsecureUrls(): iterable
    {
        yield 'HTTP' => ['http://as.example.com/token'];
        yield 'a host starting like localhost' => ['http://localhost.example.com/token'];
    }

    #[DataProvider('provideLoopbackUrls')]
    public function testAcceptsHttpOnALoopbackHost(string $url)
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'Bearer']), new MockResponse('', ['http_code' => 200])), $url, 'client-id', new ClientSecretPost('client-secret'));

        $endpoint->requestToken(new ClientCredentialsGrant());
        $endpoint->request(['token' => 'access-123'], [], $url);

        $this->assertSame([$url, $url], array_column($this->requests, 'url'));
    }

    public static function provideLoopbackUrls(): iterable
    {
        yield 'localhost' => ['http://localhost:8080/token'];
        yield 'IPv4 loopback' => ['http://127.0.0.1/token'];
        yield 'IPv6 loopback' => ['http://[::1]:8080/token'];
        yield 'a name under localhost' => ['http://idp.localhost/token'];
    }

    public function testRequestsATokenWithAGrant()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'Bearer', 'expires_in' => 3600, 'scope' => 'read'])), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], $clock);

        $token = $endpoint->requestToken(new ClientCredentialsGrant(['read', 'write']));

        $this->assertCount(1, $this->requests);
        $this->assertSame('POST', $this->requests[0]['method']);
        $this->assertSame(self::TOKEN_ENDPOINT, $this->requests[0]['url']);
        $this->assertSame(['grant_type' => 'client_credentials', 'client_id' => 'client-id', 'scope' => 'read write', 'client_secret' => 'client-secret'], self::parseForm($this->requests[0]['options']['body']));
        $this->assertSame('application/x-www-form-urlencoded', $this->sentHeader(0, 'Content-Type'));
        $this->assertSame('application/json', $this->sentHeader(0, 'Accept'));
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);

        $this->assertSame('access-123', $token->getToken());
        $this->assertSame('Bearer', $token->getTokenType());
        $this->assertEquals(new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), $token->getExpiresAt());
        $this->assertSame(['read'], $token->getScopes());
        $this->assertNull($token->getRefreshToken());
        $this->assertSame([], $token->getExtraParameters());
    }

    public function testSendsEachResourceAsARepeatedParameter()
    {
        $endpoint = $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']));

        $endpoint->requestToken(new ClientCredentialsGrant([], ['https://a.example.com/', 'urn:example:b']));

        $this->assertSame('grant_type=client_credentials&client_id=client-id&resource=https%3A%2F%2Fa.example.com%2F&resource=urn%3Aexample%3Ab', $this->requests[0]['options']['body']);
    }

    public function testSendsTheRefreshTokenOfTheStoreWithTheScopesTheResourcesAndTheOtherParameters()
    {
        $endpoint = $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']));

        $endpoint->requestToken(new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), ['read', 'write'], ['https://a.example.com/', 'urn:example:b'], ['audience' => 'https://api.example.com']));

        $this->assertSame('grant_type=refresh_token&client_id=client-id&refresh_token=refresh-1&scope=read+write&resource=https%3A%2F%2Fa.example.com%2F&resource=urn%3Aexample%3Ab&audience=https%3A%2F%2Fapi.example.com', $this->requests[0]['options']['body']);
        $this->assertSame('Basic '.base64_encode('client-id:client-secret'), $this->sentHeader(0, 'Authorization'));
    }

    public function testAGrantCannotReplaceTheGrantTypeNorTheClientId()
    {
        $grant = $this->createStub(GrantInterface::class);
        $grant->method('getGrantType')->willReturn('urn:example:grant');
        $grant->method('getParameters')->willReturn(['grant_type' => 'client_credentials', 'client_id' => 'another-client', 'extra' => 'value']);

        $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken($grant);

        $this->assertSame(['grant_type' => 'urn:example:grant', 'client_id' => 'client-id', 'extra' => 'value'], self::parseForm($this->requests[0]['options']['body']));
    }

    public function testTheGrantIsToldTheTokenEndpoint()
    {
        $grant = $this->createMock(GrantInterface::class);
        $grant->method('getGrantType')->willReturn('urn:example:grant');
        $grant->expects($this->once())->method('getParameters')->with(self::TOKEN_ENDPOINT)->willReturn([]);

        $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken($grant);
    }

    #[DataProvider('provideGrantsAndClientAuthentications')]
    public function testEachClientAuthenticationAuthenticatesEachGrant(GrantInterface $grant, ClientAuthenticationInterface $clientAuthentication, \Closure $check)
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'access-123'])), self::TOKEN_ENDPOINT, 'client-id', $clientAuthentication, null, self::CERTIFICATE);

        $this->assertSame('access-123', $endpoint->requestToken($grant)->getToken());

        $body = self::parseForm($this->requests[0]['options']['body']);
        $this->assertSame($grant->getGrantType(), $body['grant_type']);
        $this->assertSame('client-id', $body['client_id']);
        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[0]['options']['local_cert']);
        $check($body, $this->sentHeader(0, 'Authorization'), $this->requests[0]['options']);
    }

    public static function provideGrantsAndClientAuthentications(): iterable
    {
        $clientAuthentications = [
            'client_secret_basic' => [new ClientSecretBasic('client-secret'), static function (array $body, ?string $authorization): void {
                self::assertSame('Basic '.base64_encode('client-id:client-secret'), $authorization);
                self::assertArrayNotHasKey('client_secret', $body);
            }],
            'client_secret_post' => [new ClientSecretPost('client-secret'), static function (array $body, ?string $authorization): void {
                self::assertSame('client-secret', $body['client_secret']);
                self::assertNull($authorization);
            }],
            'client_secret_jwt' => [new ClientSecretJwt(str_repeat('s', 32)), static function (array $body, ?string $authorization): void {
                self::assertSame(ClientSecretJwt::ASSERTION_TYPE, $body['client_assertion_type']);
                self::assertSame(['iss' => 'client-id', 'sub' => 'client-id', 'aud' => self::TOKEN_ENDPOINT], array_intersect_key(self::decodePayload($body['client_assertion']), ['iss' => 0, 'sub' => 0, 'aud' => 0]));
                self::assertNull($authorization);
            }],
            'private_key_jwt' => [new PrivateKeyJwt(new JWK(self::JWK), 'ES256'), static function (array $body, ?string $authorization): void {
                self::assertSame(PrivateKeyJwt::ASSERTION_TYPE, $body['client_assertion_type']);
                self::assertSame(['iss' => 'client-id', 'sub' => 'client-id', 'aud' => self::TOKEN_ENDPOINT], array_intersect_key(self::decodePayload($body['client_assertion']), ['iss' => 0, 'sub' => 0, 'aud' => 0]));
                self::assertNull($authorization);
            }],
            'none' => [new NoClientAuthentication(), static function (array $body, ?string $authorization): void {
                self::assertArrayNotHasKey('client_secret', $body);
                self::assertArrayNotHasKey('client_assertion', $body);
                self::assertNull($authorization);
            }],
            'tls_client_auth' => [new TlsClientAuth(), static function (array $body, ?string $authorization): void {
                self::assertArrayNotHasKey('client_secret', $body);
                self::assertNull($authorization);
            }],
            'self_signed_tls_client_auth' => [new SelfSignedTlsClientAuth(), static function (array $body, ?string $authorization): void {
                self::assertArrayNotHasKey('client_assertion', $body);
                self::assertNull($authorization);
            }],
        ];

        foreach (self::provideGrants() as $grantName => [$grant]) {
            foreach ($clientAuthentications as $method => [$clientAuthentication, $check]) {
                yield $grantName.' with '.$method => [$grant, $clientAuthentication, $check];
            }
        }
    }

    public function testTheAssertionOfAJwtBearerGrantNamesTheTokenEndpoint()
    {
        $grant = new JwtBearerGrant(new JWK(self::JWK), 'issuer', 'subject', [], ['scope' => 'read'], [], 'ES256');

        $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken($grant);

        $claims = self::decodePayload(self::parseForm($this->requests[0]['options']['body'])['assertion']);
        $this->assertSame(['issuer', 'subject', self::TOKEN_ENDPOINT, 'read'], [$claims['iss'], $claims['sub'], $claims['aud'], $claims['scope']]);
    }

    #[DataProvider('provideGrants')]
    public function testATokenRequestCarriesAProofOfTheKey(GrantInterface $grant)
    {
        $endpoint = $this->createDpopEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']));

        $token = $endpoint->requestToken($grant);

        $proof = self::decodePayload($this->sentHeader(0, 'DPoP'));
        $this->assertSame('POST', $proof['htm']);
        $this->assertSame(self::TOKEN_ENDPOINT, $proof['htu']);
        $this->assertArrayNotHasKey('ath', $proof);
        $this->assertSame('DPoP', $token->getTokenType());
    }

    #[DataProvider('provideGrants')]
    public function testARequestRefusedForWantOfANonceIsSentAgainWithIt(GrantInterface $grant)
    {
        $endpoint = $this->createDpopEndpoint(
            new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-1']]),
            new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']),
            new PrivateKeyJwt(new JWK(self::JWK), 'ES256'),
        );

        $this->assertSame('access-123', $endpoint->requestToken($grant)->getToken());

        $this->assertCount(2, $this->requests);
        $this->assertArrayNotHasKey('nonce', self::decodePayload($this->sentHeader(0, 'DPoP')));
        $this->assertSame('nonce-1', self::decodePayload($this->sentHeader(1, 'DPoP'))['nonce']);
        [$first, $second] = [self::parseForm($this->requests[0]['options']['body']), self::parseForm($this->requests[1]['options']['body'])];
        $this->assertNotSame(self::decodePayload($first['client_assertion'])['jti'], self::decodePayload($second['client_assertion'])['jti']);
        if (isset($first['assertion'])) {
            $this->assertNotSame(self::decodePayload($first['assertion'])['jti'], self::decodePayload($second['assertion'])['jti']);
        }
    }

    public function testARequestIsSentAgainOnlyOnce()
    {
        $endpoint = $this->createDpopEndpoint(
            new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-1']]),
            new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-2']]),
        );

        try {
            $endpoint->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame('use_dpop_nonce', $e->getError());
        }

        $this->assertCount(2, $this->requests);
    }

    public function testAnInstanceThatDoesNotKnowTheNonceGetsATokenAfterOneRetry()
    {
        $httpClient = new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            if ('server-nonce' !== (self::decodePayload(substr($options['normalized_headers']['dpop'][0], 6))['nonce'] ?? null)) {
                return new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'server-nonce']]);
            }

            return new JsonMockResponse(['access_token' => 'access-'.\count($this->requests), 'token_type' => 'DPoP']);
        });
        $createEndpoint = static fn (): TokenEndpoint => new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new ClientSecretBasic('client-secret'), new DpopTokenType(new DpopProofFactory(new JWK(self::JWK), 'ES256')));
        [$first, $second] = [$createEndpoint(), $createEndpoint()];

        $this->assertSame('access-2', $first->requestToken(new ClientCredentialsGrant())->getToken());
        $this->assertSame('access-4', $second->requestToken(new ClientCredentialsGrant())->getToken());
        $this->assertSame('access-5', $first->requestToken(new ClientCredentialsGrant())->getToken());
        $this->assertCount(5, $this->requests);
    }

    #[DataProvider('provideGrants')]
    public function testATokenTheServerDidNotBindIsRefused(GrantInterface $grant)
    {
        $this->expectException(InvalidTokenResponseException::class);
        $this->expectExceptionMessage('with a "token_type" of "Bearer", so it did not bind the access token to the key of this client');

        $this->createDpopEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'Bearer']))->requestToken($grant);
    }

    public function testARefusalOfTheTokenTypeCarriesTheResponse()
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']))->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertStringContainsString('issued an access token of the "DPoP" type, which this client cannot use', $e->getMessage());
            $this->assertSame(200, $e->getResponse()?->getStatusCode());
            $this->assertInstanceOf(InvalidTokenResponseException::class, $e->getPrevious());
        }
    }

    #[DataProvider('provideGrants')]
    public function testATokenOfAnotherTypeIsRefusedByAClientPresentingBearerTokens(GrantInterface $grant)
    {
        $this->expectException(InvalidTokenResponseException::class);
        $this->expectExceptionMessage('issued an access token of the "DPoP" type, which this client cannot use');

        $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']))->requestToken($grant);
    }

    #[DataProvider('provideBearerTokenTypes')]
    public function testTheTokenTypeIsTheOneTheClientPresents(array $tokenResponse)
    {
        $this->assertSame('Bearer', $this->createEndpoint(new JsonMockResponse($tokenResponse))->requestToken(new ClientCredentialsGrant())->getTokenType());
    }

    public static function provideBearerTokenTypes(): iterable
    {
        yield 'another case' => [['access_token' => 'access-123', 'token_type' => 'bearer']];
        yield 'none' => [['access_token' => 'access-123']];
    }

    #[DataProvider('provideErrors')]
    public function testAnErrorOfTheServerIsReportedWithItsCode(GrantInterface $grant, string $error, int $statusCode)
    {
        $endpoint = $this->createEndpoint(new JsonMockResponse(['error' => $error, 'error_description' => 'Something went wrong.', 'error_uri' => 'https://as.example.com/errors'], ['http_code' => $statusCode]));

        try {
            $endpoint->requestToken($grant);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame($error, $e->getError());
            $this->assertSame('Something went wrong.', $e->getErrorDescription());
            $this->assertSame(\sprintf('The token endpoint "%s" refused the request with the "%s" error: "Something went wrong.".', self::TOKEN_ENDPOINT, $error), $e->getMessage());
            $this->assertSame($statusCode, $e->getResponse()?->getStatusCode());
        }
    }

    public static function provideErrors(): iterable
    {
        $errors = [
            'invalid_request' => 400,
            'invalid_client' => 401,
            'invalid_grant' => 400,
            'unauthorized_client' => 400,
            'unsupported_grant_type' => 400,
            'invalid_scope' => 400,
        ];

        foreach (self::provideGrants() as $grantName => [$grant]) {
            foreach ($errors as $error => $statusCode) {
                yield $grantName.' '.$error => [$grant, $error, $statusCode];
            }
        }
    }

    public function testAnErrorNeedsNoDescription()
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['error' => 'invalid_client', 'error_description' => ['not', 'a', 'string']], ['http_code' => 401]))->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame('invalid_client', $e->getError());
            $this->assertNull($e->getErrorDescription());
            $this->assertSame(\sprintf('The token endpoint "%s" refused the request with the "invalid_client" error.', self::TOKEN_ENDPOINT), $e->getMessage());
        }
    }

    public function testAnErrorAnsweredWithA200IsAnError()
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['error' => 'invalid_grant']))->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame('invalid_grant', $e->getError());
        }
    }

    #[DataProvider('provideFailuresWithoutError')]
    public function testAFailureNamingNoErrorIsReportedWithoutCode(GrantInterface $grant, MockResponse $response, string $message)
    {
        try {
            $this->createEndpoint($response)->requestToken($grant);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertNull($e->getError());
            $this->assertNull($e->getErrorDescription());
            $this->assertSame($message, $e->getMessage());
            $this->assertSame($response->getInfo('http_code'), $e->getResponse()?->getStatusCode());
        }

        $this->assertCount(1, $this->requests);
    }

    public static function provideFailuresWithoutError(): iterable
    {
        foreach (self::provideGrants() as $grantName => [$grant]) {
            yield $grantName.', an error page' => [$grant, new MockResponse('<html>Internal Server Error</html>', ['http_code' => 500]), 'The token endpoint "https://as.example.com/token" answered with the HTTP status code 500 and no OAuth 2.0 error.'];
            yield $grantName.', an error that is no string' => [$grant, new JsonMockResponse(['error' => 42], ['http_code' => 400]), 'The token endpoint "https://as.example.com/token" answered with the HTTP status code 400 and no OAuth 2.0 error.'];
            yield $grantName.', a redirection, which is not followed' => [$grant, new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://elsewhere.example.com/token']]), 'The token endpoint "https://as.example.com/token" answered with the HTTP status code 302 and no OAuth 2.0 error.'];
        }
    }

    #[DataProvider('provideGrants')]
    public function testAServerThatCannotBeReachedIsReportedWithoutCode(GrantInterface $grant)
    {
        try {
            $this->createEndpoint(new MockResponse('', ['error' => 'Could not resolve host']))->requestToken($grant);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertNull($e->getError());
            $this->assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
            $this->assertStringStartsWith('The token request to "https://as.example.com/token" failed: "Could not resolve host', $e->getMessage());
            $this->assertNotNull($e->getResponse());
        }
    }

    public function testARequestTheHttpClientRefusesToSendCarriesNoResponse()
    {
        $endpoint = new TokenEndpoint(new MockHttpClient(static fn (): never => throw new HttpClientTransportException('Unsupported option.')), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretBasic('client-secret'));

        try {
            $endpoint->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertInstanceOf(HttpClientTransportException::class, $e->getPrevious());
            $this->assertNull($e->getResponse());
        }
    }

    #[DataProvider('provideMalformedResponses')]
    public function testAResponseHoldingNoUsableTokenIsRefused(GrantInterface $grant, MockResponse $response, string $message)
    {
        try {
            $this->createEndpoint($response)->requestToken($grant);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertSame($message, $e->getMessage());
            $this->assertSame(200, $e->getResponse()?->getStatusCode());
        }
    }

    public static function provideMalformedResponses(): iterable
    {
        $responses = [
            'no JSON' => [new MockResponse('access_token=access-123'), 'The token endpoint "https://as.example.com/token" did not answer a JSON object.'],
            'an empty body' => [new MockResponse(''), 'The token endpoint "https://as.example.com/token" did not answer a JSON object.'],
            'a JSON list' => [new JsonMockResponse(['access-123']), 'The token endpoint "https://as.example.com/token" answered without an "access_token".'],
            'no access token' => [new JsonMockResponse(['token_type' => 'Bearer']), 'The token endpoint "https://as.example.com/token" answered without an "access_token".'],
            'an empty access token' => [new JsonMockResponse(['access_token' => '']), 'The token endpoint "https://as.example.com/token" answered without an "access_token".'],
            'an access token that is no string' => [new JsonMockResponse(['access_token' => 123]), 'The token endpoint "https://as.example.com/token" answered without an "access_token".'],
            'a scope that is no string' => [new JsonMockResponse(['access_token' => 'access-123', 'scope' => ['read']]), 'The token endpoint "https://as.example.com/token" answered a "scope" of the "array" type instead of a string.'],
            'a refresh token that is no string' => [new JsonMockResponse(['access_token' => 'access-123', 'refresh_token' => 123]), 'The token endpoint "https://as.example.com/token" answered a "refresh_token" that is not a non-empty string.'],
            'an empty refresh token' => [new JsonMockResponse(['access_token' => 'access-123', 'refresh_token' => '']), 'The token endpoint "https://as.example.com/token" answered a "refresh_token" that is not a non-empty string.'],
        ];

        foreach (self::provideGrants() as $grantName => [$grant]) {
            foreach ($responses as $name => [$response, $message]) {
                yield $grantName.', '.$name => [$grant, $response, $message];
            }
        }
    }

    #[DataProvider('provideValidExpiresIn')]
    public function testTheExpirationIsCountedFromTheClock(GrantInterface $grant, int|string $expiresIn, string $expiresAt)
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(['access_token' => 'access-123', 'expires_in' => $expiresIn])), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], new MockClock('2026-12-24 10:00:00 UTC'));

        $this->assertEquals(new \DateTimeImmutable($expiresAt), $endpoint->requestToken($grant)->getExpiresAt());
    }

    public static function provideValidExpiresIn(): iterable
    {
        foreach (self::provideGrants() as $grantName => [$grant]) {
            yield $grantName.', an integer' => [$grant, 3600, '2026-12-24 11:00:00 UTC'];
            yield $grantName.', a string of digits' => [$grant, '3599', '2026-12-24 10:59:59 UTC'];
            yield $grantName.', zero' => [$grant, 0, '2026-12-24 10:00:00 UTC'];
        }
    }

    #[DataProvider('provideGrants')]
    public function testATokenWithoutExpiresInHasNoExpiration(GrantInterface $grant)
    {
        $this->assertNull($this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken($grant)->getExpiresAt());
    }

    #[DataProvider('provideInvalidExpiresIn')]
    public function testAnInvalidExpiresInIsRefused(GrantInterface $grant, mixed $expiresIn)
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'expires_in' => $expiresIn]))->requestToken($grant);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertSame('The token endpoint "https://as.example.com/token" answered an "expires_in" that is not a number of seconds.', $e->getMessage());
            $this->assertSame(200, $e->getResponse()?->getStatusCode());
        }
    }

    public static function provideInvalidExpiresIn(): iterable
    {
        foreach (self::provideGrants() as $grantName => [$grant]) {
            yield $grantName.', negative' => [$grant, -1];
            yield $grantName.', a fraction' => [$grant, 3600.5];
            yield $grantName.', a negative string' => [$grant, '-5'];
            yield $grantName.', a decimal string' => [$grant, '3600.0'];
            yield $grantName.', an exponent' => [$grant, '1e3'];
            yield $grantName.', letters' => [$grant, 'soon'];
            yield $grantName.', an empty string' => [$grant, ''];
            yield $grantName.', a boolean' => [$grant, true];
            yield $grantName.', more seconds than an interval holds' => [$grant, '99999999999999999999'];
        }
    }

    public function testTheExpirationIsCountedFromBeforeTheRequest()
    {
        $clock = new MockClock('2026-12-24 10:00:00 UTC');
        $httpClient = new MockHttpClient(static function () use ($clock): MockResponse {
            $clock->sleep(30);

            return new JsonMockResponse(['access_token' => 'access-123', 'expires_in' => 3600]);
        });
        $endpoint = new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], $clock);

        $this->assertEquals(new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), $endpoint->requestToken(new ClientCredentialsGrant())->getExpiresAt());
    }

    public function testTheScopesAreTheRequestedOnesWhenTheResponseNamesNone()
    {
        $token = $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken(new ClientCredentialsGrant(['read', 'write']));

        $this->assertSame(['read', 'write'], $token->getScopes());
    }

    public function testTheScopesTheResponseNamesWinOverTheRequestedOnes()
    {
        $token = $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'scope' => ' read  admin ']))->requestToken(new ClientCredentialsGrant(['read', 'write']));

        $this->assertSame(['read', 'admin'], $token->getScopes());
    }

    #[DataProvider('provideGrants')]
    public function testATokenHasNoScopeWhenNoneWasNamed(GrantInterface $grant)
    {
        $this->assertSame([], $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123']))->requestToken($grant)->getScopes());
    }

    #[DataProvider('provideGrants')]
    public function testTheRefreshTokenAndTheOtherMembersOfTheResponseAreKept(GrantInterface $grant)
    {
        $token = $this->createEndpoint(new JsonMockResponse([
            'access_token' => 'access-123',
            'token_type' => 'Bearer',
            'expires_in' => 60,
            'scope' => 'read',
            'refresh_token' => 'refresh-456',
            'id_token' => 'id-token',
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
        ]))->requestToken($grant);

        $this->assertSame('refresh-456', $token->getRefreshToken());
        $this->assertSame(['id_token' => 'id-token', 'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token'], $token->getExtraParameters());
    }

    public function testRequestPostsAClientAuthenticatedFormToTheTokenEndpoint()
    {
        $endpoint = $this->createDpopEndpoint(new JsonMockResponse(['active' => true]));

        $response = $endpoint->request(['token' => 'a-token']);

        $this->assertSame(['active' => true], $response->toArray());
        $this->assertSame(self::TOKEN_ENDPOINT, $this->requests[0]['url']);
        $this->assertSame(['client_id' => 'client-id', 'token' => 'a-token'], self::parseForm($this->requests[0]['options']['body']));
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $this->assertSame(self::TOKEN_ENDPOINT, self::decodePayload($this->sentHeader(0, 'DPoP'))['htu']);
    }

    public function testRequestCanBeMadeToAnotherEndpointOfTheServer()
    {
        $endpoint = $this->createDpopEndpoint(new JsonMockResponse(['request_uri' => 'urn:example:request', 'expires_in' => 60], ['http_code' => 201]), null, new PrivateKeyJwt(new JWK(self::JWK), 'ES256'));

        $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par');

        $this->assertSame('https://as.example.com/par', $this->requests[0]['url']);
        $this->assertSame(self::TOKEN_ENDPOINT, self::decodePayload(self::parseForm($this->requests[0]['options']['body'])['client_assertion'])['aud']);
        $this->assertSame('https://as.example.com/par', self::decodePayload($this->sentHeader(0, 'DPoP'))['htu']);
    }

    public function testRequestCarriesNoProofWhenToldNotTo()
    {
        $this->createDpopEndpoint(new MockResponse(''))->request(['token' => 'a-token'], [], 'https://as.example.com/revoke', false);

        $this->assertNull($this->sentHeader(0, 'DPoP'));
    }

    public function testRequestIsSentAgainWhenTheServerAsksForANonce()
    {
        $endpoint = $this->createDpopEndpoint(
            new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-1']]),
            new JsonMockResponse(['request_uri' => 'urn:example:request', 'expires_in' => 60], ['http_code' => 201]),
        );

        $this->assertSame(201, $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par')->getStatusCode());
        $this->assertCount(2, $this->requests);
        $this->assertSame('nonce-1', self::decodePayload($this->sentHeader(1, 'DPoP'))['nonce']);
    }

    public function testRequestLeavesTheEncodingOfTheBodyToTheHttpClient()
    {
        $httpClient = $this->createMock(HttpClientInterface::class);
        $httpClient->expects($this->once())
            ->method('request')
            ->with('POST', self::TOKEN_ENDPOINT, $this->callback(function (array $options): bool {
                $this->assertSame(['client_id' => 'client-id', 'token' => 'a-token', 'list' => ['a', 'b']], $options['body']);
                $this->assertSame(['X-Custom: yes'], $options['headers']);

                return true;
            }))
            ->willReturn(new MockResponse());

        (new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new NoClientAuthentication()))->request(['token' => 'a-token', 'list' => ['a', 'b']], ['headers' => ['X-Custom: yes'], 'max_redirects' => 5, 'body' => 'replaced']);
    }

    public function testTheCertificateWinsOverTheOptions()
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new MockResponse('')), self::TOKEN_ENDPOINT, 'client-id', new TlsClientAuth(), null, self::CERTIFICATE);

        $endpoint->request([], ['local_cert' => '/path/to/another.pem']);

        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[0]['options']['local_cert']);
    }

    public function testNamesItsUrlItsClientAndTheTypeOfTokenItAsksFor()
    {
        $tokenType = new DpopTokenType(new DpopProofFactory(new JWK(self::JWK), 'ES256'));
        $endpoint = new TokenEndpoint(new MockHttpClient(), self::TOKEN_ENDPOINT, 'client-id', new NoClientAuthentication(), $tokenType);

        $this->assertSame(self::TOKEN_ENDPOINT, $endpoint->getUrl());
        $this->assertSame('client-id', $endpoint->getClientId());
        $this->assertSame($tokenType, $endpoint->getAccessTokenType());
    }

    public function testAsksForABearerTokenByDefault()
    {
        $endpoint = new TokenEndpoint(new MockHttpClient(), self::TOKEN_ENDPOINT, 'client-id', new NoClientAuthentication());

        $this->assertInstanceOf(BearerTokenType::class, $endpoint->getAccessTokenType());
    }

    public static function provideGrants(): iterable
    {
        yield 'client_credentials' => [new ClientCredentialsGrant()];
        yield 'jwt-bearer' => [new JwtBearerGrant(new JWK(self::JWK), 'issuer', null, [], [], [], 'ES256')];
        yield 'refresh_token' => [new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'))];
    }

    private function createEndpoint(MockResponse ...$responses): TokenEndpoint
    {
        return new TokenEndpoint($this->createHttpClient(...$responses), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretBasic('client-secret'));
    }

    private function createDpopEndpoint(MockResponse $response, ?MockResponse $then = null, ?ClientAuthenticationInterface $clientAuthentication = null): TokenEndpoint
    {
        return new TokenEndpoint(
            $this->createHttpClient(...(null === $then ? [$response] : [$response, $then])),
            self::TOKEN_ENDPOINT,
            'client-id',
            $clientAuthentication ?? new ClientSecretBasic('client-secret'),
            new DpopTokenType(new DpopProofFactory(new JWK(self::JWK), 'ES256')),
        );
    }

    private function createHttpClient(MockResponse ...$responses): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return array_shift($responses) ?? throw new \LogicException('The endpoint made more requests than the test answers.');
        });
    }

    private function sentHeader(int $request, string $name): ?string
    {
        $line = $this->requests[$request]['options']['normalized_headers'][strtolower($name)][0] ?? null;

        return null === $line ? null : substr($line, \strlen($name) + 2);
    }

    private static function parseForm(string $body): array
    {
        $parameters = [];

        foreach (explode('&', $body) as $pair) {
            [$name, $value] = array_map('urldecode', explode('=', $pair, 2));
            $parameters[$name] = isset($parameters[$name]) ? [...(array) $parameters[$name], $value] : $value;
        }

        return $parameters;
    }

    private static function decodePayload(string $jwt): array
    {
        $payload = explode('.', $jwt)[1];

        return json_decode(base64_decode(strtr($payload, '-_', '+/')), true, flags: \JSON_THROW_ON_ERROR);
    }
}
