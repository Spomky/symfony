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
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\Exception\TransportException as HttpClientTransportException;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\AccessTokenType\BearerTokenType;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\AuthorizationServerMetadata;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretBasic;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\ClientAuthentication\NoClientAuthentication;
use Symfony\Component\Security\OAuth\ClientAuthentication\PrivateKeyJwt;
use Symfony\Component\Security\OAuth\ClientAuthentication\SelfSignedTlsClientAuth;
use Symfony\Component\Security\OAuth\ClientAuthentication\TlsClientAuth;
use Symfony\Component\Security\OAuth\ConfiguredIssuer;
use Symfony\Component\Security\OAuth\DeviceAuthorization;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\AuthorizationServerMetadataException;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\DeviceCodeGrant;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenGrant;
use Symfony\Component\Security\OAuth\Grant\TokenExchangeGrant;
use Symfony\Component\Security\OAuth\Tests\Fixtures\RefreshTokenStore;
use Symfony\Component\Security\OAuth\Tests\Fixtures\TokenSource;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

#[RequiresPhpExtension('openssl')]
class TokenEndpointTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private const ISSUER = 'https://as.example.com';

    private const DEVICE_AUTHORIZATION_ENDPOINT = 'https://as.example.com/device_authorization';

    private const DEVICE_AUTHORIZATION = ['device_code' => 'device-code-1', 'user_code' => 'WDJB-MJHT', 'verification_uri' => 'https://as.example.com/device', 'expires_in' => 1800];

    private const CERTIFICATE = ['local_cert' => '/path/to/client.pem', 'local_pk' => '/path/to/client.key', 'passphrase' => null];

    private const METADATA_URL = 'https://as.example.com/.well-known/oauth-authorization-server';

    private const METADATA = [
        'issuer' => self::ISSUER,
        'token_endpoint' => 'https://as.example.com/oauth2/token',
        'device_authorization_endpoint' => 'https://as.example.com/oauth2/device',
        'mtls_endpoint_aliases' => [
            'token_endpoint' => 'https://mtls.as.example.com/oauth2/token',
            'device_authorization_endpoint' => 'https://mtls.as.example.com/oauth2/device',
        ],
    ];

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
        foreach (self::provideGrants() as $grantName => [$grant]) {
            foreach (self::provideClientAuthentications() as $method => [$clientAuthentication, $check]) {
                yield $grantName.' with '.$method => [$grant, $clientAuthentication, $check];
            }
        }
    }

    public static function provideClientAuthentications(): iterable
    {
        return [
            'client_secret_basic' => [new ClientSecretBasic('client-secret'), static function (array $body, ?string $authorization): void {
                self::assertSame('Basic '.base64_encode('client-id:client-secret'), $authorization);
                self::assertArrayNotHasKey('client_secret', $body);
            }],
            'client_secret_post' => [new ClientSecretPost('client-secret'), static function (array $body, ?string $authorization): void {
                self::assertSame('client-secret', $body['client_secret']);
                self::assertNull($authorization);
            }],
            'client_secret_jwt' => [new ClientSecretJwt(str_repeat('s', 32), 'HS256', 60, null, new ConfiguredIssuer(self::ISSUER)), static function (array $body, ?string $authorization): void {
                self::assertSame(ClientSecretJwt::ASSERTION_TYPE, $body['client_assertion_type']);
                self::assertSame(['iss' => 'client-id', 'sub' => 'client-id', 'aud' => self::ISSUER], array_intersect_key(self::decodePayload($body['client_assertion']), ['iss' => 0, 'sub' => 0, 'aud' => 0]));
                self::assertNull($authorization);
            }],
            'private_key_jwt' => [new PrivateKeyJwt(new JWK(self::JWK), 'ES256', 60, null, new ConfiguredIssuer(self::ISSUER)), static function (array $body, ?string $authorization): void {
                self::assertSame(PrivateKeyJwt::ASSERTION_TYPE, $body['client_assertion_type']);
                self::assertSame(['iss' => 'client-id', 'sub' => 'client-id', 'aud' => self::ISSUER], array_intersect_key(self::decodePayload($body['client_assertion']), ['iss' => 0, 'sub' => 0, 'aud' => 0]));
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
            new PrivateKeyJwt(new JWK(self::JWK), 'ES256', 60, null, new ConfiguredIssuer(self::ISSUER)),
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

    /**
     * RFC 10070, Section 5: the assertion sent to the pushed authorization request endpoint names the issuer too.
     */
    public function testRequestCanBeMadeToAnotherEndpointOfTheServer()
    {
        $endpoint = $this->createDpopEndpoint(new JsonMockResponse(['request_uri' => 'urn:example:request', 'expires_in' => 60], ['http_code' => 201]), null, new PrivateKeyJwt(new JWK(self::JWK), 'ES256', 60, null, new ConfiguredIssuer(self::ISSUER)));

        $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par');

        $this->assertSame('https://as.example.com/par', $this->requests[0]['url']);
        $this->assertSame(self::ISSUER, self::decodePayload(self::parseForm($this->requests[0]['options']['body'])['client_assertion'])['aud']);
        $this->assertSame('https://as.example.com/par', self::decodePayload($this->sentHeader(0, 'DPoP'))['htu']);
    }

    /**
     * The client authentication is given the token endpoint whatever endpoint is requested.
     */
    public function testTheClientAuthenticationIsGivenTheTokenEndpointWhateverIsRequested()
    {
        $clientAuthentication = $this->createMock(ClientAuthenticationInterface::class);
        $clientAuthentication->expects($this->exactly(2))
            ->method('authenticate')
            ->with('client-id', self::TOKEN_ENDPOINT, $this->anything())
            ->willReturnArgument(2);
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(self::DEVICE_AUTHORIZATION), new JsonMockResponse(['request_uri' => 'urn:example:request', 'expires_in' => 60], ['http_code' => 201])), self::TOKEN_ENDPOINT, 'client-id', $clientAuthentication);

        $endpoint->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
        $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par');

        $this->assertSame([self::DEVICE_AUTHORIZATION_ENDPOINT, 'https://as.example.com/par'], array_column($this->requests, 'url'));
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
        $this->assertNull($endpoint->getMetadata());
        $this->assertSame('client-id', $endpoint->getClientId());
        $this->assertSame($tokenType, $endpoint->getAccessTokenType());
    }

    public function testAsksForABearerTokenByDefault()
    {
        $endpoint = new TokenEndpoint(new MockHttpClient(), self::TOKEN_ENDPOINT, 'client-id', new NoClientAuthentication());

        $this->assertInstanceOf(BearerTokenType::class, $endpoint->getAccessTokenType());
    }

    public function testRequestsATokenAtTheTokenEndpointOfTheMetadata()
    {
        $clientAuthentication = $this->createMock(ClientAuthenticationInterface::class);
        $clientAuthentication->expects($this->once())
            ->method('authenticate')
            ->with('client-id', self::METADATA['token_endpoint'], $this->anything())
            ->willReturnArgument(2);
        $httpClient = $this->createHttpClient(new JsonMockResponse(self::METADATA), new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'Bearer']));
        $metadata = new AuthorizationServerMetadata($httpClient, new ArrayAdapter(), self::ISSUER);
        $endpoint = new TokenEndpoint($httpClient, $metadata, 'client-id', $clientAuthentication);

        $this->assertSame('access-123', $endpoint->requestToken(new ClientCredentialsGrant())->getToken());

        $this->assertSame([['GET', self::METADATA_URL], ['POST', self::METADATA['token_endpoint']]], array_map(static fn (array $request): array => [$request['method'], $request['url']], $this->requests));
        $this->assertSame(self::METADATA['token_endpoint'], $endpoint->getUrl());
        $this->assertSame($metadata, $endpoint->getMetadata());
        $this->assertCount(2, $this->requests);
    }

    /**
     * A JWT authorization grant without audience names the token endpoint, which RFC 10070, Section 4 allows for a grant.
     */
    public function testAJwtBearerGrantNamesTheTokenEndpointOfTheMetadata()
    {
        $endpoint = $this->createMetadataEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'Bearer']));

        $endpoint->requestToken(new JwtBearerGrant(new JWK(self::JWK), 'issuer', null, [], [], [], 'ES256'));

        $this->assertSame(self::METADATA['token_endpoint'], $this->requests[1]['url']);
        $this->assertSame(self::METADATA['token_endpoint'], self::decodePayload(self::parseForm($this->requests[1]['options']['body'])['assertion'])['aud']);
    }

    public function testAClientPresentingACertificateRequestsATokenAtTheMutualTlsAliasOfTheMetadata()
    {
        $clientAuthentication = $this->createMock(ClientAuthenticationInterface::class);
        $clientAuthentication->expects($this->once())
            ->method('authenticate')
            ->with('client-id', self::METADATA['mtls_endpoint_aliases']['token_endpoint'], $this->anything())
            ->willReturnArgument(2);
        $httpClient = $this->createHttpClient(new JsonMockResponse(self::METADATA), new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']));
        $endpoint = new TokenEndpoint($httpClient, new AuthorizationServerMetadata($httpClient, new ArrayAdapter(), self::ISSUER), 'client-id', $clientAuthentication, new DpopTokenType(new DpopProofFactory(new JWK(self::JWK), 'ES256')), self::CERTIFICATE);

        $endpoint->requestToken(new ClientCredentialsGrant());

        $this->assertSame(self::METADATA['mtls_endpoint_aliases']['token_endpoint'], $this->requests[1]['url']);
        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[1]['options']['local_cert']);
        $this->assertSame(self::METADATA['mtls_endpoint_aliases']['token_endpoint'], self::decodePayload($this->sentHeader(1, 'DPoP'))['htu']);
        $this->assertSame(self::METADATA['mtls_endpoint_aliases']['token_endpoint'], $endpoint->getUrl());
    }

    public function testReadsTheMetadataAgainForEachRequest()
    {
        $pool = new ArrayAdapter();
        $httpClient = $this->createHttpClient(
            new JsonMockResponse(self::METADATA),
            new JsonMockResponse(['access_token' => 'access-1']),
            new JsonMockResponse(['token_endpoint' => 'https://as.example.com/oauth2/v2/token'] + self::METADATA),
            new JsonMockResponse(['access_token' => 'access-2']),
        );
        $endpoint = new TokenEndpoint($httpClient, new AuthorizationServerMetadata($httpClient, $pool, self::ISSUER), 'client-id', new ClientSecretBasic('client-secret'));

        $endpoint->requestToken(new ClientCredentialsGrant());
        $pool->clear();
        $endpoint->requestToken(new ClientCredentialsGrant());

        $this->assertSame([self::METADATA_URL, self::METADATA['token_endpoint'], self::METADATA_URL, 'https://as.example.com/oauth2/v2/token'], array_column($this->requests, 'url'));
    }

    /**
     * TokenProvider then returns the token it keeps in the refresh window, as when the token endpoint cannot be reached.
     */
    #[DataProvider('provideMetadataTheClientCannotUse')]
    public function testMetadataTheClientCannotUseFailTheTokenRequest(MockResponse $response, string $message)
    {
        try {
            $this->createMetadataEndpointAnswering($response)->requestToken(new ClientCredentialsGrant());
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame(\sprintf('The token request could not be sent: "%s".', $message), $e->getMessage());
            $this->assertInstanceOf(AuthorizationServerMetadataException::class, $e->getPrevious());
            $this->assertSame($message, $e->getPrevious()->getMessage());
            $this->assertNull($e->getError());
            $this->assertNull($e->getResponse());
        }

        $this->assertSame([self::METADATA_URL], array_column($this->requests, 'url'));
    }

    public static function provideMetadataTheClientCannotUse(): iterable
    {
        yield 'metadata that cannot be read' => [new MockResponse('', ['http_code' => 503]), 'The authorization server metadata at "'.self::METADATA_URL.'" answered with the HTTP status code 503 instead of 200.'];
        yield 'metadata naming another issuer' => [new JsonMockResponse(['issuer' => 'https://evil.example.com'] + self::METADATA), 'The authorization server metadata at "'.self::METADATA_URL.'" names the issuer "https://evil.example.com" instead of "https://as.example.com", so it is not used (RFC 8414, Section 3.3).'];
        yield 'no token endpoint' => [new JsonMockResponse(['issuer' => self::ISSUER]), 'The authorization server "https://as.example.com" announces no "token_endpoint".'];
        yield 'a token endpoint over HTTP' => [new JsonMockResponse(['token_endpoint' => 'http://as.example.com/oauth2/token'] + self::METADATA), 'The "token_endpoint" the authorization server "https://as.example.com" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "http://as.example.com/oauth2/token".'];
    }

    public function testTheUrlOfATokenEndpointThatCannotBeReadFromTheMetadataIsAnError()
    {
        $endpoint = $this->createMetadataEndpointAnswering(new MockResponse('', ['http_code' => 503]));

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('answered with the HTTP status code 503 instead of 200.');

        $endpoint->getUrl();
    }

    public function testRequestSendsToTheTokenEndpointOfTheMetadata()
    {
        $endpoint = $this->createMetadataEndpoint(new MockResponse(''), new MockResponse(''));

        $endpoint->request(['token' => 'a-token']);
        $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par');

        $this->assertSame([self::METADATA_URL, self::METADATA['token_endpoint'], 'https://as.example.com/par'], array_column($this->requests, 'url'));
    }

    public function testRequestFailsWhenTheTokenEndpointCannotBeReadFromTheMetadata()
    {
        $endpoint = $this->createMetadataEndpointAnswering(new JsonMockResponse(['issuer' => self::ISSUER]));

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('The authorization server "https://as.example.com" announces no "token_endpoint".');

        $endpoint->request(['response_type' => 'code'], [], 'https://as.example.com/par');
    }

    public function testRequestsADeviceAuthorizationAtTheEndpointOfTheMetadata()
    {
        $clientAuthentication = $this->createMock(ClientAuthenticationInterface::class);
        $clientAuthentication->expects($this->exactly(2))
            ->method('authenticate')
            ->with('client-id', self::METADATA['token_endpoint'], $this->anything())
            ->willReturnArgument(2);
        $httpClient = $this->createHttpClient(new JsonMockResponse(self::METADATA), new JsonMockResponse(self::DEVICE_AUTHORIZATION), new JsonMockResponse(['access_token' => 'access-123']));
        $endpoint = new TokenEndpoint($httpClient, new AuthorizationServerMetadata($httpClient, new ArrayAdapter(), self::ISSUER), 'client-id', $clientAuthentication);

        [$token] = self::poll($endpoint, $endpoint->requestDeviceAuthorization(['read']));

        $this->assertSame('access-123', $token->getToken());
        $this->assertSame([self::METADATA_URL, self::METADATA['device_authorization_endpoint'], self::METADATA['token_endpoint']], array_column($this->requests, 'url'));
        $this->assertSame('client_id=client-id&scope=read', $this->requests[1]['options']['body']);
    }

    public function testAClientPresentingACertificateRequestsADeviceAuthorizationAtTheMutualTlsAliasOfTheMetadata()
    {
        $clientAuthentication = $this->createMock(ClientAuthenticationInterface::class);
        $clientAuthentication->expects($this->once())
            ->method('authenticate')
            ->with('client-id', self::METADATA['mtls_endpoint_aliases']['token_endpoint'], $this->anything())
            ->willReturnArgument(2);
        $httpClient = $this->createHttpClient(new JsonMockResponse(self::METADATA), new JsonMockResponse(self::DEVICE_AUTHORIZATION));
        $endpoint = new TokenEndpoint($httpClient, new AuthorizationServerMetadata($httpClient, new ArrayAdapter(), self::ISSUER), 'client-id', $clientAuthentication, null, self::CERTIFICATE);

        $endpoint->requestDeviceAuthorization();

        $this->assertSame(self::METADATA['mtls_endpoint_aliases']['device_authorization_endpoint'], $this->requests[1]['url']);
        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[1]['options']['local_cert']);
    }

    public function testTheUrlOfTheDeviceAuthorizationEndpointWinsOverTheMetadata()
    {
        $endpoint = $this->createMetadataEndpoint(new JsonMockResponse(self::DEVICE_AUTHORIZATION));

        $endpoint->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertSame([self::METADATA_URL, self::DEVICE_AUTHORIZATION_ENDPOINT], array_column($this->requests, 'url'));
    }

    #[DataProvider('provideMetadataWithoutUsableDeviceAuthorizationEndpoint')]
    public function testMetadataWithoutUsableDeviceAuthorizationEndpointFailTheRequest(array $document, string $message)
    {
        try {
            $this->createMetadataEndpointAnswering(new JsonMockResponse($document))->requestDeviceAuthorization(['read']);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame(\sprintf('The device authorization request could not be sent: "%s".', $message), $e->getMessage());
            $this->assertInstanceOf(AuthorizationServerMetadataException::class, $e->getPrevious());
        }

        $this->assertSame([self::METADATA_URL], array_column($this->requests, 'url'));
    }

    public static function provideMetadataWithoutUsableDeviceAuthorizationEndpoint(): iterable
    {
        yield 'no device authorization endpoint' => [['issuer' => self::ISSUER, 'token_endpoint' => self::METADATA['token_endpoint']], 'The authorization server "https://as.example.com" announces no "device_authorization_endpoint".'];
        yield 'a device authorization endpoint with a fragment' => [['device_authorization_endpoint' => 'https://as.example.com/oauth2/device#code'] + self::METADATA, 'The "device_authorization_endpoint" the authorization server "https://as.example.com" announces is not an absolute URL without fragment.'];
        yield 'no token endpoint, which the client authentication is told' => [['issuer' => self::ISSUER, 'device_authorization_endpoint' => self::METADATA['device_authorization_endpoint']], 'The authorization server "https://as.example.com" announces no "token_endpoint".'];
    }

    public function testRequestsADeviceAuthorization()
    {
        $clock = new MockClock('2026-12-25 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse([
            'device_code' => 'device-code-1',
            'user_code' => 'WDJB-MJHT',
            'verification_uri' => 'https://as.example.com/device',
            'verification_uri_complete' => 'https://as.example.com/device?user_code=WDJB-MJHT',
            'expires_in' => 1800,
            'interval' => 10,
            'message' => 'Enter the code.',
        ])), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretBasic('client-secret'), null, self::CERTIFICATE, $clock);

        $authorization = $endpoint->requestDeviceAuthorization(['read', 'write'], ['resource' => ['https://a.example.com/', 'urn:example:b'], 'audience' => 'https://api.example.com'], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertCount(1, $this->requests);
        $this->assertSame('POST', $this->requests[0]['method']);
        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $this->requests[0]['url']);
        $this->assertSame('client_id=client-id&scope=read+write&resource=https%3A%2F%2Fa.example.com%2F&resource=urn%3Aexample%3Ab&audience=https%3A%2F%2Fapi.example.com', $this->requests[0]['options']['body']);
        $this->assertSame('Basic '.base64_encode('client-id:client-secret'), $this->sentHeader(0, 'Authorization'));
        $this->assertSame('application/x-www-form-urlencoded', $this->sentHeader(0, 'Content-Type'));
        $this->assertSame('application/json', $this->sentHeader(0, 'Accept'));
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[0]['options']['local_cert']);
        $this->assertSame(self::CERTIFICATE['local_pk'], $this->requests[0]['options']['local_pk']);

        $this->assertSame('device-code-1', $authorization->getDeviceCode());
        $this->assertSame('WDJB-MJHT', $authorization->getUserCode());
        $this->assertSame('https://as.example.com/device', $authorization->getVerificationUri());
        $this->assertSame('https://as.example.com/device?user_code=WDJB-MJHT', $authorization->getVerificationUriComplete());
        $this->assertEquals(new \DateTimeImmutable('2026-12-25 10:30:00 UTC'), $authorization->getExpiresAt());
        $this->assertSame(10, $authorization->getInterval());
        $this->assertSame(['message' => 'Enter the code.'], $authorization->getExtraParameters());
    }

    public function testADeviceAuthorizationRequestNeedsNoScope()
    {
        $authorization = $this->createEndpoint(new JsonMockResponse(self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertSame('client_id=client-id', $this->requests[0]['options']['body']);
        $this->assertNull($authorization->getVerificationUriComplete());
        $this->assertSame([], $authorization->getExtraParameters());
    }

    #[DataProvider('provideClientAuthentications')]
    public function testEachClientAuthenticationAuthenticatesTheDeviceAuthorizationRequest(ClientAuthenticationInterface $clientAuthentication, \Closure $check)
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse(self::DEVICE_AUTHORIZATION)), self::TOKEN_ENDPOINT, 'client-id', $clientAuthentication, null, self::CERTIFICATE);

        $this->assertSame('device-code-1', $endpoint->requestDeviceAuthorization(['read'], [], self::DEVICE_AUTHORIZATION_ENDPOINT)->getDeviceCode());

        $body = self::parseForm($this->requests[0]['options']['body']);
        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $this->requests[0]['url']);
        $this->assertSame(['client-id', 'read'], [$body['client_id'], $body['scope']]);
        $this->assertSame(self::CERTIFICATE['local_cert'], $this->requests[0]['options']['local_cert']);
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $check($body, $this->sentHeader(0, 'Authorization'), $this->requests[0]['options']);
    }

    public function testTheDeviceAuthorizationRequestCarriesNoProofOfTheKey()
    {
        $this->createDpopEndpoint(new JsonMockResponse(self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertCount(1, $this->requests);
        $this->assertNull($this->sentHeader(0, 'DPoP'));
    }

    #[DataProvider('provideInsecureUrls')]
    public function testRefusesToRequestADeviceAuthorizationFromAnEndpointThatIsNotHttps(string $url)
    {
        try {
            $this->createEndpoint()->requestDeviceAuthorization([], [], $url);
            $this->fail('A device authorization endpoint over plain HTTP was accepted.');
        } catch (InvalidArgumentException $e) {
            $this->assertStringStartsWith(\sprintf('The OAuth endpoint "%s" must use HTTPS', $url), $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public function testADeviceAuthorizationRequestNeedsTheUrlOfTheEndpoint()
    {
        try {
            $this->createEndpoint()->requestDeviceAuthorization(['read']);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', LogicException::class));
        } catch (LogicException $e) {
            $this->assertSame('The URL of the device authorization endpoint must be given to a token endpoint built without the metadata of its authorization server.', $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    #[DataProvider('provideLoopbackUrls')]
    public function testTheDeviceAuthorizationEndpointAndTheVerificationUriCanUseHttpOnALoopbackHost(string $url)
    {
        $authorization = $this->createEndpoint(new JsonMockResponse(['verification_uri' => $url, 'verification_uri_complete' => $url.'?user_code=WDJB-MJHT'] + self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], $url);

        $this->assertSame($url, $this->requests[0]['url']);
        $this->assertSame([$url, $url.'?user_code=WDJB-MJHT'], [$authorization->getVerificationUri(), $authorization->getVerificationUriComplete()]);
    }

    #[DataProvider('provideDeviceAuthorizationParametersSetElsewhere')]
    public function testADeviceAuthorizationRequestRefusesAParameterSetElsewhere(string $name)
    {
        try {
            $this->createEndpoint()->requestDeviceAuthorization([], [$name => 'value'], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidArgumentException::class));
        } catch (InvalidArgumentException $e) {
            $this->assertSame(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name), $e->getMessage());
        }

        $this->assertSame([], $this->requests);
    }

    public static function provideDeviceAuthorizationParametersSetElsewhere(): iterable
    {
        foreach (['client_id', 'scope', 'client_secret', 'client_assertion', 'client_assertion_type'] as $name) {
            yield $name => [$name];
        }
    }

    public function testADeviceAuthorizationRequestRefusesAScopeTheRfcDoesNotAllow()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 scope "read write" is invalid');

        $this->createEndpoint()->requestDeviceAuthorization(['read write'], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
    }

    public function testTheVerificationUrlOfGoogleStandsForAMissingVerificationUri()
    {
        $response = ['verification_url' => 'https://www.google.com/device'] + array_diff_key(self::DEVICE_AUTHORIZATION, ['verification_uri' => true]);

        $authorization = $this->createEndpoint(new JsonMockResponse($response))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertSame('https://www.google.com/device', $authorization->getVerificationUri());
        $this->assertSame([], $authorization->getExtraParameters());
    }

    public function testTheVerificationUriWinsOverTheVerificationUrl()
    {
        $authorization = $this->createEndpoint(new JsonMockResponse(['verification_url' => 'https://elsewhere.example.com/device'] + self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);

        $this->assertSame('https://as.example.com/device', $authorization->getVerificationUri());
    }

    public function testTheClientWaitsFiveSecondsBetweenTwoPollsWhenTheResponseNamesNoInterval()
    {
        $this->assertSame(5, $this->createEndpoint(new JsonMockResponse(self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT)->getInterval());
    }

    public function testAnIntervalCanBeAStringOfDigits()
    {
        $this->assertSame(7, $this->createEndpoint(new JsonMockResponse(['interval' => '7'] + self::DEVICE_AUTHORIZATION))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT)->getInterval());
    }

    #[DataProvider('provideDeviceAuthorizationLifetimes')]
    public function testTheDeviceAuthorizationExpirationIsCountedFromTheClockBeforeTheRequest(int|string $expiresIn, string $expiresAt)
    {
        $clock = new MockClock('2026-12-25 10:00:00 UTC');
        $httpClient = new MockHttpClient(static function () use ($clock, $expiresIn): MockResponse {
            $clock->sleep(30);

            return new JsonMockResponse(['expires_in' => $expiresIn] + self::DEVICE_AUTHORIZATION);
        });
        $endpoint = new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], $clock);

        $this->assertEquals(new \DateTimeImmutable($expiresAt), $endpoint->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT)->getExpiresAt());
    }

    public static function provideDeviceAuthorizationLifetimes(): iterable
    {
        yield 'an integer' => [900, '2026-12-25 10:15:00 UTC'];
        yield 'a string of digits' => ['1799', '2026-12-25 10:29:59 UTC'];
        yield 'zero' => [0, '2026-12-25 10:00:00 UTC'];
    }

    #[DataProvider('provideMalformedDeviceAuthorizations')]
    public function testADeviceAuthorizationResponseHoldingNoUsableCodeIsRefused(MockResponse $response, string $message)
    {
        try {
            $this->createEndpoint($response)->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertSame(\sprintf($message, self::DEVICE_AUTHORIZATION_ENDPOINT), $e->getMessage());
            $this->assertSame(200, $e->getResponse()?->getStatusCode());
        }
    }

    public static function provideMalformedDeviceAuthorizations(): iterable
    {
        $without = static fn (string $member): JsonMockResponse => new JsonMockResponse(array_diff_key(self::DEVICE_AUTHORIZATION, [$member => true]));
        $with = static fn (string $member, mixed $value): JsonMockResponse => new JsonMockResponse([$member => $value] + self::DEVICE_AUTHORIZATION);
        $withUrl = static fn (mixed $value): JsonMockResponse => new JsonMockResponse(['verification_url' => $value] + array_diff_key(self::DEVICE_AUTHORIZATION, ['verification_uri' => true]));

        yield 'no JSON' => [new MockResponse('device_code=device-code-1'), 'The device authorization endpoint "%s" did not answer a JSON object.'];
        yield 'an empty body' => [new MockResponse(''), 'The device authorization endpoint "%s" did not answer a JSON object.'];
        yield 'a JSON list' => [new JsonMockResponse(['device-code-1']), 'The device authorization endpoint "%s" answered without a "device_code".'];

        foreach (['device_code', 'user_code'] as $member) {
            yield 'no '.$member => [$without($member), 'The device authorization endpoint "%s" answered without a "'.$member.'".'];
            yield 'an empty '.$member => [$with($member, ''), 'The device authorization endpoint "%s" answered without a "'.$member.'".'];
            yield 'a '.$member.' that is no string' => [$with($member, 123), 'The device authorization endpoint "%s" answered without a "'.$member.'".'];
        }

        yield 'no verification_uri' => [$without('verification_uri'), 'The device authorization endpoint "%s" answered without a "verification_uri".'];
        yield 'an empty verification_uri' => [$with('verification_uri', ''), 'The device authorization endpoint "%s" answered without a "verification_uri".'];
        yield 'a verification_uri that is no string' => [$with('verification_uri', ['https://as.example.com/device']), 'The device authorization endpoint "%s" answered without a "verification_uri".'];
        yield 'a verification_uri that is no string, beside a verification_url' => [new JsonMockResponse(['verification_uri' => 123, 'verification_url' => 'https://as.example.com/device'] + self::DEVICE_AUTHORIZATION), 'The device authorization endpoint "%s" answered without a "verification_uri".'];
        yield 'an empty verification_url' => [$withUrl(''), 'The device authorization endpoint "%s" answered without a "verification_uri".'];
        yield 'a verification_uri over HTTP' => [$with('verification_uri', 'http://as.example.com/device'), 'The device authorization endpoint "%s" answered a "verification_uri" that is neither HTTPS nor on a loopback host.'];
        yield 'a verification_uri on a host starting like localhost' => [$with('verification_uri', 'http://localhost.example.com/device'), 'The device authorization endpoint "%s" answered a "verification_uri" that is neither HTTPS nor on a loopback host.'];
        yield 'a verification_uri that is no URL' => [$with('verification_uri', 'as.example.com/device'), 'The device authorization endpoint "%s" answered a "verification_uri" that is neither HTTPS nor on a loopback host.'];
        yield 'a verification_url over HTTP' => [$withUrl('http://www.google.com/device'), 'The device authorization endpoint "%s" answered a "verification_url" that is neither HTTPS nor on a loopback host.'];
        yield 'an empty verification_uri_complete' => [$with('verification_uri_complete', ''), 'The device authorization endpoint "%s" answered a "verification_uri_complete" that is not a non-empty string.'];
        yield 'a verification_uri_complete that is no string' => [$with('verification_uri_complete', true), 'The device authorization endpoint "%s" answered a "verification_uri_complete" that is not a non-empty string.'];
        yield 'a verification_uri_complete over HTTP' => [$with('verification_uri_complete', 'http://as.example.com/device?user_code=WDJB-MJHT'), 'The device authorization endpoint "%s" answered a "verification_uri_complete" that is neither HTTPS nor on a loopback host.'];

        yield 'no expires_in' => [$without('expires_in'), 'The device authorization endpoint "%s" answered without an "expires_in".'];
        foreach (['negative' => -1, 'a fraction' => 1800.5, 'a decimal string' => '1800.0', 'letters' => 'soon', 'an empty string' => '', 'a boolean' => true, 'more seconds than an interval holds' => '99999999999999999999'] as $name => $expiresIn) {
            yield 'an expires_in that is '.$name => [$with('expires_in', $expiresIn), 'The device authorization endpoint "%s" answered an "expires_in" that is not a number of seconds.'];
        }

        foreach (['zero' => 0, 'zero as a string' => '0', 'negative' => -5, 'a fraction' => 2.5, 'letters' => 'soon', 'a boolean' => true] as $name => $interval) {
            yield 'an interval that is '.$name => [$with('interval', $interval), 'The device authorization endpoint "%s" answered an "interval" that is not a positive number of seconds.'];
        }
    }

    #[DataProvider('provideDeviceAuthorizationErrors')]
    public function testAnErrorOfTheDeviceAuthorizationEndpointIsReportedWithItsCode(string $error, int $statusCode)
    {
        $endpoint = $this->createEndpoint(new JsonMockResponse(['error' => $error, 'error_description' => 'Something went wrong.'], ['http_code' => $statusCode]));

        try {
            $endpoint->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame($error, $e->getError());
            $this->assertSame('Something went wrong.', $e->getErrorDescription());
            $this->assertSame(\sprintf('The device authorization endpoint "%s" refused the request with the "%s" error: "Something went wrong.".', self::DEVICE_AUTHORIZATION_ENDPOINT, $error), $e->getMessage());
            $this->assertSame($statusCode, $e->getResponse()?->getStatusCode());
        }
    }

    public static function provideDeviceAuthorizationErrors(): iterable
    {
        yield 'invalid_request' => ['invalid_request', 400];
        yield 'invalid_client' => ['invalid_client', 401];
        yield 'unauthorized_client' => ['unauthorized_client', 400];
        yield 'invalid_scope' => ['invalid_scope', 400];
        yield 'an error answered with a 200' => ['invalid_client', 200];
    }

    public function testAnErrorOfTheDeviceAuthorizationEndpointNeedsNoDescription()
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['error' => 'invalid_client'], ['http_code' => 401]))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertNull($e->getErrorDescription());
            $this->assertSame(\sprintf('The device authorization endpoint "%s" refused the request with the "invalid_client" error.', self::DEVICE_AUTHORIZATION_ENDPOINT), $e->getMessage());
        }
    }

    #[DataProvider('provideDeviceAuthorizationFailuresWithoutError')]
    public function testADeviceAuthorizationFailureNamingNoErrorIsReportedWithoutCode(MockResponse $response)
    {
        try {
            $this->createEndpoint($response)->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertNull($e->getError());
            $this->assertSame(\sprintf('The device authorization endpoint "%s" answered with the HTTP status code %d and no OAuth 2.0 error.', self::DEVICE_AUTHORIZATION_ENDPOINT, $response->getInfo('http_code')), $e->getMessage());
            $this->assertSame($response->getInfo('http_code'), $e->getResponse()?->getStatusCode());
        }

        $this->assertCount(1, $this->requests);
    }

    public static function provideDeviceAuthorizationFailuresWithoutError(): iterable
    {
        yield 'an error page' => [new MockResponse('<html>Internal Server Error</html>', ['http_code' => 500])];
        yield 'an error that is no string' => [new JsonMockResponse(['error' => 42], ['http_code' => 400])];
        yield 'codes answered with an error status' => [new JsonMockResponse(self::DEVICE_AUTHORIZATION, ['http_code' => 400])];
        yield 'a redirection, which is not followed' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://elsewhere.example.com/device_authorization']])];
    }

    public function testADeviceAuthorizationEndpointThatCannotBeReachedIsReportedWithoutCode()
    {
        try {
            $this->createEndpoint(new MockResponse('', ['error' => 'Could not resolve host']))->requestDeviceAuthorization([], [], self::DEVICE_AUTHORIZATION_ENDPOINT);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertNull($e->getError());
            $this->assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
            $this->assertStringStartsWith(\sprintf('The device authorization request to "%s" failed: "Could not resolve host', self::DEVICE_AUTHORIZATION_ENDPOINT), $e->getMessage());
            $this->assertNotNull($e->getResponse());
        }
    }

    public function testPollsTheTokenEndpointWithTheDeviceCodeUntilTheUserAnswers()
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(
            new JsonMockResponse(self::DEVICE_AUTHORIZATION),
            new JsonMockResponse(['error' => 'authorization_pending'], ['http_code' => 400]),
            new JsonMockResponse(['error' => 'slow_down'], ['http_code' => 400]),
            new JsonMockResponse(['error' => 'authorization_pending'], ['http_code' => 400]),
            new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP', 'expires_in' => 3600, 'scope' => 'read offline_access', 'refresh_token' => 'refresh-456']),
        ), self::TOKEN_ENDPOINT, 'client-id', new NoClientAuthentication(), new DpopTokenType(new DpopProofFactory(new JWK(self::JWK), 'ES256')));

        [$token, $waits] = self::poll($endpoint, $endpoint->requestDeviceAuthorization(['read', 'offline_access'], [], self::DEVICE_AUTHORIZATION_ENDPOINT));

        $this->assertSame([['authorization_pending', 400, 5], ['slow_down', 400, 10], ['authorization_pending', 400, 10]], $waits);
        $this->assertSame('access-123', $token->getToken());
        $this->assertSame('DPoP', $token->getTokenType());
        $this->assertSame('refresh-456', $token->getRefreshToken());
        $this->assertSame(['read', 'offline_access'], $token->getScopes());

        $this->assertCount(5, $this->requests);
        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $this->requests[0]['url']);
        $this->assertNull($this->sentHeader(0, 'DPoP'));
        foreach ([1, 2, 3, 4] as $poll) {
            $this->assertSame(self::TOKEN_ENDPOINT, $this->requests[$poll]['url']);
            $this->assertSame('grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=client-id&device_code=device-code-1', $this->requests[$poll]['options']['body']);
            $proof = self::decodePayload($this->sentHeader($poll, 'DPoP'));
            $this->assertSame(['POST', self::TOKEN_ENDPOINT], [$proof['htm'], $proof['htu']]);
        }
    }

    #[DataProvider('provideErrorsEndingThePolling')]
    public function testTheErrorThatEndsThePollingIsReadFromTheException(string $error, int $statusCode)
    {
        try {
            $this->createEndpoint(new JsonMockResponse(['error' => $error], ['http_code' => $statusCode]))->requestToken(new DeviceCodeGrant('device-code-1'));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame($error, $e->getError());
            $this->assertSame(\sprintf('The token endpoint "%s" refused the request with the "%s" error.', self::TOKEN_ENDPOINT, $error), $e->getMessage());
        }
    }

    public static function provideErrorsEndingThePolling(): iterable
    {
        yield 'access_denied' => ['access_denied', 400];
        yield 'expired_token' => ['expired_token', 400];
        yield 'access_denied as Google answers it' => ['access_denied', 403];
        yield 'authorization_declined, the access_denied of Microsoft' => ['authorization_declined', 400];
    }

    /**
     * The requests and responses of https://developers.google.com/identity/protocols/oauth2/limited-input-device, with the client secret sent to both endpoints, as RFC 8628, Section 3.1 has a confidential client authenticate.
     */
    public function testTheGoogleDeviceFlow()
    {
        $clock = new MockClock('2026-12-25 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(
            new JsonMockResponse([
                'device_code' => '4/4-GMMhmHCXhWEzkobqIHGG_EnNYYsAkukHspeYUk9E8',
                'user_code' => 'GQVQ-JKEC',
                'verification_url' => 'https://www.google.com/device',
                'expires_in' => 1800,
                'interval' => 5,
            ]),
            new JsonMockResponse(['error' => 'authorization_pending', 'error_description' => 'Precondition Required'], ['http_code' => 428]),
            new JsonMockResponse(['error' => 'slow_down', 'error_description' => 'Forbidden'], ['http_code' => 403]),
            new JsonMockResponse([
                'access_token' => '1/fFAGRNJru1FTz70BzhT3Zg',
                'expires_in' => 3920,
                'scope' => 'openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email',
                'token_type' => 'Bearer',
                'refresh_token' => '1/xEoDL4iW3cxlI7yDbSRFYNG01kVKM2C-259HOF2aQbI',
            ]),
        ), 'https://oauth2.googleapis.com/token', 'client-id.apps.googleusercontent.com', new ClientSecretPost('client-secret'), null, [], $clock);

        $authorization = $endpoint->requestDeviceAuthorization(['email', 'profile'], [], 'https://oauth2.googleapis.com/device/code');

        $this->assertSame('https://oauth2.googleapis.com/device/code', $this->requests[0]['url']);
        $this->assertSame(['client_id' => 'client-id.apps.googleusercontent.com', 'scope' => 'email profile', 'client_secret' => 'client-secret'], self::parseForm($this->requests[0]['options']['body']));
        $this->assertSame(['4/4-GMMhmHCXhWEzkobqIHGG_EnNYYsAkukHspeYUk9E8', 'GQVQ-JKEC', 'https://www.google.com/device', 5], [$authorization->getDeviceCode(), $authorization->getUserCode(), $authorization->getVerificationUri(), $authorization->getInterval()]);
        $this->assertEquals(new \DateTimeImmutable('2026-12-25 10:30:00 UTC'), $authorization->getExpiresAt());

        [$token, $waits] = self::poll($endpoint, $authorization);

        $this->assertSame([['authorization_pending', 428, 5], ['slow_down', 403, 10]], $waits);
        foreach ([1, 2, 3] as $poll) {
            $this->assertSame('https://oauth2.googleapis.com/token', $this->requests[$poll]['url']);
            $this->assertSame([
                'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
                'client_id' => 'client-id.apps.googleusercontent.com',
                'device_code' => '4/4-GMMhmHCXhWEzkobqIHGG_EnNYYsAkukHspeYUk9E8',
                'client_secret' => 'client-secret',
            ], self::parseForm($this->requests[$poll]['options']['body']));
        }
        $this->assertSame('1/fFAGRNJru1FTz70BzhT3Zg', $token->getToken());
        $this->assertSame('1/xEoDL4iW3cxlI7yDbSRFYNG01kVKM2C-259HOF2aQbI', $token->getRefreshToken());
        $this->assertEquals(new \DateTimeImmutable('2026-12-25 11:05:20 UTC'), $token->getExpiresAt());
    }

    /**
     * The requests and the token response of https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code, for a public client.
     * The page lists the members of the device authorization response without showing one, so this one is built from that list.
     */
    public function testTheMicrosoftDeviceFlow()
    {
        $message = 'To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code FJ9MXSBZL to authenticate.';
        $endpoint = new TokenEndpoint($this->createHttpClient(
            new JsonMockResponse([
                'user_code' => 'FJ9MXSBZL',
                'device_code' => 'GMMhmHCXhWEzkobqIHGG_EnNYYsAkukHspeYUk9E8',
                'verification_uri' => 'https://microsoft.com/devicelogin',
                'expires_in' => 900,
                'interval' => 5,
                'message' => $message,
            ]),
            new JsonMockResponse(['error' => 'authorization_pending'], ['http_code' => 400]),
            new JsonMockResponse([
                'token_type' => 'Bearer',
                'scope' => 'User.Read profile openid email',
                'expires_in' => 3599,
                'access_token' => 'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6Ik5HVEZ2ZEstZnl0aEV1Q...',
                'refresh_token' => 'AwABAAAAvPM1KaPlrEqdFSBzjqfTGAMxZGUTdM0t4B4...',
                'id_token' => 'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJhdWQiOiIyZDRkMTFhMi1mODE0LTQ2YTctOD...',
            ]),
        ), 'https://login.microsoftonline.com/organizations/oauth2/v2.0/token', '00001111-aaaa-2222-bbbb-3333cccc4444', new NoClientAuthentication());

        $authorization = $endpoint->requestDeviceAuthorization(['user.read', 'openid', 'profile'], [], 'https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode');

        $this->assertSame('https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode', $this->requests[0]['url']);
        $this->assertSame('client_id=00001111-aaaa-2222-bbbb-3333cccc4444&scope=user.read+openid+profile', $this->requests[0]['options']['body']);
        $this->assertNull($this->sentHeader(0, 'Authorization'));
        $this->assertSame(['message' => $message], $authorization->getExtraParameters());
        $this->assertSame('https://microsoft.com/devicelogin', $authorization->getVerificationUri());

        [$token, $waits] = self::poll($endpoint, $authorization);

        $this->assertSame([['authorization_pending', 400, 5]], $waits);
        foreach ([1, 2] as $poll) {
            $this->assertSame('https://login.microsoftonline.com/organizations/oauth2/v2.0/token', $this->requests[$poll]['url']);
            $this->assertSame('grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=00001111-aaaa-2222-bbbb-3333cccc4444&device_code=GMMhmHCXhWEzkobqIHGG_EnNYYsAkukHspeYUk9E8', $this->requests[$poll]['options']['body']);
            $this->assertNull($this->sentHeader($poll, 'Authorization'));
        }
        $this->assertSame('AwABAAAAvPM1KaPlrEqdFSBzjqfTGAMxZGUTdM0t4B4...', $token->getRefreshToken());
        $this->assertSame(['User.Read', 'profile', 'openid', 'email'], $token->getScopes());
        $this->assertSame(['id_token' => 'eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJhdWQiOiIyZDRkMTFhMi1mODE0LTQ2YTctOD...'], $token->getExtraParameters());
    }

    public function testSendsEveryParameterOfATokenExchange()
    {
        $grant = new TokenExchangeGrant(
            new TokenSource('subject-1'),
            TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
            ['read', 'write'],
            ['backend', 'urn:example:cooperation-context'],
            ['https://a.example.com/', 'urn:example:b'],
            TokenExchangeGrant::TOKEN_TYPE_JWT,
            new TokenSource('actor-1'),
            TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN,
            ['tenant' => 'acme'],
        );

        $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-123', 'issued_token_type' => TokenExchangeGrant::TOKEN_TYPE_JWT, 'token_type' => 'Bearer']))->requestToken($grant);

        $this->assertSame('grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-id'
            .'&subject_token=subject-1&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token'
            .'&actor_token=actor-1&actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aid_token'
            .'&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt&scope=read+write'
            .'&audience=backend&audience=urn%3Aexample%3Acooperation-context'
            .'&resource=https%3A%2F%2Fa.example.com%2F&resource=urn%3Aexample%3Ab&tenant=acme', $this->requests[0]['options']['body']);
        $this->assertSame('Basic '.base64_encode('client-id:client-secret'), $this->sentHeader(0, 'Authorization'));
    }

    public function testATokenExchangeReadsEachSourceOnceForEachRequest()
    {
        $subject = new TokenSource('subject-1');
        $actor = new TokenSource('actor-1');
        $grant = new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, $actor, TokenExchangeGrant::TOKEN_TYPE_JWT);
        $endpoint = $this->createEndpoint(new JsonMockResponse(['access_token' => 'access-1']), new JsonMockResponse(['access_token' => 'access-2']));

        $endpoint->requestToken($grant);
        $this->assertSame([1, 1], [$subject->reads, $actor->reads]);

        $subject->token = 'subject-2';
        $actor->token = 'actor-2';
        $endpoint->requestToken($grant);

        $this->assertSame([2, 2], [$subject->reads, $actor->reads]);
        $bodies = [self::parseForm($this->requests[0]['options']['body']), self::parseForm($this->requests[1]['options']['body'])];
        $this->assertSame([['subject-1', 'actor-1'], ['subject-2', 'actor-2']], [[$bodies[0]['subject_token'], $bodies[0]['actor_token']], [$bodies[1]['subject_token'], $bodies[1]['actor_token']]]);
    }

    public function testATokenExchangeSentAgainForANonceReadsTheSourcesAgain()
    {
        $subject = new TokenSource('subject-1');
        $actor = new TokenSource('actor-1');
        $endpoint = $this->createDpopEndpoint(
            new JsonMockResponse(['error' => 'use_dpop_nonce'], ['http_code' => 400, 'response_headers' => ['DPoP-Nonce' => 'nonce-1']]),
            new JsonMockResponse(['access_token' => 'access-123', 'token_type' => 'DPoP']),
        );

        $endpoint->requestToken(new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, $actor, TokenExchangeGrant::TOKEN_TYPE_JWT));

        $this->assertCount(2, $this->requests);
        $this->assertSame([2, 2], [$subject->reads, $actor->reads]);
    }

    /**
     * The responses of RFC 8693, Appendix A.2.4, and of Keycloak to a request for an ID token, which name no access token type.
     */
    #[DataProvider('provideExchangesForATokenThatIsNoAccessToken')]
    public function testAnExchangeForATokenThatIsNoAccessTokenIsRefused(array $tokenResponse, bool $dpop, string $message)
    {
        $response = new JsonMockResponse($tokenResponse);
        $endpoint = $dpop ? $this->createDpopEndpoint($response) : $this->createEndpoint($response);

        try {
            $endpoint->requestToken(new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, [], [], [], $tokenResponse['issued_token_type']));
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
            $this->assertSame(200, $e->getResponse()?->getStatusCode());
        }

        $this->assertCount(1, $this->requests);
    }

    public static function provideExchangesForATokenThatIsNoAccessToken(): iterable
    {
        $responses = [
            'a JWT, RFC 8693' => [
                'access_token' => 'eyJhbGciOiJFUzI1NiIsImtpZCI6IjcyIn0.eyJhdWQiOiJ1cm46ZXhhbXBsZTpjb29wZXJhdGlvbi1jb250ZXh0IiwiaXNzIjoiaHR0cHM6Ly9hcy5leGFtcGxlLmNvbSIsImV4cCI6MTQ0MTkxMzYxMCwic2NvcGUiOiJzdGF0dXMgZmVlZCIsInN1YiI6InVzZXJAZXhhbXBsZS5uZXQiLCJhY3QiOnsic3ViIjoiYWRtaW5AZXhhbXBsZS5uZXQifX0.3paKl9UySKYB5ng6_cUtQ2qlO8Rc_y7Mea7IwEXTcYbNdwG9-G1EKCFe5fW3H0hwX-MSZ49Wpcb1SiAZaOQBtw',
                'issued_token_type' => 'urn:ietf:params:oauth:token-type:jwt',
                'token_type' => 'N_A',
                'expires_in' => 3600,
            ],
            'an ID token, Keycloak' => [
                'access_token' => 'eyJhbGciOiJSUzI1NiIsIn...',
                'expires_in' => 300,
                'token_type' => 'N_A',
                'issued_token_type' => 'urn:ietf:params:oauth:token-type:id_token',
                'session_state' => '287f3c57-32b8-4c0f-8b00-8c7db231d701',
                'scope' => 'default-scope1',
                'refresh_expires_in' => 0,
                'not-before-policy' => 0,
            ],
        ];

        foreach ($responses as $name => $tokenResponse) {
            yield $name.', bearer' => [$tokenResponse, false, 'issued an access token of the "N_A" type, which this client cannot use'];
            yield $name.', DPoP' => [$tokenResponse, true, 'with a "token_type" of "N_A", so it did not bind the access token to the key of this client'];
        }
    }

    /**
     * The request and the response of RFC 8693, Section 2.3, a resource server trading the access token it received for one meant for a backend.
     */
    public function testTheTokenExchangeOfRfc8693()
    {
        $clock = new MockClock('2026-12-25 10:00:00 UTC');
        $accessToken = 'eyJhbGciOiJFUzI1NiIsImtpZCI6IjllciJ9.eyJhdWQiOiJodHRwczovL2JhY2tlbmQuZXhhbXBsZS5jb20iLCJpc3MiOiJodHRwczovL2FzLmV4YW1wbGUuY29tIiwiZXhwIjoxNDQxOTE3NTkzLCJpYXQiOjE0NDE5MTc1MzMsInN1YiI6ImJkY0BleGFtcGxlLmNvbSIsInNjb3BlIjoiYXBpIn0.40y3ZgQedw6rxf59WlwHDD9jryFOr0_Wh3CGozQBihNBhnXEQgU85AI9x3KmsPottVMLPIWvmDCMy5-kdXjwhw';
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse([
            'access_token' => $accessToken,
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'token_type' => 'Bearer',
            'expires_in' => 60,
        ])), 'https://as.example.com/as/token.oauth2', 'rs08', new ClientSecretBasic('long-secure-random-secret'), null, [], $clock);

        $token = $endpoint->requestToken(new TokenExchangeGrant(new TokenSource('accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, [], [], ['https://backend.example.com/api']));

        $this->assertSame('https://as.example.com/as/token.oauth2', $this->requests[0]['url']);
        $this->assertSame('Basic cnMwODpsb25nLXNlY3VyZS1yYW5kb20tc2VjcmV0', $this->sentHeader(0, 'Authorization'));
        $this->assertSame([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'client_id' => 'rs08',
            'subject_token' => 'accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC',
            'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'resource' => 'https://backend.example.com/api',
        ], self::parseForm($this->requests[0]['options']['body']));
        $this->assertSame($accessToken, $token->getToken());
        $this->assertSame('Bearer', $token->getTokenType());
        $this->assertEquals(new \DateTimeImmutable('2026-12-25 10:01:00 UTC'), $token->getExpiresAt());
        $this->assertSame(['issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token'], $token->getExtraParameters());
    }

    /**
     * The request and the response of https://docs.cloud.google.com/iam/docs/workforce-obtaining-short-lived-credentials, with the audience of a workload identity pool from https://docs.cloud.google.com/iam/docs/reference/sts/rest/v1/TopLevel/token.
     * The Security Token Service authenticates no client, and refuses an Authorization header; the "client_id" TokenEndpoint always sends is not in Google's request.
     */
    public function testTheExchangeOfGoogleSecurityTokenService()
    {
        $clock = new MockClock('2026-12-25 10:00:00 UTC');
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse([
            'access_token' => 'ya29.dr.AaT61Tc6Ntv1ktbGkaQ9U_MQfiQw...',
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'token_type' => 'Bearer',
            'expires_in' => 3600,
        ])), 'https://sts.googleapis.com/v1/token', 'client-id', new NoClientAuthentication(), null, [], $clock);
        $grant = new TokenExchangeGrant(
            new TokenSource('eyJhbGciOiJSUzI1NiIsImtpZCI6Imt1YmVybmV0ZXMifQ.service-account-token'),
            TokenExchangeGrant::TOKEN_TYPE_JWT,
            ['https://www.googleapis.com/auth/cloud-platform'],
            ['//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/my-pool/providers/my-provider'],
            [],
            TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
        );

        $token = $endpoint->requestToken($grant);

        $this->assertSame('https://sts.googleapis.com/v1/token', $this->requests[0]['url']);
        $this->assertNull($this->sentHeader(0, 'Authorization'));
        $this->assertSame([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'client_id' => 'client-id',
            'subject_token' => 'eyJhbGciOiJSUzI1NiIsImtpZCI6Imt1YmVybmV0ZXMifQ.service-account-token',
            'subject_token_type' => 'urn:ietf:params:oauth:token-type:jwt',
            'requested_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'scope' => 'https://www.googleapis.com/auth/cloud-platform',
            'audience' => '//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/my-pool/providers/my-provider',
        ], self::parseForm($this->requests[0]['options']['body']));
        $this->assertSame('ya29.dr.AaT61Tc6Ntv1ktbGkaQ9U_MQfiQw...', $token->getToken());
        $this->assertSame(['https://www.googleapis.com/auth/cloud-platform'], $token->getScopes());
        $this->assertEquals(new \DateTimeImmutable('2026-12-25 11:00:00 UTC'), $token->getExpiresAt());
        $this->assertSame(['issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token'], $token->getExtraParameters());
    }

    /**
     * The request and the response of the standard token exchange of https://www.keycloak.org/securing-apps/token-exchange, with the two audiences the page shows how to send.
     */
    public function testTheStandardTokenExchangeOfKeycloak()
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse([
            'access_token' => 'eyJhbGciOiJSUzI1NiIsIn...',
            'expires_in' => 300,
            'token_type' => 'Bearer',
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'session_state' => '287f3c57-32b8-4c0f-8b00-8c7db231d701',
            'scope' => 'default-scope1',
            'refresh_expires_in' => 0,
            'not-before-policy' => 0,
        ])), 'https://keycloak.example.com/realms/test/protocol/openid-connect/token', 'requester-client', new ClientSecretBasic('password'));
        $grant = new TokenExchangeGrant(new TokenSource('subject-token'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, [], ['target-client1', 'target-client2'], [], TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN);

        $token = $endpoint->requestToken($grant);

        $this->assertSame('Basic cmVxdWVzdGVyLWNsaWVudDpwYXNzd29yZA==', $this->sentHeader(0, 'Authorization'));
        $this->assertSame('grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=requester-client&subject_token=subject-token'
            .'&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token'
            .'&audience=target-client1&audience=target-client2', $this->requests[0]['options']['body']);
        $this->assertSame('eyJhbGciOiJSUzI1NiIsIn...', $token->getToken());
        $this->assertSame(['default-scope1'], $token->getScopes());
        $this->assertNull($token->getRefreshToken());
        $this->assertSame([
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'session_state' => '287f3c57-32b8-4c0f-8b00-8c7db231d701',
            'refresh_expires_in' => 0,
            'not-before-policy' => 0,
        ], $token->getExtraParameters());
    }

    /**
     * The request of the delegation of https://www.keycloak.org/securing-apps/token-exchange, a preview feature; the page shows no response, so this one is the standard one, without refresh token as the page says.
     */
    public function testTheDelegationOfKeycloak()
    {
        $endpoint = new TokenEndpoint($this->createHttpClient(new JsonMockResponse([
            'access_token' => 'eyJhbGciOiJSUzI1NiIsIn...',
            'expires_in' => 300,
            'token_type' => 'Bearer',
            'issued_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'scope' => 'default-scope1',
        ])), 'https://keycloak.example.com/realms/myrealm/protocol/openid-connect/token', 'actor-app', new ClientSecretPost('XXXXX'));
        $grant = new TokenExchangeGrant(new TokenSource('eyJhbGci[...redacted...]'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, [], [], [], null, new TokenSource('eyJhbGci[...actor...]'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN);

        $token = $endpoint->requestToken($grant);

        $this->assertSame([
            'grant_type' => 'urn:ietf:params:oauth:grant-type:token-exchange',
            'client_id' => 'actor-app',
            'subject_token' => 'eyJhbGci[...redacted...]',
            'subject_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'actor_token' => 'eyJhbGci[...actor...]',
            'actor_token_type' => 'urn:ietf:params:oauth:token-type:access_token',
            'client_secret' => 'XXXXX',
        ], self::parseForm($this->requests[0]['options']['body']));
        $this->assertNull($this->sentHeader(0, 'Authorization'));
        $this->assertSame('eyJhbGciOiJSUzI1NiIsIn...', $token->getToken());
        $this->assertNull($token->getRefreshToken());
    }

    public static function provideGrants(): iterable
    {
        yield 'client_credentials' => [new ClientCredentialsGrant()];
        yield 'jwt-bearer' => [new JwtBearerGrant(new JWK(self::JWK), 'issuer', null, [], [], [], 'ES256')];
        yield 'refresh_token' => [new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'))];
        yield 'device_code' => [new DeviceCodeGrant('device-code-1')];
        yield 'token-exchange' => [new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('actor-1'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN)];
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

    private function createMetadataEndpoint(MockResponse ...$responses): TokenEndpoint
    {
        return $this->createMetadataEndpointAnswering(new JsonMockResponse(self::METADATA), ...$responses);
    }

    /**
     * Builds a token endpoint on metadata the first response answers, the others answering the requests that follow.
     */
    private function createMetadataEndpointAnswering(MockResponse $metadata, MockResponse ...$responses): TokenEndpoint
    {
        $httpClient = $this->createHttpClient($metadata, ...$responses);

        return new TokenEndpoint($httpClient, new AuthorizationServerMetadata($httpClient, new ArrayAdapter(), self::ISSUER), 'client-id', new ClientSecretBasic('client-secret'));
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

    /**
     * Polls the token endpoint as RFC 8628, Section 3.5 has a client do, but without waiting.
     *
     * @return array{AccessToken, list<array{?string, ?int, int}>} The token, and the error, the status code and the interval to wait after each refused poll
     */
    private static function poll(TokenEndpoint $endpoint, DeviceAuthorization $authorization): array
    {
        $interval = $authorization->getInterval();
        $waits = [];

        while (true) {
            try {
                return [$endpoint->requestToken(new DeviceCodeGrant($authorization->getDeviceCode())), $waits];
            } catch (TokenRequestException $e) {
                $interval += match ($e->getError()) {
                    'authorization_pending' => 0,
                    'slow_down' => 5,
                };
                $waits[] = [$e->getError(), $e->getResponse()?->getStatusCode(), $interval];
            }
        }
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
