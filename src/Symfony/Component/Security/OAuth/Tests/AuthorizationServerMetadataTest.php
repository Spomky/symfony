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

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Security\OAuth\AuthorizationServerMetadata;
use Symfony\Component\Security\OAuth\Exception\AuthorizationServerMetadataException;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;

class AuthorizationServerMetadataTest extends TestCase
{
    private const ISSUER = 'https://as.example.com';

    private const METADATA_URL = 'https://as.example.com/.well-known/oauth-authorization-server';

    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private const DEVICE_AUTHORIZATION_ENDPOINT = 'https://as.example.com/device_authorization';

    private const MTLS_TOKEN_ENDPOINT = 'https://mtls.as.example.com/token';

    private MockClock $clock;

    private ArrayAdapter $pool;

    /**
     * @var list<array{method: string, url: string, options: array<string, mixed>}>
     */
    private array $requests = [];

    protected function setUp(): void
    {
        $this->clock = new MockClock('2026-12-26 10:00:00 UTC');
        $this->pool = new ArrayAdapter(0, true, 0, 0, $this->clock);
    }

    #[DataProvider('provideIssuersAndTheirDocumentUrls')]
    public function testRequestsTheDocumentAtTheWellKnownUriOfTheIssuer(string $issuer, string $suffix, string $url)
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(self::document([], $issuer)), $this->pool, $issuer, $suffix);

        $this->assertSame($url, $metadata->getUrl());
        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertCount(1, $this->requests);
        $this->assertSame(['GET', $url], [$this->requests[0]['method'], $this->requests[0]['url']]);
        $this->assertSame(['Accept: application/json'], $this->requests[0]['options']['normalized_headers']['accept']);
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
    }

    public static function provideIssuersAndTheirDocumentUrls(): iterable
    {
        yield 'an issuer without path' => ['https://as.example.com', 'oauth-authorization-server', 'https://as.example.com/.well-known/oauth-authorization-server'];
        yield 'an issuer with a terminating slash' => ['https://as.example.com/', 'oauth-authorization-server', 'https://as.example.com/.well-known/oauth-authorization-server'];
        yield 'an issuer with a path, RFC 8414, Section 3.1' => ['https://as.example.com/issuer1', 'oauth-authorization-server', 'https://as.example.com/.well-known/oauth-authorization-server/issuer1'];
        yield 'an issuer with a path and a terminating slash' => ['https://as.example.com/issuer1/', 'oauth-authorization-server', 'https://as.example.com/.well-known/oauth-authorization-server/issuer1'];
        yield 'an issuer with a longer path' => ['https://as.example.com/tenants/acme', 'oauth-authorization-server', 'https://as.example.com/.well-known/oauth-authorization-server/tenants/acme'];
        yield 'an issuer with a port' => ['https://as.example.com:8443/issuer1', 'oauth-authorization-server', 'https://as.example.com:8443/.well-known/oauth-authorization-server/issuer1'];
        yield 'a loopback issuer with a port and a path' => ['http://localhost:8080/realms/acme', 'oauth-authorization-server', 'http://localhost:8080/.well-known/oauth-authorization-server/realms/acme'];
        yield 'an IPv6 loopback issuer' => ['http://[::1]:8080', 'oauth-authorization-server', 'http://[::1]:8080/.well-known/oauth-authorization-server'];
        yield 'another suffix, with a path' => ['https://as.example.com/issuer1', 'openid-configuration', 'https://as.example.com/.well-known/openid-configuration/issuer1'];
        yield 'another suffix, without path' => ['https://as.example.com/', 'example-configuration', 'https://as.example.com/.well-known/example-configuration'];
    }

    public function testTheSuffixOfOAuth2IsTheDefault()
    {
        $this->assertSame(self::METADATA_URL, (new AuthorizationServerMetadata($this->createHttpClient(), $this->pool, self::ISSUER))->getUrl());
    }

    public function testNamesTheIssuerAsGivenWithoutReadingTheDocument()
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(), $this->pool, 'https://tenant.example.com/');

        $this->assertInstanceOf(IssuerProviderInterface::class, $metadata);
        $this->assertSame('https://tenant.example.com/', $metadata->getIssuer());
        $this->assertSame([], $this->requests);
        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    #[DataProvider('provideValuesThatAreNotIssuerIdentifiers')]
    public function testRefusesAnIssuerThatIsNotAnIssuerIdentifier(string $issuer)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The OAuth issuer "%s" is not an issuer identifier, an HTTPS URL without query nor fragment (RFC 8414, Section 2).', $issuer));

        new AuthorizationServerMetadata($this->createHttpClient(), $this->pool, $issuer);
    }

    public static function provideValuesThatAreNotIssuerIdentifiers(): iterable
    {
        yield 'empty' => [''];
        yield 'relative' => ['as.example.com'];
        yield 'HTTP' => ['http://as.example.com'];
        yield 'another scheme' => ['ftp://as.example.com'];
        yield 'with a query' => ['https://as.example.com/?tenant=acme'];
        yield 'with a fragment' => ['https://as.example.com/#acme'];
    }

    #[DataProvider('provideSuffixesThatAreNotPathSegments')]
    public function testRefusesASuffixThatIsNotAPathSegment(string $suffix)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The well-known URI suffix "%s" must be a non-empty path segment (RFC 8615, Section 3).', $suffix));

        new AuthorizationServerMetadata($this->createHttpClient(), $this->pool, self::ISSUER, $suffix);
    }

    public static function provideSuffixesThatAreNotPathSegments(): iterable
    {
        yield 'empty' => [''];
        yield 'a leading slash' => ['/oauth-authorization-server'];
        yield 'two segments' => ['oauth/authorization-server'];
        yield 'a query' => ['oauth-authorization-server?tenant=acme'];
        yield 'a fragment' => ['oauth-authorization-server#acme'];
        yield 'a space' => ['oauth authorization server'];
        yield 'a terminating new line' => ["oauth-authorization-server\n"];
    }

    #[DataProvider('provideLifetimesThatAreNotPositive')]
    public function testRefusesALifetimeThatIsNotPositive(int $lifetime)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The lifetime of the authorization server metadata must be a positive number of seconds, got %d.', $lifetime));

        new AuthorizationServerMetadata($this->createHttpClient(), $this->pool, self::ISSUER, 'oauth-authorization-server', $lifetime);
    }

    public static function provideLifetimesThatAreNotPositive(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-1];
    }

    public function testReadsEachEndpointFromOneDocument()
    {
        $metadata = $this->createMetadata(self::document());

        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $metadata->getEndpoint('device_authorization_endpoint'));
        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideAnnouncedIssuersThatAreNotTheConfiguredOne')]
    public function testRefusesADocumentNamingAnotherIssuerAndKeepsNothing(string $issuer, string $announced)
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(self::document([], $announced), self::document([], $announced)), $this->pool, $issuer);

        foreach ([1, 2] as $requests) {
            try {
                $metadata->getEndpoint('token_endpoint');
                $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
            } catch (AuthorizationServerMetadataException $e) {
                $this->assertSame(\sprintf('The authorization server metadata at "%s" names the issuer "%s" instead of "%s", so it is not used (RFC 8414, Section 3.3).', $metadata->getUrl(), $announced, $issuer), $e->getMessage());
            }

            $this->assertSame([], self::getKeptDocuments($this->pool));
            $this->assertCount($requests, $this->requests);
        }
    }

    public static function provideAnnouncedIssuersThatAreNotTheConfiguredOne(): iterable
    {
        yield 'another character' => ['https://as.example.com', 'https://as.example.org'];
        yield 'a terminating slash added' => ['https://as.example.com', 'https://as.example.com/'];
        yield 'a terminating slash removed' => ['https://tenant.example.com/', 'https://tenant.example.com'];
        yield 'a host in capitals' => ['https://as.example.com', 'https://AS.example.com'];
        yield 'a scheme in capitals' => ['https://as.example.com', 'HTTPS://as.example.com'];
        yield 'a path in another case' => ['https://as.example.com/Tenant', 'https://as.example.com/tenant'];
        yield 'another Unicode normalization form' => ["https://as.example.com/caf\u{e9}", "https://as.example.com/cafe\u{301}"];
    }

    #[DataProvider('provideDocumentsNamingNoIssuer')]
    public function testRefusesADocumentNamingNoIssuer(array $document)
    {
        try {
            $this->createMetadata(new JsonMockResponse($document))->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame(\sprintf('The authorization server metadata at "%s" names no issuer.', self::METADATA_URL), $e->getMessage());
        }

        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    public static function provideDocumentsNamingNoIssuer(): iterable
    {
        yield 'no issuer' => [['token_endpoint' => self::TOKEN_ENDPOINT]];
        yield 'a null issuer' => [['issuer' => null, 'token_endpoint' => self::TOKEN_ENDPOINT]];
        yield 'an issuer that is no string' => [['issuer' => 42, 'token_endpoint' => self::TOKEN_ENDPOINT]];
        yield 'a list of issuers' => [['issuer' => [self::ISSUER], 'token_endpoint' => self::TOKEN_ENDPOINT]];
        yield 'an empty document' => [[]];
    }

    public function testAcceptsADocumentNamingTheIssuerWithItsTerminatingSlash()
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(self::document([], 'https://tenant.example.com/')), $this->pool, 'https://tenant.example.com/');

        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertSame('https://tenant.example.com/.well-known/oauth-authorization-server', $this->requests[0]['url']);
    }

    public function testRefusesADocumentOfThePoolNamingAnotherIssuer()
    {
        $this->createMetadata(self::document())->getEndpoint('token_endpoint');
        $key = $this->getKey();
        $this->pool->save($this->pool->getItem($key)->set(json_encode(['issuer' => 'https://evil.example.com', 'token_endpoint' => 'https://evil.example.com/token'])));

        try {
            $this->createMetadata()->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame(\sprintf('The authorization server metadata at "%s" names the issuer "https://evil.example.com" instead of "%s", so it is not used (RFC 8414, Section 3.3).', self::METADATA_URL, self::ISSUER), $e->getMessage());
        }

        $this->assertCount(1, $this->requests);
    }

    #[DataProvider('provideResponsesThatAreNot200')]
    public function testRefusesAResponseThatIsNotA200AndFollowsNoRedirect(MockResponse $response)
    {
        $statusCode = $response->getInfo('http_code');

        try {
            $this->createMetadata($response)->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame(\sprintf('The authorization server metadata at "%s" answered with the HTTP status code %d instead of 200.', self::METADATA_URL, $statusCode), $e->getMessage());
        }

        $this->assertCount(1, $this->requests);
        $this->assertSame(0, $this->requests[0]['options']['max_redirects']);
        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    public static function provideResponsesThatAreNot200(): iterable
    {
        $document = json_encode(['issuer' => self::ISSUER, 'token_endpoint' => self::TOKEN_ENDPOINT]);

        yield 'a 201' => [new MockResponse($document, ['http_code' => 201])];
        yield 'a 203' => [new MockResponse($document, ['http_code' => 203])];
        yield 'a 204' => [new MockResponse('', ['http_code' => 204])];
        yield 'a 301' => [new MockResponse('', ['http_code' => 301, 'response_headers' => ['Location' => 'https://elsewhere.example.com/.well-known/oauth-authorization-server']])];
        yield 'a 302' => [new MockResponse('', ['http_code' => 302, 'response_headers' => ['Location' => 'https://elsewhere.example.com/.well-known/oauth-authorization-server']])];
        yield 'a 307' => [new MockResponse('', ['http_code' => 307, 'response_headers' => ['Location' => 'https://elsewhere.example.com/.well-known/oauth-authorization-server']])];
        yield 'a 404' => [new MockResponse('Not Found', ['http_code' => 404])];
        yield 'a 500' => [new MockResponse($document, ['http_code' => 500])];
    }

    #[DataProvider('provideBodiesThatAreNotJsonObjects')]
    public function testRefusesABodyThatIsNotAJsonObject(string $body, string $message)
    {
        try {
            $this->createMetadata(new MockResponse($body))->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertStringStartsWith(\sprintf($message, self::METADATA_URL), $e->getMessage());
        }

        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    public static function provideBodiesThatAreNotJsonObjects(): iterable
    {
        yield 'a form' => ['issuer=https%3A%2F%2Fas.example.com', 'The authorization server metadata at "%s" is not JSON: "'];
        yield 'an empty body' => ['', 'The authorization server metadata at "%s" is not JSON: "'];
        yield 'truncated JSON' => ['{"issuer": "https://as.example.com"', 'The authorization server metadata at "%s" is not JSON: "'];
        yield 'a list' => ['["https://as.example.com"]', 'The authorization server metadata at "%s" is not a JSON object.'];
        yield 'a string' => ['"https://as.example.com"', 'The authorization server metadata at "%s" is not a JSON object.'];
        yield 'a number' => ['42', 'The authorization server metadata at "%s" is not a JSON object.'];
        yield 'null' => ['null', 'The authorization server metadata at "%s" is not a JSON object.'];
        yield 'true' => ['true', 'The authorization server metadata at "%s" is not a JSON object.'];
    }

    public function testRefusesADocumentLargerThanOneMebibyte()
    {
        try {
            $this->createMetadata(new MockResponse(self::paddedDocument(1024 * 1024 + 1)))->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame(\sprintf('The authorization server metadata at "%s" exceeds the maximum size of 1 MiB.', self::METADATA_URL), $e->getMessage());
        }

        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    public function testRefusesADocumentLargerThanOneMebibyteSentInChunks()
    {
        $chunks = str_split(self::paddedDocument(1024 * 1024 + 1), 64 * 1024);

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('exceeds the maximum size of 1 MiB.');

        $this->createMetadata(new MockResponse($chunks))->getEndpoint('token_endpoint');
    }

    public function testAcceptsADocumentOfOneMebibyte()
    {
        $this->assertSame(self::TOKEN_ENDPOINT, $this->createMetadata(new MockResponse(self::paddedDocument(1024 * 1024)))->getEndpoint('token_endpoint'));
    }

    public function testATransportErrorIsReported()
    {
        try {
            $this->createMetadata(new MockResponse('', ['error' => 'Could not resolve host']))->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertStringStartsWith(\sprintf('The authorization server metadata could not be read from "%s": "Could not resolve host', self::METADATA_URL), $e->getMessage());
            $this->assertInstanceOf(TransportExceptionInterface::class, $e->getPrevious());
        }

        $this->assertSame([], self::getKeptDocuments($this->pool));
    }

    public function testKeepsTheBodyAsReceivedUnderAKeyOfItsOwn()
    {
        $body = "{\"issuer\": \"https:\\/\\/as.example.com\",\n \"token_endpoint\": \"https:\\/\\/as.example.com\\/token\", \"op_policy_uri\": \"https:\\/\\/as.example.com\\/caf\\u00e9\"}";

        $this->createMetadata(new MockResponse($body))->getEndpoint('token_endpoint');

        $this->assertMatchesRegularExpression('/^oauth_metadata\.[0-9a-f]{32}$/', $this->getKey());
        $this->assertSame($body, $this->pool->getItem($this->getKey())->get());
    }

    public function testReadsThePoolAgainForEachEndpointAndKeepsNothingItself()
    {
        $metadata = $this->createMetadata(self::document(), self::document(['token_endpoint' => 'https://as.example.com/token/v2']));

        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertCount(1, $this->requests);

        $this->pool->clear();

        $this->assertSame('https://as.example.com/token/v2', $metadata->getEndpoint('token_endpoint'));
        $this->assertCount(2, $this->requests);
    }

    public function testReadsTheDocumentAnotherInstanceKept()
    {
        $this->createMetadata(self::document())->getEndpoint('token_endpoint');

        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $this->createMetadata()->getEndpoint('device_authorization_endpoint'));
        $this->assertCount(1, $this->requests);
    }

    public function testKeepsTheDocumentOfEachIssuerApartWhenTheyShareItsUrl()
    {
        $httpClient = $this->createHttpClient(self::document([], 'https://as.example.com/tenant'), self::document(['token_endpoint' => 'https://as.example.com/tenant/token'], 'https://as.example.com/tenant/'));
        $first = new AuthorizationServerMetadata($httpClient, $this->pool, 'https://as.example.com/tenant');
        $second = new AuthorizationServerMetadata($httpClient, $this->pool, 'https://as.example.com/tenant/');

        $this->assertSame($first->getUrl(), $second->getUrl());
        $this->assertSame(self::TOKEN_ENDPOINT, $first->getEndpoint('token_endpoint'));
        $this->assertSame('https://as.example.com/tenant/token', $second->getEndpoint('token_endpoint'));
        $this->assertCount(2, $this->requests);
        $this->assertCount(2, self::getKeptDocuments($this->pool));
    }

    public function testKeepsTheDocumentAnHourByDefault()
    {
        $metadata = $this->createMetadata(self::document(), self::document());

        $metadata->getEndpoint('token_endpoint');
        $this->clock->sleep(3599);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(1, $this->requests);

        $this->clock->sleep(2);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(2, $this->requests);
    }

    public function testKeepsTheDocumentForTheGivenLifetime()
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(self::document(), self::document()), $this->pool, self::ISSUER, 'oauth-authorization-server', 60);

        $metadata->getEndpoint('token_endpoint');
        $this->clock->sleep(59);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(1, $this->requests);

        $this->clock->sleep(2);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(2, $this->requests);
    }

    public function testLeavesTheLifetimeToThePool()
    {
        $pool = new ArrayAdapter(120, true, 0, 0, $this->clock);
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(self::document(), self::document()), $pool, self::ISSUER, 'oauth-authorization-server', null);

        $metadata->getEndpoint('token_endpoint');
        $this->clock->sleep(119);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(1, $this->requests);

        $this->clock->sleep(2);
        $metadata->getEndpoint('token_endpoint');
        $this->assertCount(2, $this->requests);
    }

    public function testDoesNotFallBackOnAnExpiredDocument()
    {
        $metadata = $this->createMetadata(self::document(), new MockResponse('', ['http_code' => 503]));
        $metadata->getEndpoint('token_endpoint');
        $this->clock->sleep(3601);

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('answered with the HTTP status code 503 instead of 200.');

        $metadata->getEndpoint('token_endpoint');
    }

    /**
     * The document is kept, an endpoint being checked when it is read, so that the others stay usable.
     */
    #[DataProvider('provideEndpointsTheClientCannotUse')]
    public function testRefusesAnEndpointTheClientCannotUseAndKeepsTheOthersUsable(array $document, string $message)
    {
        $metadata = $this->createMetadata(new JsonMockResponse(['issuer' => self::ISSUER, 'device_authorization_endpoint' => self::DEVICE_AUTHORIZATION_ENDPOINT] + $document));

        try {
            $metadata->getEndpoint('token_endpoint');
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame($message, $e->getMessage());
        }

        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $metadata->getEndpoint('device_authorization_endpoint'));
        $this->assertCount(1, $this->requests);
    }

    public static function provideEndpointsTheClientCannotUse(): iterable
    {
        $notAUrl = 'The "token_endpoint" the authorization server "https://as.example.com" announces is not an absolute URL without fragment.';
        $downgrade = 'The "token_endpoint" the authorization server "https://as.example.com" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "%s".';

        yield 'no endpoint' => [[], 'The authorization server "https://as.example.com" announces no "token_endpoint".'];
        yield 'a null endpoint' => [['token_endpoint' => null], 'The authorization server "https://as.example.com" announces no "token_endpoint".'];
        yield 'an empty endpoint' => [['token_endpoint' => ''], $notAUrl];
        yield 'an endpoint that is no string' => [['token_endpoint' => 42], $notAUrl];
        yield 'a list of endpoints' => [['token_endpoint' => [self::TOKEN_ENDPOINT]], $notAUrl];
        yield 'a relative endpoint' => [['token_endpoint' => '/token'], $notAUrl];
        yield 'an endpoint without scheme' => [['token_endpoint' => '//as.example.com/token'], $notAUrl];
        yield 'an endpoint without host' => [['token_endpoint' => 'as.example.com/token'], $notAUrl];
        yield 'an endpoint with a fragment' => [['token_endpoint' => 'https://as.example.com/token#acme'], $notAUrl];
        yield 'an endpoint with an empty fragment' => [['token_endpoint' => 'https://as.example.com/token#'], $notAUrl];
        yield 'an endpoint over HTTP' => [['token_endpoint' => 'http://as.example.com/token'], \sprintf($downgrade, 'http://as.example.com/token')];
        yield 'an endpoint over HTTP on a host starting like localhost' => [['token_endpoint' => 'http://localhost.example.com/token'], \sprintf($downgrade, 'http://localhost.example.com/token')];
        yield 'an endpoint over HTTP on a loopback host, under an HTTPS issuer' => [['token_endpoint' => 'http://localhost/token'], \sprintf($downgrade, 'http://localhost/token')];
        yield 'an endpoint over HTTP on the IPv4 loopback, under an HTTPS issuer' => [['token_endpoint' => 'http://127.0.0.1/token'], \sprintf($downgrade, 'http://127.0.0.1/token')];
        yield 'an endpoint over another scheme' => [['token_endpoint' => 'ftp://as.example.com/token'], \sprintf($downgrade, 'ftp://as.example.com/token')];
    }

    #[DataProvider('provideEndpointsTheClientCanUse')]
    public function testAcceptsAnEndpointThatKeepsTheTransportOfTheIssuer(string $issuer, string $endpoint)
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(new JsonMockResponse(['issuer' => $issuer, 'token_endpoint' => $endpoint])), $this->pool, $issuer);

        $this->assertSame($endpoint, $metadata->getEndpoint('token_endpoint'));
    }

    public static function provideEndpointsTheClientCanUse(): iterable
    {
        yield 'HTTPS' => [self::ISSUER, self::TOKEN_ENDPOINT];
        yield 'HTTPS in capitals' => [self::ISSUER, 'HTTPS://as.example.com/token'];
        yield 'on another host' => [self::ISSUER, 'https://login.example.net/oauth2/token'];
        yield 'with a query, RFC 6749, Section 3.2' => [self::ISSUER, 'https://as.example.com/token?tenant=acme'];
        yield 'HTTPS under a loopback issuer' => ['http://localhost:8080', self::TOKEN_ENDPOINT];
        yield 'HTTP on a loopback host, under a loopback issuer' => ['http://localhost:8080', 'http://localhost:8080/token'];
        yield 'HTTP on another loopback host, under a loopback issuer' => ['http://localhost:8080', 'http://127.0.0.1:8081/token'];
        yield 'HTTP on a name under localhost, under a loopback issuer' => ['http://idp.localhost', 'http://idp.localhost/token'];
    }

    public function testRefusesAnHttpEndpointOutsideTheLoopbackUnderALoopbackIssuer()
    {
        $metadata = new AuthorizationServerMetadata($this->createHttpClient(new JsonMockResponse(['issuer' => 'http://localhost:8080', 'token_endpoint' => 'http://as.example.com/token'])), $this->pool, 'http://localhost:8080');

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('The "token_endpoint" the authorization server "http://localhost:8080" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "http://as.example.com/token".');

        $metadata->getEndpoint('token_endpoint');
    }

    public function testAClientPresentingACertificateUsesTheMutualTlsAliasOfAnEndpoint()
    {
        $metadata = $this->createMetadata(self::document(['mtls_endpoint_aliases' => ['token_endpoint' => self::MTLS_TOKEN_ENDPOINT]]));

        $this->assertSame(self::MTLS_TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint', true));
        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint', false));
        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
        $this->assertSame(self::DEVICE_AUTHORIZATION_ENDPOINT, $metadata->getEndpoint('device_authorization_endpoint', true));
    }

    #[DataProvider('provideDocumentsWithoutAlias')]
    public function testAClientPresentingACertificateUsesTheEndpointWithoutAlias(array $members)
    {
        $this->assertSame(self::TOKEN_ENDPOINT, $this->createMetadata(self::document($members))->getEndpoint('token_endpoint', true));
    }

    public static function provideDocumentsWithoutAlias(): iterable
    {
        yield 'no aliases' => [[]];
        yield 'null aliases' => [['mtls_endpoint_aliases' => null]];
        yield 'empty aliases' => [['mtls_endpoint_aliases' => []]];
        yield 'an alias of another endpoint' => [['mtls_endpoint_aliases' => ['revocation_endpoint' => 'https://mtls.as.example.com/revoke']]];
        yield 'a null alias' => [['mtls_endpoint_aliases' => ['token_endpoint' => null]]];
    }

    /**
     * An alias the client cannot use is refused, rather than replaced by the endpoint, which may bind no token to the certificate.
     */
    #[DataProvider('provideAliasesTheClientCannotUse')]
    public function testRefusesAMutualTlsAliasTheClientCannotUse(array $aliases, string $message)
    {
        $metadata = $this->createMetadata(self::document(['mtls_endpoint_aliases' => $aliases]));

        try {
            $metadata->getEndpoint('token_endpoint', true);
            $this->fail(\sprintf('Expected a "%s" to be thrown.', AuthorizationServerMetadataException::class));
        } catch (AuthorizationServerMetadataException $e) {
            $this->assertSame($message, $e->getMessage());
        }

        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));
    }

    public static function provideAliasesTheClientCannotUse(): iterable
    {
        yield 'a relative alias' => [['token_endpoint' => '/mtls/token'], 'The "mtls_endpoint_aliases.token_endpoint" the authorization server "https://as.example.com" announces is not an absolute URL without fragment.'];
        yield 'an alias with a fragment' => [['token_endpoint' => 'https://mtls.as.example.com/token#acme'], 'The "mtls_endpoint_aliases.token_endpoint" the authorization server "https://as.example.com" announces is not an absolute URL without fragment.'];
        yield 'an alias over HTTP' => [['token_endpoint' => 'http://mtls.as.example.com/token'], 'The "mtls_endpoint_aliases.token_endpoint" the authorization server "https://as.example.com" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "http://mtls.as.example.com/token".'];
        yield 'an alias over HTTP on a loopback host, under an HTTPS issuer' => [['token_endpoint' => 'http://localhost/token'], 'The "mtls_endpoint_aliases.token_endpoint" the authorization server "https://as.example.com" announces must use HTTPS, or HTTP on a loopback host when the issuer does, got "http://localhost/token".'];
        yield 'aliases that are a list' => [[self::MTLS_TOKEN_ENDPOINT], 'The "mtls_endpoint_aliases" the authorization server "https://as.example.com" announces is not a JSON object.'];
    }

    public function testRefusesMutualTlsAliasesThatAreNoJsonObject()
    {
        $metadata = $this->createMetadata(self::document(['mtls_endpoint_aliases' => self::MTLS_TOKEN_ENDPOINT]));

        $this->assertSame(self::TOKEN_ENDPOINT, $metadata->getEndpoint('token_endpoint'));

        $this->expectException(AuthorizationServerMetadataException::class);
        $this->expectExceptionMessage('The "mtls_endpoint_aliases" the authorization server "https://as.example.com" announces is not a JSON object.');

        $metadata->getEndpoint('token_endpoint', true);
    }

    private function createMetadata(MockResponse ...$responses): AuthorizationServerMetadata
    {
        return new AuthorizationServerMetadata($this->createHttpClient(...$responses), $this->pool, self::ISSUER);
    }

    private function createHttpClient(MockResponse ...$responses): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];

            return array_shift($responses) ?? throw new \LogicException('The metadata were requested more times than the test answers.');
        });
    }

    private function getKey(): string
    {
        $keys = array_keys(self::getKeptDocuments($this->pool));
        $this->assertCount(1, $keys);

        return $keys[0];
    }

    /**
     * @return array<string, mixed>
     */
    private static function getKeptDocuments(ArrayAdapter $pool): array
    {
        return array_filter($pool->getValues(), static fn (mixed $value): bool => null !== $value);
    }

    /**
     * @param array<string, mixed> $members
     */
    private static function document(array $members = [], string $issuer = self::ISSUER): JsonMockResponse
    {
        return new JsonMockResponse($members + ['issuer' => $issuer, 'token_endpoint' => self::TOKEN_ENDPOINT, 'device_authorization_endpoint' => self::DEVICE_AUTHORIZATION_ENDPOINT]);
    }

    private static function paddedDocument(int $size): string
    {
        $document = json_encode(['issuer' => self::ISSUER, 'token_endpoint' => self::TOKEN_ENDPOINT, 'padding' => '']);

        return substr($document, 0, -2).str_repeat('a', $size - \strlen($document)).'"}';
    }
}
