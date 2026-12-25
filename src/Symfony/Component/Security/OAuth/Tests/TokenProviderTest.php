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
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;
use Psr\Cache\CacheItemInterface;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;
use Symfony\Component\Cache\CacheItem;
use Symfony\Component\Cache\Marshaller\SodiumMarshaller;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\JsonMockResponse;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\Exception\LockAcquiringException;
use Symfony\Component\Lock\Exception\LockReleasingException;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Lock\SharedLockInterface;
use Symfony\Component\Lock\Store\InMemoryStore;
use Symfony\Component\Security\OAuth\AccessToken;
use Symfony\Component\Security\OAuth\AccessTokenType\BoundTokenTypeInterface;
use Symfony\Component\Security\OAuth\AccessTokenType\DpopTokenType;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientAuthenticationInterface;
use Symfony\Component\Security\OAuth\ClientAuthentication\ClientSecretPost;
use Symfony\Component\Security\OAuth\Dpop\DpopProofFactory;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Exception\InvalidTokenResponseException;
use Symfony\Component\Security\OAuth\Exception\TokenRequestException;
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;
use Symfony\Component\Security\OAuth\Grant\GrantInterface;
use Symfony\Component\Security\OAuth\Grant\JwtBearerGrant;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenGrant;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenStoreInterface;
use Symfony\Component\Security\OAuth\Grant\TokenExchangeGrant;
use Symfony\Component\Security\OAuth\IssuerProviderInterface;
use Symfony\Component\Security\OAuth\Tests\Fixtures\RefreshTokenStore;
use Symfony\Component\Security\OAuth\Tests\Fixtures\TokenSource;
use Symfony\Component\Security\OAuth\TokenEndpoint;
use Symfony\Component\Security\OAuth\TokenProvider;
use Symfony\Contracts\HttpClient\ResponseInterface;

#[Group('time-sensitive')]
#[RequiresPhpExtension('openssl')]
class TokenProviderTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    private const JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => '0QEAsI1wGI-dmYatdUZoWSRWggLEpyzopuhwk-YUnA4',
        'y' => 'KYl-qyZ26HobuYwlQh-r0iHX61thfP82qqEku7i0woo',
        'd' => 'iA_TV2zvftni_9aFAQwFO_9aypfJFCSpcCyevDvz220',
    ];

    private const OTHER_JWK = [
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => 'XwYLPp3KvnnLd20Tt_T1IU_ptm_X3Fn5TO5Hzcf4A3o',
        'y' => 'R4SgryCqoVkWcG68mKdX_wr5cNiJUOTfFv0BMXsGdVw',
        'd' => 'Z9sApZZYCGARTKkodAzfD7FPBt8UX2l9giH9YolH2Vk',
    ];

    private MockClock $clock;

    private int $requests = 0;

    /**
     * @var list<array<string, mixed>>
     */
    private array $bodies = [];

    private ?string $directory = null;

    protected function setUp(): void
    {
        $this->clock = new MockClock('2026-12-24 10:00:00 UTC');
    }

    protected function tearDown(): void
    {
        if (null === $this->directory || !is_dir($this->directory)) {
            return;
        }

        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->directory, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->directory);
    }

    public function testRequestsATokenWhenThePoolHasNoneAndKeepsIt()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertEquals(new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), $token->getExpiresAt());
        $this->assertSame(1, $this->requests);
        $this->assertMatchesRegularExpression('/^oauth_token\.[0-9a-f]{64}$/', array_key_first(self::getKeptTokens($pool)));

        $this->assertEquals($token, $provider->getAccessToken());
        $this->assertSame(1, $this->requests);
    }

    public function testRequestsATokenWhenThePoolHoldsSomethingElse()
    {
        $item = $this->createStub(CacheItemInterface::class);
        $item->method('isHit')->willReturn(true);
        $item->method('get')->willReturn('not a token');
        $item->method('set')->willReturnSelf();
        $item->method('expiresAfter')->willReturnSelf();
        $pool = $this->createStub(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturn($item);
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    #[DataProvider('provideMargins')]
    public function testKeepsATokenUntilItsExpirationMinusTheMargin(int $margin, int $kept)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime($kept), null, $margin, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public static function provideMargins(): iterable
    {
        yield 'a minute' => [60, 3540];
        yield 'five minutes' => [300, 3300];
        yield 'none' => [0, 3600];
    }

    public function testTheMarginIsAMinuteByDefault()
    {
        $pool = new ArrayAdapter();
        $httpClient = $this->createHttpClient(self::tokenResponse('access-1', 60), self::tokenResponse('access-2', 70));
        $provider = new TokenProvider(new TokenEndpoint($httpClient, self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret')), new ClientCredentialsGrant(), $pool);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame([], self::getKeptTokens($pool));

        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testDoesNotKeepATokenWithoutExpiration()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null), self::tokenResponse('access-2', null)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    #[DataProvider('provideLifetimesWithinTheMargin')]
    public function testDoesNotKeepATokenThatExpiresWithinTheMargin(int $expiresIn, ?int $defaultLifetime)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', $expiresIn), self::tokenResponse('access-2', $expiresIn)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock, $defaultLifetime);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertEquals($this->clock->now()->modify(\sprintf('+%d seconds', $expiresIn)), $token->getExpiresAt());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
    }

    public static function provideLifetimesWithinTheMargin(): iterable
    {
        yield 'as long as the margin' => [60, null];
        yield 'shorter than the margin' => [30, null];
        yield 'already expired' => [0, null];
        yield 'with a longer default lifetime' => [30, 3600];
    }

    public function testKeepsATokenWithoutExpirationForTheDefaultLifetimeMinusTheMargin()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null)), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime(240), null, 60, $this->clock, 300);

        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertNull($token->getExpiresAt());
    }

    #[DataProvider('provideDefaultLifetimesWithinTheMargin')]
    public function testDoesNotKeepATokenWithoutExpirationWhenTheDefaultLifetimeIsWithinTheMargin(int $defaultLifetime)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', null), self::tokenResponse('access-2', null)), new ClientCredentialsGrant(), $this->createPoolThatKeepsNothing(), null, 60, $this->clock, $defaultLifetime);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
    }

    public static function provideDefaultLifetimesWithinTheMargin(): iterable
    {
        yield 'as long as the margin' => [60];
        yield 'shorter than the margin' => [30];
    }

    #[DataProvider('provideExpirationsAndDefaultLifetimes')]
    public function testTheExpirationOfATokenWinsOverTheDefaultLifetime(int $expiresIn, int $defaultLifetime, int $kept)
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', $expiresIn)), new ClientCredentialsGrant(), $this->createPoolExpectingLifetime($kept), null, 60, $this->clock, $defaultLifetime);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public static function provideExpirationsAndDefaultLifetimes(): iterable
    {
        yield 'a shorter default lifetime' => [3600, 300, 3540];
        yield 'a longer default lifetime' => [100, 3600, 40];
    }

    #[DataProvider('provideGrants')]
    public function testTwoProvidersOnTheSamePoolShareATokenObtainedWithOneRequest(\Closure $grant)
    {
        $pool = $this->createPool();
        $lockFactory = new LockFactory(new InMemoryStore());
        $first = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), $grant(), $pool, $lockFactory, 60, $this->clock);
        $second = new TokenProvider($this->createEndpoint(), $grant(), $pool, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $first->getAccessToken()->getToken());
        $this->assertSame('access-1', $second->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideGrants(): iterable
    {
        yield 'client_credentials' => [static fn (): GrantInterface => new ClientCredentialsGrant(['read'], ['https://api.example.com/'], ['audience' => 'https://api.example.com'])];
        yield 'jwt-bearer' => [static fn (): GrantInterface => new JwtBearerGrant(new JWK(self::JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', ['read'], ['scope' => 'https://www.googleapis.com/auth/gmail.send'], [], 'ES256')];
        yield 'token-exchange' => [static fn (): GrantInterface => new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, ['read'], ['backend'], [], null, new TokenSource('actor-1'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN)];
    }

    #[DataProvider('provideProvidersThatMustNotShareATokenWithEachOther')]
    public function testProvidersThatMustNotShareATokenDoNotShareOne(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', ...$first)->getAccessToken()->getToken());
        $this->assertSame('access-2', $this->createProvider($pool, 'access-2', ...$second)->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
        $this->assertCount(2, self::getKeptTokens($pool));
    }

    public static function provideProvidersThatMustNotShareATokenWithEachOther(): iterable
    {
        yield 'subject' => [[self::createJwtBearerGrant('alice@example.com')], [self::createJwtBearerGrant('bob@example.com')]];
        yield 'issuer' => [[self::createJwtBearerGrant('user@example.com', 'sa@tenant-a.iam.gserviceaccount.com')], [self::createJwtBearerGrant('user@example.com', 'sa@tenant-b.iam.gserviceaccount.com')]];
        yield 'audience' => [[self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', [], self::createIssuerProvider('https://tenant-a.example.com'))], [self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', [], self::createIssuerProvider('https://tenant-b.example.com'))]];
        yield 'claim' => [[self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', ['scope' => 'https://www.googleapis.com/auth/gmail.send'])], [self::createJwtBearerGrant('user@example.com', 'sa@project.iam.gserviceaccount.com', ['scope' => 'https://www.googleapis.com/auth/cloudkms'])]];
        yield 'scopes' => [[new ClientCredentialsGrant(['read'])], [new ClientCredentialsGrant(['read', 'write'])]];
        yield 'resource' => [[new ClientCredentialsGrant([], ['https://api-a.example.com/'])], [new ClientCredentialsGrant([], ['https://api-b.example.com/'])]];
        yield 'parameter' => [[new ClientCredentialsGrant([], [], ['audience' => 'https://tenant-a.example.com'])], [new ClientCredentialsGrant([], [], ['audience' => 'https://tenant-b.example.com'])]];
        yield 'grant type' => [[new ClientCredentialsGrant()], [self::createGrant('urn:example:grant-type')]];
        yield 'client' => [[new ClientCredentialsGrant(), 'client-a'], [new ClientCredentialsGrant(), 'client-b']];
        yield 'token endpoint' => [[new ClientCredentialsGrant(), 'client-id', 'https://as.example.com/token'], [new ClientCredentialsGrant(), 'client-id', 'https://as.example.net/token']];
        yield 'token type' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true]];
        yield 'DPoP key' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true, null, self::JWK], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true, null, self::OTHER_JWK]];
        yield 'refresh token store' => [[new RefreshTokenGrant(new RefreshTokenStore('alice', 'refresh-1'))], [new RefreshTokenGrant(new RefreshTokenStore('bob', 'refresh-1'))]];
        yield 'DPoP key of a refresh token grant' => [[new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1')), 'client-id', self::TOKEN_ENDPOINT, true, null, self::JWK], [new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1')), 'client-id', self::TOKEN_ENDPOINT, true, null, self::OTHER_JWK]];
        yield 'subject token' => [[self::createTokenExchangeGrant('alice-token')], [self::createTokenExchangeGrant('bob-token')]];
        yield 'actor token' => [[self::createTokenExchangeGrant('alice-token', 'actor-1')], [self::createTokenExchangeGrant('alice-token', 'actor-2')]];
        yield 'actor token or none' => [[self::createTokenExchangeGrant('alice-token')], [self::createTokenExchangeGrant('alice-token', 'actor-1')]];
        yield 'subject token type' => [[new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_JWT)], [new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN)]];
        yield 'audience of a token exchange' => [[new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], ['backend-a'])], [new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], ['backend-b'])]];
        yield 'requested token type' => [[new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_JWT)], [new TokenExchangeGrant(new TokenSource('alice-token'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN)]];
    }

    /**
     * Each provider has its own DpopTokenType, as each instance of the application does, on the same key.
     */
    public function testProvidersOnTheSameDpopKeyShareAToken()
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true)->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProvider($pool, 'access-2', new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, true)->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    /**
     * @param non-empty-array<string, string> $first
     * @param non-empty-array<string, string> $second
     */
    #[DataProvider('provideConfirmationsThatMustNotShareAToken')]
    public function testABoundTokenTypeOfYourOwnKeepsTheTokensOfEachConfirmationApart(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-1', self::createBoundTokenType($first))->getAccessToken()->getToken());
        $this->assertSame('access-2', $this->createProviderPresenting($pool, 'access-2', self::createBoundTokenType($second))->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
        $this->assertCount(2, self::getKeptTokens($pool));
    }

    public static function provideConfirmationsThatMustNotShareAToken(): iterable
    {
        yield 'another value' => [['jkt' => 'thumbprint-1'], ['jkt' => 'thumbprint-2']];
        yield 'another member' => [['jkt' => 'thumbprint-1'], ['x5t#S256' => 'thumbprint-1']];
        yield 'one more member' => [['jkt' => 'thumbprint-1'], ['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2']];
        yield 'values swapped between members' => [['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2'], ['jkt' => 'thumbprint-2', 'x5t#S256' => 'thumbprint-1']];
    }

    public function testABoundTokenTypeOfYourOwnSharesTheTokensOfOneConfirmationInAnyOrder()
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-1', self::createBoundTokenType(['jkt' => 'thumbprint-1', 'x5t#S256' => 'thumbprint-2']))->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProviderPresenting($pool, 'access-2', self::createBoundTokenType(['x5t#S256' => 'thumbprint-2', 'jkt' => 'thumbprint-1']))->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    #[DataProvider('provideProvidersThatDifferOnlyBySecrets')]
    public function testNoSecretTellsTwoTokensApart(array $first, array $second)
    {
        $pool = $this->createPool();

        $this->assertSame('access-1', $this->createProvider($pool, 'access-1', ...$first)->getAccessToken()->getToken());
        $this->assertSame('access-1', $this->createProvider($pool, 'access-2', ...$second)->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideProvidersThatDifferOnlyBySecrets(): iterable
    {
        yield 'client secret' => [[new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false, new ClientSecretPost('secret-1')], [new ClientCredentialsGrant(), 'client-id', self::TOKEN_ENDPOINT, false, new ClientSecretPost('secret-2')]];
        yield 'signing key' => [[self::createJwtBearerGrant('user@example.com')], [new JwtBearerGrant(new JWK(self::OTHER_JWK), 'sa@project.iam.gserviceaccount.com', 'user@example.com', [], [], [], 'ES256')]];
        yield 'refresh token' => [[new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'))], [new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-2'))]];
    }

    public function testRequestsATokenUnderTheLockAndReleasesIt()
    {
        $pool = $this->createPool();
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturn(true);
        $lock->expects($this->once())->method('release');
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->once())
            ->method('createLock')
            ->with($this->matchesRegularExpression('/^oauth_token_lock\.[0-9a-f]{64}$/'), 30.0, false)
            ->willReturn($lock);
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testReadsThePoolAgainOnceItHoldsTheLock()
    {
        $pool = $this->createPool();
        $other = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturnCallback(static function () use ($other): bool {
            $other->getAccessToken();

            return true;
        });
        $lock->expects($this->once())->method('release');
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(1, $this->requests);
    }

    public function testWaitsABoundedTimeForALockHeldElsewhereThenRequestsATokenAnyway()
    {
        $pool = $this->createPool();
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->atLeast(40))->method('acquire')->willReturn(false);
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);
        $token = $provider->getAccessToken();
        $waited = microtime(true) - $start;

        $this->assertSame('access-1', $token->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertGreaterThan(4.9, $waited);
        $this->assertLessThan(5.2, $waited);
        $this->assertCount(1, self::getKeptTokens($pool));
    }

    public function testStopsWaitingForALockHeldElsewhereOnceTheTokenIsInThePool()
    {
        $pool = $this->createPool();
        $other = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturnCallback(static function () use ($other): bool {
            $other->getAccessToken();

            return false;
        });
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);
        $token = $provider->getAccessToken();

        $this->assertSame('access-1', $token->getToken());
        $this->assertSame(1, $this->requests);
        $this->assertLessThan(1.0, microtime(true) - $start);
    }

    public function testAnErrorOfTheTokenEndpointKeepsNothingAndLeavesTheLockFree()
    {
        $pool = $this->createPool();
        $endpoint = $this->createEndpoint(new JsonMockResponse(['error' => 'invalid_client'], ['http_code' => 401]), self::tokenResponse('access-1'));
        $provider = new TokenProvider($endpoint, new ClientCredentialsGrant(), $pool, new LockFactory(new InMemoryStore()), 60, $this->clock);

        try {
            $provider->getAccessToken();
            $this->fail('The token request should have failed.');
        } catch (TokenRequestException $e) {
            $this->assertSame('invalid_client', $e->getError());
        }
        $this->assertSame([], self::getKeptTokens($pool));

        $start = microtime(true);
        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(0.0, microtime(true) - $start);
    }

    public function testALockStoreThatFailsDoesNotPreventGettingAToken()
    {
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willThrowException(new LockAcquiringException('The lock store is down.'));
        $lock->expects($this->never())->method('release');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPool(), $this->createLockFactory($lock), 60, $this->clock);

        $start = microtime(true);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame(0.0, microtime(true) - $start);
    }

    public function testALockThatCannotBeReleasedDoesNotPreventGettingAToken()
    {
        $lock = $this->createMock(SharedLockInterface::class);
        $lock->expects($this->once())->method('acquire')->willReturn(true);
        $lock->expects($this->once())->method('release')->willThrowException(new LockReleasingException('The lock store is down.'));
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $this->createPool(), $this->createLockFactory($lock), 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
    }

    public function testInvalidateForgetsTheTokenItIsGiven()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $provider->invalidate($provider->getAccessToken());

        $this->assertSame([], self::getKeptTokens($pool));
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateLeavesInPlaceATokenThatAlreadyReplacedTheOneItIsGiven()
    {
        $pool = $this->createPool();
        $first = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
        $second = new TokenProvider($this->createEndpoint(self::tokenResponse('access-2')), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $refused = $first->getAccessToken();
        $second->invalidate($refused);
        $second->getAccessToken();
        $first->invalidate($refused);

        $this->assertSame('access-2', $first->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateDoesNothingWhenThePoolHoldsNoToken()
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $pool, null, 60, $this->clock);

        $provider->invalidate(new AccessToken('access-1', 'Bearer'));

        $this->assertSame([], self::getKeptTokens($pool));
    }

    public function testRequestsATokenForEachCallWithoutAPool()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testInvalidateDoesNothingWithoutAPool()
    {
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, null, 60, $this->clock);

        $provider->invalidate($provider->getAccessToken());

        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    public function testIgnoresTheLockFactoryWithoutAPool()
    {
        $lockFactory = $this->createMock(LockFactory::class);
        $lockFactory->expects($this->never())->method('createLock');
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), new ClientCredentialsGrant(), null, $lockFactory, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(2, $this->requests);
    }

    /**
     * The tokens expire within the margin, so that each call requests one.
     */
    #[DataProvider('providePaths')]
    public function testSavesTheRefreshTokenTheServerIssuesInPlaceOfTheOnePresented(bool $withPool, bool $withLock)
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $withPool ? $this->createPool() : null, $withLock, self::tokenResponse('access-1', 30, 'refresh-2'), self::tokenResponse('access-2', 30, 'refresh-3'));

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(['refresh-1', 'refresh-2'], array_column($this->bodies, 'refresh_token'));
        $this->assertSame(['refresh-2', 'refresh-3'], $store->saved);
    }

    /**
     * The tokens expire within the margin, so that each call requests one.
     */
    #[DataProvider('providePaths')]
    public function testLeavesTheStoreAloneWhenTheServerIssuesNoRefreshToken(bool $withPool, bool $withLock)
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $withPool ? $this->createPool() : null, $withLock, self::tokenResponse('access-1', 30), self::tokenResponse('access-2', 30));

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(['refresh-1', 'refresh-1'], array_column($this->bodies, 'refresh_token'));
        $this->assertSame([], $store->saved);
    }

    public static function providePaths(): iterable
    {
        yield 'without a pool' => [false, false];
        yield 'with a pool' => [true, false];
        yield 'with a pool and a lock' => [true, true];
    }

    #[DataProvider('provideLocks')]
    public function testSavesTheRefreshTokenBeforeKeepingOrReturningTheToken(bool $withLock)
    {
        $pool = $this->createPool();
        $store = $this->createStub(RefreshTokenStoreInterface::class);
        $store->method('getKey')->willReturn('user-42');
        $store->method('getRefreshToken')->willReturn('refresh-1');
        $store->method('saveRefreshToken')->willThrowException(new \RuntimeException('The store is down.'));
        $provider = $this->createRefreshingProvider($store, $pool, $withLock, self::tokenResponse('access-1', 3600, 'refresh-2'));

        try {
            $provider->getAccessToken();
            $this->fail('A token was returned although its refresh token could not be saved.');
        } catch (\RuntimeException $e) {
            $this->assertSame('The store is down.', $e->getMessage());
        }

        $this->assertSame([], self::getKeptTokens($pool));
    }

    public static function provideLocks(): iterable
    {
        yield 'without a lock' => [false];
        yield 'with a lock' => [true];
    }

    #[DataProvider('provideResponsesTheTokenEndpointRefuses')]
    public function testSavesTheRefreshTokenOfAResponseTheTokenEndpointRefuses(MockResponse $response, string $message)
    {
        $pool = $this->createPool();
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $pool, true, $response);

        try {
            $provider->getAccessToken();
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
        }

        $this->assertSame(['refresh-2'], $store->saved);
        $this->assertSame([], self::getKeptTokens($pool));
    }

    public static function provideResponsesTheTokenEndpointRefuses(): iterable
    {
        yield 'a token of another type' => [new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'DPoP', 'refresh_token' => 'refresh-2']), 'issued an access token of the "DPoP" type'];
        yield 'a scope that is no string' => [new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'Bearer', 'scope' => ['read'], 'refresh_token' => 'refresh-2']), 'answered a "scope" of the "array" type'];
        yield 'an expires_in that is no number of seconds' => [new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'Bearer', 'expires_in' => -1, 'refresh_token' => 'refresh-2']), 'answered an "expires_in" that is not a number of seconds'];
        yield 'no access token' => [new JsonMockResponse(['token_type' => 'Bearer', 'refresh_token' => 'refresh-2']), 'answered without an "access_token"'];
    }

    #[DataProvider('provideRefusedResponsesWithoutAUsableRefreshToken')]
    public function testSavesNothingFromARefusedResponseWithoutAUsableRefreshToken(MockResponse $response, string $message)
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $this->createPool(), true, $response);

        try {
            $provider->getAccessToken();
            $this->fail(\sprintf('Expected a "%s" to be thrown.', InvalidTokenResponseException::class));
        } catch (InvalidTokenResponseException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
        }

        $this->assertSame([], $store->saved);
    }

    public static function provideRefusedResponsesWithoutAUsableRefreshToken(): iterable
    {
        yield 'no JSON' => [new MockResponse('<html>OK</html>'), 'did not answer a JSON object'];
        yield 'no refresh token' => [new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'DPoP']), 'issued an access token of the "DPoP" type'];
        yield 'an empty refresh token' => [new JsonMockResponse(['access_token' => 'access-1', 'refresh_token' => '']), 'answered a "refresh_token" that is not a non-empty string'];
        yield 'a refresh token that is no string' => [new JsonMockResponse(['access_token' => 'access-1', 'refresh_token' => 42]), 'answered a "refresh_token" that is not a non-empty string'];
    }

    #[DataProvider('provideResponsesIssuingNoToken')]
    public function testSavesNothingWhenTheServerIssuesNoToken(MockResponse $response, ?string $error)
    {
        $pool = $this->createPool();
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $pool, true, $response);

        try {
            $provider->getAccessToken();
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame($error, $e->getError());
        }

        $this->assertSame([], $store->saved);
        $this->assertSame([], self::getKeptTokens($pool));
    }

    public static function provideResponsesIssuingNoToken(): iterable
    {
        yield 'an error' => [new JsonMockResponse(['error' => 'invalid_request', 'refresh_token' => 'refresh-2'], ['http_code' => 400]), 'invalid_request'];
        yield 'an error answered with a 200' => [new JsonMockResponse(['error' => 'server_error', 'access_token' => 'access-1', 'refresh_token' => 'refresh-2']), 'server_error'];
        yield 'a status code naming no error' => [new JsonMockResponse(['access_token' => 'access-1', 'refresh_token' => 'refresh-2'], ['http_code' => 503]), null];
    }

    public function testAnInvalidGrantErrorIsThrownAsItIs()
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $provider = $this->createRefreshingProvider($store, $this->createPool(), true, new JsonMockResponse(['error' => 'invalid_grant', 'error_description' => 'The refresh token was revoked.'], ['http_code' => 400]));

        try {
            $provider->getAccessToken();
            $this->fail(\sprintf('Expected a "%s" to be thrown.', TokenRequestException::class));
        } catch (TokenRequestException $e) {
            $this->assertSame('The token endpoint "https://as.example.com/token" refused the request with the "invalid_grant" error: "The refresh token was revoked.".', $e->getMessage());
            $this->assertSame('invalid_grant', $e->getError());
            $this->assertSame(400, $e->getResponse()?->getStatusCode());
        }

        $this->assertSame([], $store->saved);
    }

    #[DataProvider('provideGrantsIssuedARefreshTokenAndLocks')]
    public function testNeitherKeepsNorReturnsARefreshToken(\Closure $grant, bool $withLock)
    {
        $pool = $this->createPool();
        $provider = new TokenProvider($this->createEndpoint(self::fullTokenResponse()), $grant(), $pool, $withLock ? new LockFactory(new InMemoryStore()) : null, 60, $this->clock);
        $expected = new AccessToken('access-1', 'Bearer', new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), ['read'], null, ['id_token' => 'id-1']);

        $this->assertEquals($expected, $provider->getAccessToken());
        $this->assertEquals($expected, $pool->getItem(array_key_first(self::getKeptTokens($pool)))->get());
        $this->assertEquals($expected, $provider->getAccessToken());
        $this->assertSame(1, $this->requests);
    }

    public static function provideGrantsIssuedARefreshTokenAndLocks(): iterable
    {
        foreach (self::provideGrantsIssuedARefreshToken() as $grantName => [$grant]) {
            foreach (self::provideLocks() as $lockName => [$withLock]) {
                yield $grantName.' '.$lockName => [$grant, $withLock];
            }
        }
    }

    #[DataProvider('provideGrantsIssuedARefreshToken')]
    public function testReturnsNoRefreshTokenWithoutAPool(\Closure $grant)
    {
        $provider = new TokenProvider($this->createEndpoint(self::fullTokenResponse()), $grant(), null, null, 60, $this->clock);

        $this->assertEquals(new AccessToken('access-1', 'Bearer', new \DateTimeImmutable('2026-12-24 11:00:00 UTC'), ['read'], null, ['id_token' => 'id-1']), $provider->getAccessToken());
    }

    public static function provideGrantsIssuedARefreshToken(): iterable
    {
        yield 'client_credentials' => [static fn (): GrantInterface => new ClientCredentialsGrant()];
        yield 'refresh_token' => [static fn (): GrantInterface => new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'))];
        yield 'token-exchange' => [static fn (): GrantInterface => new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, [], [], [], TokenExchangeGrant::TOKEN_TYPE_REFRESH_TOKEN)];
    }

    /**
     * The clock starts at the current time, as symfony/cache before 7.4.21 dates the expiry of an item with the system time and reads the clock of ArrayAdapter only to compare.
     */
    public function testTwoProvidersOnTheSamePoolAndStorePresentTheRefreshTokenTheOtherSaved()
    {
        $this->clock = new MockClock();
        $pool = new ArrayAdapter(0, true, 0, 0, $this->clock);
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $first = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1', 3600, 'refresh-2')), new RefreshTokenGrant($store), $pool, null, 60, $this->clock);
        $second = new TokenProvider($this->createEndpoint(self::tokenResponse('access-2', 3600, 'refresh-3')), new RefreshTokenGrant($store), $pool, null, 60, $this->clock);

        $this->assertSame('access-1', $first->getAccessToken()->getToken());
        $this->assertSame('access-1', $second->getAccessToken()->getToken());

        $this->clock->sleep(3600);

        $this->assertSame('access-2', $second->getAccessToken()->getToken());
        $this->assertSame(['refresh-1', 'refresh-2'], array_column($this->bodies, 'refresh_token'));
        $this->assertSame(['refresh-2', 'refresh-3'], $store->saved);
    }

    /**
     * A Kubernetes service account token rotates in its file, which a long-running worker reads anew.
     */
    #[DataProvider('provideLocks')]
    public function testATokenExchangeWhoseSourceGivesANewTokenMakesANewExchange(bool $withLock)
    {
        $pool = $this->createPool();
        $subject = new TokenSource('service-account-token-1');
        $grant = new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, [], ['backend']);
        $provider = new TokenProvider($this->createEndpoint(self::tokenResponse('access-1'), self::tokenResponse('access-2')), $grant, $pool, $withLock ? new LockFactory(new InMemoryStore()) : null, 60, $this->clock);

        $this->assertSame('access-1', $provider->getAccessToken()->getToken());
        $this->assertSame('access-1', $provider->getAccessToken()->getToken());

        $subject->token = 'service-account-token-2';

        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame('access-2', $provider->getAccessToken()->getToken());
        $this->assertSame(['service-account-token-1', 'service-account-token-2'], array_column($this->bodies, 'subject_token'));
        $this->assertCount(2, self::getKeptTokens($pool));
        $this->assertStringNotContainsString('service-account-token', implode(' ', array_keys($pool->getValues())).serialize($pool->getValues()));
    }

    #[RequiresPhpExtension('sodium')]
    public function testAPoolEncryptedBySodiumMarshallerDoesNotHoldTheTokenInClear()
    {
        $this->directory = sys_get_temp_dir().'/symfony-security-oauth-'.bin2hex(random_bytes(8));
        $keys = [sodium_crypto_box_keypair()];
        $plain = new FilesystemAdapter('plain', 0, $this->directory);
        $encrypted = new FilesystemAdapter('encrypted', 0, $this->directory, new SodiumMarshaller($keys));

        (new TokenProvider($this->createEndpoint(self::tokenResponse('plain-access-token')), new ClientCredentialsGrant(), $plain, null, 60, $this->clock))->getAccessToken();
        $token = (new TokenProvider($this->createEndpoint(self::tokenResponse('secret-access-token')), new ClientCredentialsGrant(), $encrypted, null, 60, $this->clock))->getAccessToken();

        $this->assertStringContainsString('plain-access-token', $this->readDirectory($this->directory.'/plain'));
        $this->assertStringNotContainsString('secret-access-token', $this->readDirectory($this->directory.'/encrypted'));

        $reader = new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), new FilesystemAdapter('encrypted', 0, $this->directory, new SodiumMarshaller($keys)), null, 60, $this->clock);
        $this->assertEquals($token, $reader->getAccessToken());
        $this->assertSame(2, $this->requests);
    }

    #[DataProvider('provideDefaultLifetimesThatAreNotPositive')]
    public function testRefusesADefaultLifetimeThatIsNotPositive(int $defaultLifetime)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The default lifetime of the tokens of an OAuth2 token provider must be a positive number of seconds.');

        new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $this->createPool(), null, 60, $this->clock, $defaultLifetime);
    }

    public static function provideDefaultLifetimesThatAreNotPositive(): iterable
    {
        yield 'zero' => [0];
        yield 'negative' => [-300];
    }

    public function testRefusesANegativeMargin()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The margin of an OAuth2 token provider cannot be negative, got -1 seconds.');

        new TokenProvider($this->createEndpoint(), new ClientCredentialsGrant(), $this->createPool(), null, -1);
    }

    private function createProvider(CacheItemPoolInterface $pool, string $accessToken, GrantInterface $grant, string $clientId = 'client-id', string $url = self::TOKEN_ENDPOINT, bool $dpop = false, ?ClientAuthenticationInterface $clientAuthentication = null, array $dpopKey = self::JWK): TokenProvider
    {
        $response = new JsonMockResponse(['access_token' => $accessToken, 'token_type' => $dpop ? 'DPoP' : 'Bearer', 'expires_in' => 3600]);
        $tokenType = $dpop ? new DpopTokenType(new DpopProofFactory(new JWK($dpopKey), 'ES256')) : null;
        $endpoint = new TokenEndpoint($this->createHttpClient($response), $url, $clientId, $clientAuthentication ?? new ClientSecretPost('client-secret'), $tokenType, [], $this->clock);

        return new TokenProvider($endpoint, $grant, $pool, null, 60, $this->clock);
    }

    private function createProviderPresenting(CacheItemPoolInterface $pool, string $accessToken, BoundTokenTypeInterface $tokenType): TokenProvider
    {
        $response = new JsonMockResponse(['access_token' => $accessToken, 'token_type' => $tokenType->getTokenType(), 'expires_in' => 3600]);
        $endpoint = new TokenEndpoint($this->createHttpClient($response), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), $tokenType, [], $this->clock);

        return new TokenProvider($endpoint, new ClientCredentialsGrant(), $pool, null, 60, $this->clock);
    }

    private function createRefreshingProvider(RefreshTokenStoreInterface $store, ?CacheItemPoolInterface $pool, bool $withLock, MockResponse ...$responses): TokenProvider
    {
        return new TokenProvider($this->createEndpoint(...$responses), new RefreshTokenGrant($store), $pool, $withLock ? new LockFactory(new InMemoryStore()) : null, 60, $this->clock);
    }

    private function createEndpoint(MockResponse ...$responses): TokenEndpoint
    {
        return new TokenEndpoint($this->createHttpClient(...$responses), self::TOKEN_ENDPOINT, 'client-id', new ClientSecretPost('client-secret'), null, [], $this->clock);
    }

    private function createHttpClient(MockResponse ...$responses): MockHttpClient
    {
        return new MockHttpClient(function (string $method, string $url, array $options) use (&$responses): MockResponse {
            ++$this->requests;
            parse_str($options['body'], $body);
            $this->bodies[] = $body;

            return array_shift($responses) ?? throw new \LogicException('The provider made more requests than the test answers.');
        });
    }

    private function createPool(): ArrayAdapter
    {
        return new ArrayAdapter();
    }

    private function createPoolThatKeepsNothing(): CacheItemPoolInterface
    {
        $pool = $this->createMock(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturnCallback(static fn (): CacheItem => new CacheItem());
        $pool->expects($this->never())->method('save');

        return $pool;
    }

    private function createPoolExpectingLifetime(int $lifetime): CacheItemPoolInterface
    {
        $item = $this->createMock(CacheItemInterface::class);
        $item->method('isHit')->willReturn(false);
        $item->expects($this->once())->method('set')->willReturnSelf();
        $item->expects($this->once())->method('expiresAfter')->with($lifetime)->willReturnSelf();
        $pool = $this->createMock(CacheItemPoolInterface::class);
        $pool->method('getItem')->willReturn($item);
        $pool->expects($this->once())->method('save')->with($item)->willReturn(true);

        return $pool;
    }

    private function createLockFactory(SharedLockInterface $lock): LockFactory
    {
        $lockFactory = $this->createStub(LockFactory::class);
        $lockFactory->method('createLock')->willReturn($lock);

        return $lockFactory;
    }

    private function readDirectory(string $directory): string
    {
        $contents = '';

        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS)) as $file) {
            $contents .= file_get_contents($file->getPathname());
        }

        $this->assertNotSame('', $contents);

        return $contents;
    }

    private static function getKeptTokens(ArrayAdapter $pool): array
    {
        return array_filter($pool->getValues(), static fn (mixed $value): bool => null !== $value);
    }

    private static function tokenResponse(string $accessToken, ?int $expiresIn = 3600, ?string $refreshToken = null): JsonMockResponse
    {
        return new JsonMockResponse(['access_token' => $accessToken, 'token_type' => 'Bearer'] + (null === $expiresIn ? [] : ['expires_in' => $expiresIn]) + (null === $refreshToken ? [] : ['refresh_token' => $refreshToken]));
    }

    private static function fullTokenResponse(): JsonMockResponse
    {
        return new JsonMockResponse(['access_token' => 'access-1', 'token_type' => 'Bearer', 'expires_in' => 3600, 'scope' => 'read', 'refresh_token' => 'refresh-2', 'id_token' => 'id-1']);
    }

    private static function createJwtBearerGrant(string $subject, string $issuer = 'sa@project.iam.gserviceaccount.com', array $claims = [], ?IssuerProviderInterface $audience = null): JwtBearerGrant
    {
        return new JwtBearerGrant(new JWK(self::JWK), $issuer, $subject, [], $claims, [], 'ES256', 60, null, $audience);
    }

    private static function createTokenExchangeGrant(string $subjectToken, ?string $actorToken = null): TokenExchangeGrant
    {
        return new TokenExchangeGrant(new TokenSource($subjectToken), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null === $actorToken ? null : new TokenSource($actorToken), null === $actorToken ? null : TokenExchangeGrant::TOKEN_TYPE_JWT);
    }

    private static function createGrant(string $grantType): GrantInterface
    {
        return new class($grantType) implements GrantInterface {
            public function __construct(
                private readonly string $grantType,
            ) {
            }

            public function getGrantType(): string
            {
                return $this->grantType;
            }

            public function getParameters(string $tokenEndpoint): array
            {
                return [];
            }

            public function getStableParameters(string $tokenEndpoint): array
            {
                return [];
            }
        };
    }

    /**
     * A type of token bound to what the client holds, which this package does not ship.
     *
     * @param non-empty-array<string, string> $confirmation
     */
    private static function createBoundTokenType(array $confirmation): BoundTokenTypeInterface
    {
        return new class($confirmation) implements BoundTokenTypeInterface {
            public function __construct(
                private readonly array $confirmation,
            ) {
            }

            public function getTokenType(): string
            {
                return 'PoP';
            }

            public function getConfirmation(): array
            {
                return $this->confirmation;
            }

            public function checkTokenResponse(array $tokenResponse): void
            {
            }

            public function prepareTokenRequest(string $url, array $options): array
            {
                return $options;
            }

            public function presentToken(#[\SensitiveParameter] string $accessToken, string $method, string $url, array $options): array
            {
                return $options;
            }

            public function onResponse(ResponseInterface $response, string $url): bool
            {
                return false;
            }
        };
    }

    private static function createIssuerProvider(string $issuer): IssuerProviderInterface
    {
        return new class($issuer) implements IssuerProviderInterface {
            public function __construct(
                private readonly string $issuer,
            ) {
            }

            public function getIssuer(): string
            {
                return $this->issuer;
            }
        };
    }
}
