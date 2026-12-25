<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Symfony\Component\Security\OAuth\Tests\Grant;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Security\OAuth\Exception\InvalidArgumentException;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenGrant;
use Symfony\Component\Security\OAuth\Grant\RefreshTokenStoreInterface;
use Symfony\Component\Security\OAuth\Tests\Fixtures\RefreshTokenStore;

class RefreshTokenGrantTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    public function testHasTheGrantTypeOfRfc6749()
    {
        $this->assertSame('refresh_token', (new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1')))->getGrantType());
    }

    public function testSendsTheRefreshTokenOfTheStore()
    {
        $grant = new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'));

        $this->assertSame(['refresh_token' => 'refresh-1'], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testReadsTheStoreForEachRequest()
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $grant = new RefreshTokenGrant($store);

        $this->assertSame('refresh-1', $grant->getParameters(self::TOKEN_ENDPOINT)['refresh_token']);
        $store->saveRefreshToken('refresh-2');
        $this->assertSame('refresh-2', $grant->getParameters(self::TOKEN_ENDPOINT)['refresh_token']);
        $this->assertSame(2, $store->reads);
    }

    public function testJoinsTheScopesWithSpaces()
    {
        $grant = new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), ['read', 'https://graph.microsoft.com/.default']);

        $this->assertSame(['refresh_token' => 'refresh-1', 'scope' => 'read https://graph.microsoft.com/.default'], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testListsTheResourcesForThemToBeRepeated()
    {
        $grant = new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), [], ['https://api.example.com/', 'urn:example:resource']);

        $this->assertSame(['refresh_token' => 'refresh-1', 'resource' => ['https://api.example.com/', 'urn:example:resource']], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testAddsTheOtherParameters()
    {
        $grant = new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), ['read'], [], ['audience' => 'https://api.example.com', 'tenant' => ['acme', 'globex']]);

        $this->assertSame(['refresh_token' => 'refresh-1', 'scope' => 'read', 'audience' => 'https://api.example.com', 'tenant' => ['acme', 'globex']], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testItsStableParametersHoldTheKeyOfTheStoreInPlaceOfTheRefreshToken()
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $grant = new RefreshTokenGrant($store, ['read'], ['https://api.example.com/'], ['audience' => 'https://api.example.com']);

        $this->assertSame(['refresh_token' => ['key' => 'user-42'], 'scope' => 'read', 'resource' => ['https://api.example.com/'], 'audience' => 'https://api.example.com'], $grant->getStableParameters(self::TOKEN_ENDPOINT));
        $this->assertSame(0, $store->reads);
    }

    public function testItsStableParametersStayTheSameWhenTheRefreshTokenChanges()
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');
        $grant = new RefreshTokenGrant($store);
        $stable = $grant->getStableParameters(self::TOKEN_ENDPOINT);

        $store->saveRefreshToken('refresh-2');

        $this->assertSame($stable, $grant->getStableParameters(self::TOKEN_ENDPOINT));
        $this->assertStringNotContainsString('refresh-', json_encode($stable, \JSON_THROW_ON_ERROR));
    }

    public function testAParameterNeitherHidesTheKeyOfTheStoreNorPassesForIt()
    {
        $grants = [
            new RefreshTokenGrant(new RefreshTokenStore('alice', 'refresh-1'), [], [], ['key' => 'carol']),
            new RefreshTokenGrant(new RefreshTokenStore('bob', 'refresh-1'), [], [], ['key' => 'carol']),
            new RefreshTokenGrant(new RefreshTokenStore('carol', 'refresh-1')),
            new RefreshTokenGrant(new RefreshTokenStore('carol', 'refresh-1'), [], [], ['key' => 'carol']),
        ];

        $stable = array_map(static fn (RefreshTokenGrant $grant): string => json_encode($grant->getStableParameters(self::TOKEN_ENDPOINT), \JSON_THROW_ON_ERROR), $grants);

        $this->assertCount(4, array_unique($stable));
    }

    public function testGivesItsStore()
    {
        $store = new RefreshTokenStore('user-42', 'refresh-1');

        $this->assertSame($store, (new RefreshTokenGrant($store))->getStore());
    }

    public function testTheRefreshTokenToSaveIsASensitiveParameter()
    {
        $parameters = (new \ReflectionMethod(RefreshTokenStoreInterface::class, 'saveRefreshToken'))->getParameters();

        $this->assertNotEmpty($parameters[0]->getAttributes(\SensitiveParameter::class));
    }

    #[DataProvider('provideParametersSetElsewhere')]
    public function testRefusesAParameterSetElsewhere(string $name)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name));

        new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), [], [], [$name => 'value']);
    }

    public static function provideParametersSetElsewhere(): iterable
    {
        foreach (['grant_type', 'client_id', 'client_secret', 'client_assertion', 'client_assertion_type', 'refresh_token', 'scope', 'resource'] as $name) {
            yield $name => [$name];
        }
    }

    public function testRefusesAParameterThatIsNoStringNorListOfStrings()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "audience" parameter of an OAuth2 token request must be a string or a list of strings, got "array".');

        new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), [], [], ['audience' => ['first' => 'value']]);
    }

    public function testRejectsAScopeTheRfcDoesNotAllow()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 scope "read write" is invalid');

        new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), ['read write']);
    }

    public function testRejectsAResourceThatIsNoAbsoluteUriWithoutFragment()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 resource "https://api.example.com/#v1" is invalid');

        new RefreshTokenGrant(new RefreshTokenStore('user-42', 'refresh-1'), [], ['https://api.example.com/#v1']);
    }
}
