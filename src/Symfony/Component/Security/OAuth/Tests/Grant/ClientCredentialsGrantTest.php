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
use Symfony\Component\Security\OAuth\Grant\ClientCredentialsGrant;

class ClientCredentialsGrantTest extends TestCase
{
    public function testHasTheGrantTypeOfRfc6749()
    {
        $this->assertSame('client_credentials', (new ClientCredentialsGrant())->getGrantType());
    }

    public function testAddsNothingWithoutScopesNorResources()
    {
        $this->assertSame([], (new ClientCredentialsGrant())->getParameters('https://as.example.com/token'));
    }

    public function testJoinsTheScopesWithSpaces()
    {
        $grant = new ClientCredentialsGrant(['read', 'https://graph.microsoft.com/.default']);

        $this->assertSame(['scope' => 'read https://graph.microsoft.com/.default'], $grant->getParameters('https://as.example.com/token'));
    }

    public function testListsTheResourcesForThemToBeRepeated()
    {
        $grant = new ClientCredentialsGrant([], ['https://api.example.com/', 'urn:example:resource']);

        $this->assertSame(['resource' => ['https://api.example.com/', 'urn:example:resource']], $grant->getParameters('https://as.example.com/token'));
    }

    public function testAddsTheOtherParameters()
    {
        $grant = new ClientCredentialsGrant(['read'], [], ['audience' => 'https://api.example.com', 'tenant' => ['acme', 'globex']]);

        $this->assertSame(['scope' => 'read', 'audience' => 'https://api.example.com', 'tenant' => ['acme', 'globex']], $grant->getParameters('https://as.example.com/token'));
    }

    public function testItsStableParametersAreTheParametersItSends()
    {
        $grant = new ClientCredentialsGrant(['read'], ['https://api.example.com/'], ['audience' => 'https://api.example.com']);

        $this->assertSame(['scope' => 'read', 'resource' => ['https://api.example.com/'], 'audience' => 'https://api.example.com'], $grant->getStableParameters('https://as.example.com/token'));
        $this->assertSame($grant->getParameters('https://as.example.com/token'), $grant->getStableParameters('https://as.example.com/token'));
    }

    #[DataProvider('provideParametersSetElsewhere')]
    public function testRefusesAParameterSetElsewhere(string $name)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name));

        new ClientCredentialsGrant([], [], [$name => 'value']);
    }

    public static function provideParametersSetElsewhere(): iterable
    {
        foreach (['grant_type', 'client_id', 'client_secret', 'client_assertion', 'client_assertion_type', 'scope', 'resource'] as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('provideInvalidParameters')]
    public function testRefusesAParameterThatIsNoStringNorListOfStrings(array $parameters, string $message)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new ClientCredentialsGrant([], [], $parameters);
    }

    public static function provideInvalidParameters(): iterable
    {
        yield 'no name' => [['value'], 'The name of an OAuth2 token request parameter must be a non-empty string.'];
        yield 'an empty name' => [['' => 'value'], 'The name of an OAuth2 token request parameter must be a non-empty string.'];
        yield 'an integer' => [['audience' => 42], 'The "audience" parameter of an OAuth2 token request must be a string or a list of strings, got "int".'];
        yield 'a map' => [['audience' => ['first' => 'value']], 'The "audience" parameter of an OAuth2 token request must be a string or a list of strings, got "array".'];
        yield 'a list holding an integer' => [['audience' => ['value', 42]], 'The "audience" parameter of an OAuth2 token request must be a string or a list of strings, got "array".'];
    }

    #[DataProvider('provideInvalidScopes')]
    public function testRejectsAScopeTheRfcDoesNotAllow(mixed $scope, string $message)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new ClientCredentialsGrant(['read', $scope]);
    }

    public static function provideInvalidScopes(): iterable
    {
        yield 'empty' => ['', 'The OAuth2 scope "" is invalid'];
        yield 'with a space, which separates scopes' => ['read write', 'The OAuth2 scope "read write" is invalid'];
        yield 'with a double quote' => ['re"ad', 'The OAuth2 scope "re"ad" is invalid'];
        yield 'with a backslash' => ['re\ad', 'The OAuth2 scope "re\ad" is invalid'];
        yield 'with a non-ASCII character' => ['lecture-é', 'The OAuth2 scope "lecture-é" is invalid'];
        yield 'not a string' => [42, 'The OAuth2 scope "int" is invalid'];
    }

    #[DataProvider('provideInvalidResources')]
    public function testRejectsAResourceThatIsNoAbsoluteUriWithoutFragment(mixed $resource, string $message)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new ClientCredentialsGrant([], ['https://api.example.com/', $resource]);
    }

    public static function provideInvalidResources(): iterable
    {
        yield 'relative' => ['/api', 'The OAuth2 resource "/api" is invalid'];
        yield 'with a fragment' => ['https://api.example.com/#v1', 'The OAuth2 resource "https://api.example.com/#v1" is invalid'];
        yield 'empty' => ['', 'The OAuth2 resource "" is invalid'];
        yield 'not a string' => [null, 'The OAuth2 resource "null" is invalid'];
    }
}
