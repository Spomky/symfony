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
use Symfony\Component\Security\OAuth\Exception\LogicException;
use Symfony\Component\Security\OAuth\Grant\TokenExchangeGrant;
use Symfony\Component\Security\OAuth\Tests\Fixtures\TokenSource;

class TokenExchangeGrantTest extends TestCase
{
    private const TOKEN_ENDPOINT = 'https://as.example.com/token';

    public function testHasTheGrantTypeOfRfc8693()
    {
        $this->assertSame('urn:ietf:params:oauth:grant-type:token-exchange', TokenExchangeGrant::GRANT_TYPE);
        $this->assertSame(TokenExchangeGrant::GRANT_TYPE, (new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT))->getGrantType());
    }

    public function testNamesTheTokenTypesOfRfc8693()
    {
        $this->assertSame([
            'urn:ietf:params:oauth:token-type:access_token',
            'urn:ietf:params:oauth:token-type:refresh_token',
            'urn:ietf:params:oauth:token-type:id_token',
            'urn:ietf:params:oauth:token-type:saml1',
            'urn:ietf:params:oauth:token-type:saml2',
            'urn:ietf:params:oauth:token-type:jwt',
        ], [
            TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
            TokenExchangeGrant::TOKEN_TYPE_REFRESH_TOKEN,
            TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN,
            TokenExchangeGrant::TOKEN_TYPE_SAML1,
            TokenExchangeGrant::TOKEN_TYPE_SAML2,
            TokenExchangeGrant::TOKEN_TYPE_JWT,
        ]);
    }

    public function testSendsTheSubjectTokenAndItsType()
    {
        $grant = new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT);

        $this->assertSame(['subject_token' => 'subject-1', 'subject_token_type' => TokenExchangeGrant::TOKEN_TYPE_JWT], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testSendsTheActorTokenTheRequestedTokenTypeTheScopesTheAudiencesTheResourcesAndTheOtherParameters()
    {
        $grant = new TokenExchangeGrant(
            new TokenSource('subject-1'),
            TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
            ['read', 'write'],
            ['backend', 'https://api.example.com'],
            ['https://a.example.com/', 'urn:example:b'],
            TokenExchangeGrant::TOKEN_TYPE_JWT,
            new TokenSource('actor-1'),
            TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN,
            ['tenant' => ['acme', 'globex'], 'options' => '{"userProject":"123"}'],
        );

        $this->assertSame([
            'subject_token' => 'subject-1',
            'subject_token_type' => TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
            'actor_token' => 'actor-1',
            'actor_token_type' => TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN,
            'requested_token_type' => TokenExchangeGrant::TOKEN_TYPE_JWT,
            'scope' => 'read write',
            'audience' => ['backend', 'https://api.example.com'],
            'resource' => ['https://a.example.com/', 'urn:example:b'],
            'tenant' => ['acme', 'globex'],
            'options' => '{"userProject":"123"}',
        ], $grant->getParameters(self::TOKEN_ENDPOINT));
    }

    public function testReadsEachSourceOnceForEachRequest()
    {
        $subject = new TokenSource('subject-1');
        $actor = new TokenSource('actor-1');
        $grant = new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, $actor, TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN);

        $this->assertSame(0, $subject->reads + $actor->reads);

        $first = $grant->getParameters(self::TOKEN_ENDPOINT);
        $this->assertSame([1, 1], [$subject->reads, $actor->reads]);

        $subject->token = 'subject-2';
        $actor->token = 'actor-2';
        $second = $grant->getParameters(self::TOKEN_ENDPOINT);

        $this->assertSame(['subject-1', 'actor-1'], [$first['subject_token'], $first['actor_token']]);
        $this->assertSame(['subject-2', 'actor-2'], [$second['subject_token'], $second['actor_token']]);
        $this->assertSame([2, 2], [$subject->reads, $actor->reads]);
    }

    public function testItsStableParametersHoldAHashOfEachTokenInPlaceOfTheTokens()
    {
        $subject = new TokenSource('subject-1');
        $actor = new TokenSource('actor-1');
        $grant = new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, ['read'], ['backend'], ['https://api.example.com/'], TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN, $actor, TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN, ['tenant' => 'acme']);

        $stable = $grant->getStableParameters(self::TOKEN_ENDPOINT);

        $this->assertSame([
            'subject_token' => ['sha256' => hash('sha256', 'subject-1')],
            'subject_token_type' => TokenExchangeGrant::TOKEN_TYPE_JWT,
            'actor_token' => ['sha256' => hash('sha256', 'actor-1')],
            'actor_token_type' => TokenExchangeGrant::TOKEN_TYPE_ID_TOKEN,
            'requested_token_type' => TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN,
            'scope' => 'read',
            'audience' => ['backend'],
            'resource' => ['https://api.example.com/'],
            'tenant' => 'acme',
        ], $stable);
        $this->assertStringNotContainsString('subject-1', json_encode($stable, \JSON_THROW_ON_ERROR));
        $this->assertStringNotContainsString('actor-1', json_encode($stable, \JSON_THROW_ON_ERROR));
        $this->assertSame([1, 1], [$subject->reads, $actor->reads]);
    }

    public function testItsStableParametersStayTheSameForTheSameTokens()
    {
        $first = new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('actor-1'), TokenExchangeGrant::TOKEN_TYPE_JWT);
        $second = new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('actor-1'), TokenExchangeGrant::TOKEN_TYPE_JWT);

        $this->assertSame($first->getStableParameters(self::TOKEN_ENDPOINT), $second->getStableParameters(self::TOKEN_ENDPOINT));
    }

    public function testItsStableParametersChangeWhenTheSourceGivesANewToken()
    {
        $subject = new TokenSource('subject-1');
        $actor = new TokenSource('actor-1');
        $grant = new TokenExchangeGrant($subject, TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, $actor, TokenExchangeGrant::TOKEN_TYPE_JWT);

        $stable = [json_encode($grant->getStableParameters(self::TOKEN_ENDPOINT), \JSON_THROW_ON_ERROR)];
        $subject->token = 'subject-2';
        $stable[] = json_encode($grant->getStableParameters(self::TOKEN_ENDPOINT), \JSON_THROW_ON_ERROR);
        $actor->token = 'actor-2';
        $stable[] = json_encode($grant->getStableParameters(self::TOKEN_ENDPOINT), \JSON_THROW_ON_ERROR);

        $this->assertCount(3, array_unique($stable));
    }

    public function testAParameterNeitherHidesTheHashOfATokenNorPassesForIt()
    {
        $hash = hash('sha256', 'carol');
        $grants = [
            new TokenExchangeGrant(new TokenSource('alice'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, ['sha256' => $hash]),
            new TokenExchangeGrant(new TokenSource('bob'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, ['sha256' => $hash]),
            new TokenExchangeGrant(new TokenSource('carol'), TokenExchangeGrant::TOKEN_TYPE_JWT),
            new TokenExchangeGrant(new TokenSource('carol'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, ['sha256' => $hash]),
            new TokenExchangeGrant(new TokenSource('carol'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, ['actor' => $hash]),
            new TokenExchangeGrant(new TokenSource('carol'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('carol'), TokenExchangeGrant::TOKEN_TYPE_JWT),
        ];

        $stable = array_map(static fn (TokenExchangeGrant $grant): string => json_encode($grant->getStableParameters(self::TOKEN_ENDPOINT), \JSON_THROW_ON_ERROR), $grants);

        $this->assertCount(6, array_unique($stable));
    }

    #[DataProvider('provideEmptyTokens')]
    public function testRefusesAnEmptyToken(string $subjectToken, string $actorToken, string $method, string $name)
    {
        $grant = new TokenExchangeGrant(new TokenSource($subjectToken), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource($actorToken), TokenExchangeGrant::TOKEN_TYPE_JWT);

        $this->expectException(LogicException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" source of an OAuth2 token exchange gave an empty token.', $name));

        $grant->$method(self::TOKEN_ENDPOINT);
    }

    public static function provideEmptyTokens(): iterable
    {
        foreach (['getParameters', 'getStableParameters'] as $method) {
            yield 'an empty subject token, '.$method => ['', 'actor-1', $method, 'subject_token'];
            yield 'an empty actor token, '.$method => ['subject-1', '', $method, 'actor_token'];
        }
    }

    public function testRefusesAnActorTokenWithoutItsType()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "actor_token_type" of an OAuth2 token exchange is required with an actor token (RFC 8693, Section 2.1).');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('actor-1'));
    }

    public function testRefusesAnActorTokenTypeWithoutAnActorToken()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "actor_token_type" of an OAuth2 token exchange cannot be given without an actor token (RFC 8693, Section 2.1).');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, TokenExchangeGrant::TOKEN_TYPE_ACCESS_TOKEN);
    }

    #[DataProvider('provideTokenTypesThatAreNoAbsoluteUri')]
    public function testRefusesATokenTypeThatIsNoAbsoluteUri(string $subjectTokenType, ?string $requestedTokenType, ?string $actorTokenType, string $name, string $value)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" of an OAuth2 token exchange must be an absolute URI, such as "urn:ietf:params:oauth:token-type:access_token", got "%s" (RFC 8693, Section 3).', $name, $value));

        new TokenExchangeGrant(new TokenSource('subject-1'), $subjectTokenType, [], [], [], $requestedTokenType, null === $actorTokenType ? null : new TokenSource('actor-1'), $actorTokenType);
    }

    public static function provideTokenTypesThatAreNoAbsoluteUri(): iterable
    {
        foreach (['the short name' => 'jwt', 'an empty string' => '', 'a relative reference' => '/token-type/jwt', 'a fragment' => 'https://example.com/token-types#jwt', 'a scheme starting with a digit' => '1urn:jwt'] as $case => $value) {
            yield 'subject_token_type, '.$case => [$value, null, null, 'subject_token_type', $value];
            yield 'requested_token_type, '.$case => [TokenExchangeGrant::TOKEN_TYPE_JWT, $value, null, 'requested_token_type', $value];
            yield 'actor_token_type, '.$case => [TokenExchangeGrant::TOKEN_TYPE_JWT, null, $value, 'actor_token_type', $value];
        }
    }

    /**
     * The token type Google's Security Token Service reads for an AWS signed request is none of RFC 8693, Section 3.
     */
    public function testAcceptsATokenTypeOfAnotherSpecification()
    {
        $grant = new TokenExchangeGrant(new TokenSource('subject-1'), 'urn:ietf:params:aws:token-type:aws4_request', [], [], [], 'urn:ietf:params:oauth:token-type:access_boundary_intermediary_token', new TokenSource('actor-1'), 'https://example.com/token-types/badge');

        $parameters = $grant->getParameters(self::TOKEN_ENDPOINT);

        $this->assertSame(['urn:ietf:params:aws:token-type:aws4_request', 'urn:ietf:params:oauth:token-type:access_boundary_intermediary_token', 'https://example.com/token-types/badge'], [$parameters['subject_token_type'], $parameters['requested_token_type'], $parameters['actor_token_type']]);
    }

    #[DataProvider('provideInvalidAudiences')]
    public function testRefusesAnAudienceThatIsNoNonEmptyString(mixed $audience)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The audiences of an OAuth2 token exchange must be non-empty strings (RFC 8693, Section 2.1).');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], ['backend', $audience]);
    }

    public static function provideInvalidAudiences(): iterable
    {
        yield 'an empty string' => [''];
        yield 'an integer' => [42];
        yield 'null' => [null];
    }

    public function testRejectsAResourceThatIsNoAbsoluteUriWithoutFragment()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 resource "https://api.example.com/#v1" is invalid');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], ['https://api.example.com/#v1']);
    }

    public function testRejectsAScopeTheRfcDoesNotAllow()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The OAuth2 scope "read write" is invalid');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, ['read write']);
    }

    #[DataProvider('provideParametersSetElsewhere')]
    public function testRefusesAParameterSetElsewhere(string $name)
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage(\sprintf('The "%s" parameter of an OAuth2 token request is set by the grant, the token endpoint or the client authentication.', $name));

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, [$name => 'value']);
    }

    public static function provideParametersSetElsewhere(): iterable
    {
        foreach (['grant_type', 'client_id', 'client_secret', 'client_assertion', 'client_assertion_type', 'subject_token', 'subject_token_type', 'actor_token', 'actor_token_type', 'requested_token_type', 'audience', 'resource', 'scope'] as $name) {
            yield $name => [$name];
        }
    }

    public function testRefusesAParameterThatIsNoStringNorListOfStrings()
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('The "options" parameter of an OAuth2 token request must be a string or a list of strings, got "array".');

        new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, null, null, ['options' => ['userProject' => '123']]);
    }

    /**
     * The sources are replaced by a SensitiveParameterValue in the arguments of a stack trace, which PHP only records with zend.exception_ignore_args off.
     */
    public function testKeepsTheSourcesOutOfStackTraces()
    {
        $ignoreArgs = ini_set('zend.exception_ignore_args', '0');

        try {
            try {
                new TokenExchangeGrant(new TokenSource('subject-1'), TokenExchangeGrant::TOKEN_TYPE_JWT, [], [], [], null, new TokenSource('actor-1'));
                $this->fail('The grant must refuse an actor token without its type.');
            } catch (InvalidArgumentException $e) {
                $constructor = $e->getTrace()[0];
            }

            try {
                (new TokenExchangeGrant(new TokenSource(''), TokenExchangeGrant::TOKEN_TYPE_JWT))->getParameters(self::TOKEN_ENDPOINT);
                $this->fail('The grant must refuse an empty subject token.');
            } catch (LogicException $e) {
                $read = $e->getTrace()[0];
            }
        } finally {
            ini_set('zend.exception_ignore_args', $ignoreArgs);
        }

        $this->assertSame([TokenExchangeGrant::class, '__construct'], [$constructor['class'], $constructor['function']]);
        $this->assertInstanceOf(\SensitiveParameterValue::class, $constructor['args'][0]);
        $this->assertSame(TokenExchangeGrant::TOKEN_TYPE_JWT, $constructor['args'][1]);
        $this->assertInstanceOf(\SensitiveParameterValue::class, $constructor['args'][6]);
        $this->assertSame([TokenExchangeGrant::class, 'read'], [$read['class'], $read['function']]);
        $this->assertInstanceOf(\SensitiveParameterValue::class, $read['args'][0]);
    }
}
