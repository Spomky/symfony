CHANGELOG
=========

8.3
---

 * Add the component
 * Add `ClientAuthenticationInterface` and its `ClientSecretBasic`, `ClientSecretPost`, `ClientSecretJwt`, `PrivateKeyJwt`, `TlsClientAuth`, `SelfSignedTlsClientAuth` and `NoClientAuthentication` implementations, and `DpopProofFactory`, in favor of the ones `symfony/security-http` deprecates
 * Add `IssuerProviderInterface`, for `PrivateKeyJwt` and `ClientSecretJwt` to name the issuer as the audience of their assertion
 * Add `AccessTokenTypeInterface` and its `BearerTokenType` and `DpopTokenType` implementations
 * Add `TokenEndpoint`, which requests an `AccessToken` with a `GrantInterface`, and the `ClientCredentialsGrant` and `JwtBearerGrant` implementations
 * Add `TokenRequestException` and `InvalidTokenResponseException`, which carry the response of the token endpoint
 * Add `TokenProviderInterface` and `TokenProvider`, which keeps the access tokens of a client, without their refresh token, in a cache pool shared by every instance and, with a lock factory, renews them before they expire, and `BoundTokenTypeInterface`, which `DpopTokenType` implements
 * Add `AccessTokenHttpClient`, which presents the access token of a `TokenProviderInterface` on the requests made under a base URI
 * Add `SecurityOAuthBundle` and its `security_oauth` configuration, which declares OAuth clients and the HTTP clients presenting their access tokens, and `AccessTokenTypeFactoryInterface`, `ClientAuthenticationFactoryInterface` and `GrantFactoryInterface`, autoconfigured with the `security_oauth.access_token_type_factory`, `security_oauth.client_authentication_factory` and `security_oauth.grant_factory` tags
 * Add `RefreshTokenGrant`, which presents the refresh token of a `RefreshTokenStoreInterface`, where `TokenProvider` saves the one the server issues in its place, and which `TokenProvider` takes only with a lock factory, presenting the refresh token under the lock
 * Add `TokenEndpoint::requestDeviceAuthorization()`, which returns a `DeviceAuthorization`, and `DeviceCodeGrant`, for the device authorization grant of RFC 8628
 * Add `TokenExchangeGrant`, for the token exchange grant of RFC 8693, which reads its subject token and its actor token from a `TokenSourceInterface` for each request
 * Accept the issuer identifier as a string in `PrivateKeyJwt` and `ClientSecretJwt`
 * Deprecate not passing an issuer to `PrivateKeyJwt` and `ClientSecretJwt`, whose assertion then names the token endpoint, which RFC 10070 forbids
 * Add `AuthorizationServerMetadata`, which `TokenEndpoint` and a `security_oauth` client without `token_endpoint` read their endpoints from (RFC 8414)
