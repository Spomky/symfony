CHANGELOG
=========

8.3
---

 * Deprecate `TokenManager`, pass a `TokenProviderInterface` of `symfony/security-oauth` to `GmailApiTransport` instead
 * Add the `$pool` and `$lockFactory` arguments to `GmailTransportFactory`

8.2
---

 * Add the `gmail+api` transport, using the Gmail API with OAuth2 service account authentication

4.4.0
-----

 * [BC BREAK] Renamed and moved `Symfony\Component\Mailer\Bridge\Google\Smtp\GmailTransport`
   to `Symfony\Component\Mailer\Bridge\Google\Transport\GmailSmtpTransport`.

4.3.0
-----

 * Added the bridge
