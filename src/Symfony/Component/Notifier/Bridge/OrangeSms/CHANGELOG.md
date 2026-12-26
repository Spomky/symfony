CHANGELOG
=========

8.3
---

 * [BC BREAK] Refuse the `ssl=false` DSN option unless the host is a loopback one, such as `localhost`
 * Add the `$tokenProvider` argument to `OrangeSmsTransport`, and the `$pool` and `$lockFactory` arguments to `OrangeSmsTransportFactory`
 * Invalidate the access token of the token provider when the API answers a 401

8.2
---

 * Add the `ssl` DSN option to send requests over plain HTTP

6.2
---

 * Use `SmsMessage->from` when defined

6.1
---

 * Add the bridge
