# Spring Boot Starter for CONTEXA

**OSS starter entry point for the CONTEXA runtime control core**

This module is the Spring Boot starter for the open-source CONTEXA core.
It brings the OSS modules onto the classpath and activates the auto-configuration path used by `@EnableAISecurity`.

## Coordinates

Gradle:
```gradle
dependencies {
    implementation "ai.ctxa:spring-boot-starter-contexa:0.3.0"
}
```

Maven:
```xml
<dependency>
    <groupId>ai.ctxa</groupId>
    <artifactId>spring-boot-starter-contexa</artifactId>
    <version>0.3.0</version>
</dependency>
```

Contexa 0.3.0 requires Java 17 or later and Spring Boot 4.x. Add `spring-boot-starter-security` and the Spring AI model
and vector-store starters you use next to it; the [root README](../README.md#get-started) lists the rest.

## What it brings in

The starter is wired from the OSS repository modules:

- `contexa-core`
- `contexa-identity`
- `contexa-iam`
- `contexa-common`
- `contexa-autoconfigure`

## Minimal activation

```java
@SpringBootApplication
@EnableAISecurity
public class MyApplication {

    public static void main(String[] args) {
        SpringApplication.run(MyApplication.class, args);
    }
}
```

## Default bootstrap path

If the application does not define a custom `PlatformConfig` bean, `AiSecurityConfiguration` creates one through
`IdentityDslRegistry`. What it declares depends on the security mode:

- `SANDBOX` (default) builds no main chain, so your application keeps its own sign-in. Only the sign-in of the console's
  administrators under `/contexa/admin` is declared: form login, then `passkey(...)` or `ott(...)` with
  `requiredFactors(1)`, and `session(...)`.
- `FULL` declares `global(...)`, `mfa(...)` with form login as the primary factor, `passkey(...)`, `ott(...)` and
  `requiredFactors(1)`, and `session(...)`. With `contexa.bridge.ownership=HOST_OWNED` the console's sign-in is declared
  as well.

## Deploying behind an API Gateway or BFF

When using this starter in cloud microservices with OIDC/JWT behind an API Gateway or BFF:

- Forward `User-Agent` and trusted `X-Forwarded-For` consistently across every gateway/BFF hop, list those hops in `contexa.security.tiered.security.trusted-proxies`, and set `server.request.header.forwarded.strategy=framework` (Spring Boot 4.2) or `server.forward-headers-strategy=framework` (4.0 and 4.1) on downstream services, so that `contextBindingHash` stays consistent for `ALLOW` reuse and `challenge-hold` step-up verification.
- Set gateway/BFF response timeouts above `contexa.security.zerotrust.agent.flight.wait` (default `40s`) on routes that call `@Protectable(sync = true)` or high-risk methods.
- Set a unique `spring.application.name` per microservice for `ctxa:<name>:*` Redis key isolation in `distributed` mode (`contexa.namespace`, when set, takes its place). When only Contexa uses Redis, Contexa automatically excludes Spring Boot's auto-configured `redis` Actuator health indicator so a Redis outage does not fail host `/actuator/health` probes (it is kept when `management.health.redis.enabled` is set or a health group names `redis`).
- Behind Spring Cloud Gateway 5.1.0, configure `trusted-proxies` and set `forwarded.enabled=false` when using `X-Forwarded-*`. On Spring Boot 4.2.0 routes using `StripPrefix`, set `server.request.header.forwarded.use-prefix=true` on the downstream service (only behind a trusted proxy) so generated MFA pages include the stripped prefix when loading `/js/contexa-mfa-sdk.js`.
- On Windows with Java 21 to 23, do not turn virtual threads on (they can end the JVM there, JDK-8335362). Contexa leaves `spring.threads.virtual.enabled` to the application; `0.3.0` turned it on by itself, so set it to `false` with that release.
- Configure sticky sessions for `distributed` `SESSION`/MFA flows without an external session store, and under `FULL` handle `503` (`Retry-After`) during concurrent `CHALLENGE` initialization (`contexa.security.zerotrust.challenge.lock-wait-time=PT0S` by default).

See [Deploying behind an API Gateway or BFF](../README.md#deploying-behind-an-api-gateway-or-bff-cloud--microservices) and [Operational & Identity DSL Notes (`0.3.0`)](../README.md#operational--identity-dsl-notes-030) in the root README for full details (including `requiredFactors`, `securityContextRepository` precedence, `MfaPasskeyRegistrationPathValidator` startup log, and unwired `0.3.0` properties).

## What this starter does not claim

This starter does not, by itself, document or ship:

- enterprise-only operation planes
- commercial benchmark publication workflows
- a standalone external admin SaaS surface

Those surfaces belong outside the OSS starter unless the relevant code exists in this repository.

## Further reading

- Root repository: `https://github.com/contexa-security/contexa`
- Public docs: `https://docs.ctxa.ai`
- Architecture reference: `https://docs.ctxa.ai/en/docs/reference/architecture/overview`