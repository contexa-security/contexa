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

If the application does not define a custom `PlatformConfig` bean, `AiSecurityConfiguration` creates one through `IdentityDslRegistry`.
The current OSS default path includes:

- `global(...)`
- `mfa(...)` with `requiredFactors(1)`
- `passkey(...)`
- `ott(...)`
- `session(...)`
- `build()`

## Deploying behind an API Gateway or BFF

When using this starter in cloud microservices with OIDC/JWT behind an API Gateway or BFF:

- Forward `User-Agent` and trusted `X-Forwarded-For` consistently across every gateway/BFF hop (with `server.forward-headers-strategy=framework` on downstream services) so `contextBindingHash` stays consistent for `ALLOW` reuse and `challenge-hold` step-up verification.
- Set gateway/BFF response timeouts to at least `15–30 s` on routes backed by `@Protectable(sync = true)` to accommodate cold multi-layer LLM decisions and upstream provider retries.
- Set a unique `spring.application.name` per microservice for `ctxa:<app>:*` Redis key isolation in `distributed` mode. When only Contexa uses Redis, Contexa automatically excludes Spring Boot's auto-configured `redis` Actuator health indicator so a Redis outage does not fail host `/actuator/health` probes (set `management.health.redis.enabled=true` to keep it).
- Behind Spring Cloud Gateway 5.1.0, configure `trusted-proxies` and disable `forwarded.enabled=false` when using `X-Forwarded-*`. On Spring Boot 4.2.0 routes using `StripPrefix`, set `server.request.header.forwarded.use-prefix=true` on the downstream service (only behind a trusted proxy) so generated MFA pages include the stripped prefix when loading `/js/contexa-mfa-sdk.js`.
- Use Linux JDK `21.0.13+` (avoid Windows Oracle JDK `21.0.7` with virtual threads), configure sticky sessions for `distributed` `SESSION`/MFA flows without an external session store, and handle `503` (`Retry-After`) during concurrent `CHALLENGE` initialization (`contexa.security.zerotrust.challenge.lock-wait-time=PT0S` by default).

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
- Architecture reference: `https://docs.ctxa.ai/docs/reference/architecture/overview.html`