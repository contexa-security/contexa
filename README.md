<p align="center">
  <img src="logo.jpg" alt="Contexa" width="400" />
</p>

<p align="center">
  <strong>AI-native runtime security for Spring Boot: decide what a signed-in user may do, request by request.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License"/></a>
  <a href="https://central.sonatype.com/artifact/ai.ctxa/spring-boot-starter-contexa/0.6.0"><img src="https://img.shields.io/badge/maven--central-v0.6.0-orange.svg" alt="Maven Central 0.6.0"/></a>
  <a href="https://openjdk.org/"><img src="https://img.shields.io/badge/Java-17%2B-orange.svg" alt="Java 17 or later"/></a>
  <a href="https://spring.io/projects/spring-boot"><img src="https://img.shields.io/badge/Spring%20Boot-4.x-green.svg" alt="Spring Boot 4.x"/></a>
</p>

## What is Contexa?

A login proves who someone is. A role says what they may access. Neither tells you whether the person using the account is its owner doing their own work, or someone who stole the account, or an insider using a legitimate permission for another purpose.

Contexa is an open-source Spring Boot library that closes this gap. For requests to a protected method, it asks an AI model whether the account's owner is doing their own work right now. It weighs the session so far, how the request differs from the user's usual behavior, company records and earlier decisions. It stores the answer as a **decision** and applies it to that user's requests: let them continue, ask for another verification, or stop them. A decision in force is reused instead of asking again.

- **Added to an application you already have.** Your login and your roles stay as they are. In your code you add the starter, `@EnableAISecurity` and `@Protectable` on the methods to protect; Contexa also needs Spring Security, a PostgreSQL database of its own and an AI model ([Get started](#get-started)).
- **No policy rules to write for the decision.** The AI model chooses the action from the facts of the request; your authorization policies still apply.
- **Out of the request path for most calls.** For an asynchronous method the model runs on a background thread, and its decision applies from a later request. Some calls are decided inside the request and wait: `@Protectable(sync = true)`, high-risk methods (`exportSensitive`, `privileged`, delete and export actions) and agent requests that no stored decision answers. A call for a sensitive resource can also be held, for example after the session's address or browser changed.
- **Explainable.** Every decision the analysis reaches is written to a hash-chained, signed audit record (set `contexa.security.evidence.signing.keys`, or the signatures cannot be verified after a restart), and for a sample of the model's decisions the exact prompt it received is sealed as evidence for later review.
- **Covers AI agents.** Requests from agents are told apart from people's requests and decided separately.

### The same permission, three outcomes

An employee is allowed to read settlement documents. The login and the role are the same in each case:

| What happens | What Contexa weighs | Decision |
|---|---|---|
| Reads the records of an assigned settlement task | Fits the task and the user's recent activity | `ALLOW` |
| Starts opening unrelated customer records | Behavior differs from the user's usual work | `CHALLENGE`: asks for MFA again |
| Keeps going after failing the check | Evidence of continued misuse | `BLOCK`: stopped until an administrator releases it |

The scenario is illustrative: the decision always depends on the context that is supplied, the configured policies, the model's analysis and the enforcement mode.

## The five decisions

| Decision | Meaning | HTTP status | Valid for |
|---|---|---|---|
| `ALLOW` | Continue as usual | 200 | 15 min (`contexa.security.zerotrust.allow-validity`), then back to pending analysis |
| `CHALLENGE` | Step-up authentication (MFA) is required | 401 (agents and service clients: 403; browser navigation: 302) | 30 min, or until MFA is passed; 60 s when no model decided it (a person's `sync = true` call gets `503` then) |
| `ESCALATE` | The analysis could not settle. Kept only with `contexa.security.tiered.layer2.allow-escalate-final-action=true`; otherwise it ends as `CHALLENGE` | 423 | 5 min |
| `BLOCK` | Refused until an administrator releases it | 403 | Until released |
| `PENDING_ANALYSIS` | No decision stored yet: an asynchronous method runs and is analyzed; calls that must be decided first wait | request passes | Until a decision is stored |

The table shows the behavior when enforcement is on. The stricter decision wins: a weaker new decision is not stored while a stricter one is in force. A call that must be decided before it runs is answered like this when there is no verdict:

- **No verdict in time** (`contexa.security.zerotrust.agent.flight.wait`, default 40 s) or no room to analyze: a person gets `503` `ZERO_TRUST_PENDING_ANALYSIS` with `Retry-After: 10` and nothing is kept on the user, an agent `429` with `Retry-After`. A restriction already in force still answers.
- **The analysis fails**, for example on a model error: a person's `sync = true` call gets the same `503`. For an agent, and for an asynchronous method, a `CHALLENGE` is kept for 60 s.
- **The decision store does not answer:** a person's method runs, unless a restriction can still be read, or the resource is sensitive and its method policies cannot be read either (`401`). An agent gets `429`.
- **The same `sync = true` method is called again within one request** inside `contexa.security.zerotrust.protectable.rapid-reentry-window-ms` (default 5 s): `503`.

## How it works

```mermaid
flowchart LR
    A[Signed-in request] --> B[Apply the stored decision]
    B -->|allowed| C[Your protected method]
    B -->|CHALLENGE, ESCALATE or BLOCK| X[Verification or refusal]
    C -. analysis event .-> D[AI analysis:<br/>session, behavior, records, history]
    D --> E[Decision and audit evidence]
    E --> F[(Decision store)]
    F -. read on the next request .-> B
```

For an asynchronous method the request path only reads the stored decision and does not wait for the model: the analysis runs in the background, in order within one user session and in parallel across sessions, and the two meet at the decision store. Calls that must be decided first wait for it, as described above. Analysis is triggered by `@Protectable` calls (and by the OpenID AuthZEN evaluation API, off by default). A sign-in, with or without MFA, is not analyzed, and neither is an ordinary URL request that is not a protected method. Read [How Contexa Works](https://docs.ctxa.ai/en/docs/reference/architecture/overview) for the details.

## Get started

**You need:** Java 17+, Spring Boot **4.x** (any 4.x line; Spring Boot 3 does not start, and Spring Boot 5 is not supported yet; neither are Spring AOT processing and native images), a PostgreSQL database with the pgvector extension that is dedicated to Contexa, and an AI model for chat and for embeddings: [the Contexa model](#the-contexa-model) on your own graphics card, with a local [Ollama](https://ollama.com) for the embeddings. Without such a card, a general model in Ollama, or OpenAI, serves both; Anthropic can serve chat, with OpenAI or Ollama for the embeddings.

### Fastest: the CLI

In your Spring Boot project (or an empty folder, which gets a sample application):

```bash
curl -fsSL https://install.ctxa.ai/install.sh | sh      # Windows: irm https://install.ctxa.ai/install.ps1 | iex
contexa init
```

[`contexa init`](https://github.com/contexa-security/contexa-cli) asks which AI model to use, prepares a local PostgreSQL with pgvector and the model, adds the dependencies, `@EnableAISecurity` and the settings to your project, checks that everything resolves, and offers to start the application. `contexa reset` undoes it.

### The Contexa model

Contexa publishes a model trained for its decisions, [contexa/contexa-community-4b](https://huggingface.co/contexa/contexa-community-4b). It runs on your own computer or server, so no request data leaves it. With an NVIDIA graphics card of 8 GB or more and Docker, or an Apple Silicon Mac with 16 GB or more and Ollama, one command in your project installs it, starts the model server and writes the settings:

```bash
contexa model install
contexa model verify
```

If a condition is not met, the command names it and changes nothing. Use inside your own company, business use included, is free of charge under the [PolyForm Internal Use License 1.0.0](https://polyformproject.org/licenses/internal-use/1.0.0); Contexa itself is under the Apache License 2.0. Details: [Installing and managing the Contexa model](https://docs.ctxa.ai/en/docs/install/installation-guide#cli-model).

### By hand

**1. Add the dependencies.** The starter brings the five Contexa modules; add Spring Security and the Spring AI model and vector-store starters you use next to it. The starter brings neither `spring-boot-starter-security` nor `spring-security-config` (other Spring Security libraries do come with it), so that adding it alone changes nothing in your application. Contexa runs on the servlet stack and brings it: Spring Boot starts an application written for WebFlux on it as well, unless the application sets `spring.main.web-application-type=reactive`, and with that setting or with functional routes Contexa refuses to start. WebFlux is not supported.

```gradle
dependencies {
    implementation 'ai.ctxa:spring-boot-starter-contexa:0.6.0'
    implementation 'org.springframework.boot:spring-boot-starter-security'
    implementation platform('org.springframework.ai:spring-ai-bom:2.1.0')
    implementation 'org.springframework.ai:spring-ai-starter-model-openai'    // the Contexa model: its server speaks the OpenAI API
    implementation 'org.springframework.ai:spring-ai-starter-model-ollama'    // the embeddings
    implementation 'org.springframework.ai:spring-ai-starter-vector-store-pgvector'
}
```

<details>
<summary>Maven</summary>

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>org.springframework.ai</groupId>
            <artifactId>spring-ai-bom</artifactId>
            <version>2.1.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>
<dependencies>
    <dependency>
        <groupId>ai.ctxa</groupId>
        <artifactId>spring-boot-starter-contexa</artifactId>
        <version>0.6.0</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-model-openai</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-model-ollama</artifactId>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-vector-store-pgvector</artifactId>
    </dependency>
</dependencies>
```

</details>

**2. Turn Contexa on.** With only the dependency, Contexa stays off and your application runs as before. The annotation turns it on; without a mode your application keeps its own sign-in.

```java
@SpringBootApplication
@EnableAISecurity   // io.contexa.contexacommon.annotation.EnableAISecurity
public class MyApplication {
    public static void main(String[] args) {
        SpringApplication.run(MyApplication.class, args);
    }
}
```

**3. Configure.** Contexa needs a database of its own (it creates its tables there at the first start) and an AI model. This example uses the Contexa model and the embedding model at the addresses where `contexa model install` starts them; the command runs once for a computer, in any Spring Boot project. On a card of 16 GB or more the embeddings are at port `11434`.

```yaml
contexa:
  security:
    zerotrust:
      mode: SHADOW             # analyze and record decisions without applying them
    tiered:
      llm:
        layer1:
          model: contexa-l1    # the name the model server gives the model
        layer2:
          model: contexa-l1
      layer1:
        open-ai-reasoning-effort: ''   # the model server takes a reasoning effort as the request to think first
      layer2:
        open-ai-reasoning-effort: ''
  datasource:                  # the dedicated Contexa database, not your application's
    url: jdbc:postgresql://localhost:5432/contexa
    username: contexa
    password: ${CONTEXA_DB_PASSWORD}
  llm:
    selection:
      chat:
        mode: dynamic-priority
        priority: openai       # the connection to the model server below
      embedding:
        mode: fixed
        priority: ollama
    model-capabilities:
      openai:
        max-completion-token-patterns: contexa-.*
    gate:
      servers:
        contexa-model:
          base-url: http://127.0.0.1:18100/v1
          max-concurrent: 4    # the requests the model server takes at once
          one-model-at-a-time: false
    embedding:
      ollama:
        dedicated-runtime-enabled: true
        base-url: http://127.0.0.1:52434
        model: bge-m3
spring:
  ai:
    openai:
      base-url: http://127.0.0.1:18100/v1
      api-key: contexa-local   # the local model server checks no key
      chat:
        options:
          model: contexa-l1
```

For OpenAI, Anthropic or a general model in Ollama, see [AI model settings](https://docs.ctxa.ai/en/docs/install/configuration/ai).

**4. Protect a method.**

```java
@Service
public class OrderService {

    @Protectable   // io.contexa.contexacommon.annotation.Protectable
    public Order getOrder(Long orderId) {
        return orderRepository.findById(orderId).orElseThrow();
    }
}
```

Under `SHADOW` and `ENFORCE` a request that calls the method needs a signed-in user: a Spring Security `Authentication`, or, for an application that signs in without Spring Security, a `ContexaSubjectResolver` bean or a `ContexaSubject` in the request attribute `ctxa.subject`; without one the call is refused with an `AccessDeniedException`. An application whose Spring Security principal is an object only it knows (not a `UserDetails`, a `Principal`, a text or an OAuth2 user) declares a `ContexaSubjectMapper` bean that names the user; in `ENFORCE` a call of a user nobody names is answered with `403`. A call on a thread that holds neither a user nor a request, such as a scheduled job, runs and is recorded. Run the application, call the method as a signed-in user, and look for `[IamSeedData] OSS schema provenance verified.` in the startup log. The starter brings Spring Boot Actuator: with `management.endpoints.web.exposure.include=health,contexacapabilities`, `GET /actuator/contexacapabilities` shows which parts are ready, to whom your access rules let through. Details: [Getting started](https://docs.ctxa.ai/en/get-started).

### First sign-in and one-time codes (where Contexa provides the sign-in)

Contexa provides the sign-in of its admin console in every mode, and your users' sign-in under `FULL`.

- **First sign-in:** a first start on a database without user accounts adds sample accounts (`admin`, `manager`, `developer`, `user`, `finance`, all with the password `1111`) and says so in the start log. `contexa.iam.seed.accounts.enabled=false` leaves them out; so does `contexa.iam.seed.admin.password` with that property unset, and then only that administrator is created. Sign in at `/contexa/admin/login` as `admin` / `1111` and change the password with "Change password" in the console header.
- **Development:** with a `local`, `dev`, `development` or `test` profile, or without a mail server, the one-time code of the second step is written to the application log, when it is issued, as `[OTT] Sign-in code for ...`, and the code pages say so. Nothing has to be set up. The local mail inbox (Mailpit) the CLI prepares receives the same code (SMTP `127.0.0.1:51025`, mails at http://127.0.0.1:58025).
- **Production:** start without those profiles and set `spring.mail.*` to your mail server (host, port, username, password, and `spring.mail.properties.mail.smtp.auth` / `starttls.enable` as it asks). Codes then go by mail only. The start log says `One-time sign-in codes are mailed through host:port`, or what is wrong and what to set. `contexa.auth.ott.code-to-console=false` makes sure no code is written to the log.

## Choose the modes

Three independent settings decide how Contexa runs:

| Setting | Options | What it decides |
|---|---|---|
| Sign-in ownership | `SANDBOX` (default) / `FULL` | Your application keeps sign-in (Contexa signs in only the administrators of its console), or Contexa provides sign-in and MFA for your users too (`@EnableAISecurity(mode = SecurityMode.FULL)`). `FULL` changes some answers your clients get (sign-in on paths without a URL policy, CSRF on writes, no HTTP Basic or Bearer of your application): read [what changes under `FULL`](https://docs.ctxa.ai/en/docs/install/spring-boot#full-changes) before you choose it |
| Enforcement, `contexa.security.zerotrust.mode` | `SHADOW` / `ENFORCE` (default) / `DISABLED` (`OBSERVE` is read as `DISABLED`) | `SHADOW` analyzes and records only; `ENFORCE` stores and applies decisions |
| Infrastructure, `contexa.infrastructure.mode` | `standalone` (default) / `distributed` | State in memory of one server, or shared through Redis and Kafka. `distributed` needs a single Redis server or Sentinel: Redis Cluster is not supported in this release. `org.redisson:redisson` brings a JCache provider, so an application whose cache goes through JCache sets its cache, for example `spring.cache.type=caffeine`, or names its own provider, for example `spring.cache.jcache.provider=org.ehcache.jsr107.EhcacheCachingProvider` |

**Start with `SHADOW`.** Watch the decisions for your own scenarios, then switch to `ENFORCE`. See [Start Safely with Enforcement Modes](https://docs.ctxa.ai/en/docs/install/shadow-mode).

## Deploying behind an API Gateway or BFF (Cloud & Microservices)

When Contexa runs inside stateless OIDC/JWT microservices behind an API Gateway or Backend-for-Frontend (BFF), check these three operational settings before turning on `ENFORCE`:

- **Propagate `User-Agent` and trusted `X-Forwarded-For` consistently.** Contexa binds session decisions, step-up MFA completion, and cross-session `challenge-hold` isolation to a context fingerprint (`contextBindingHash`) derived from the session/token identifier, client IP, and `User-Agent`. If a gateway or BFF forwards the browser `User-Agent` on some routes but replaces it with an internal HTTP client default (for example `ReactorNetty` or `Java-http-client`) on others—or strips/rewrites `X-Forwarded-For` inconsistently across hops—requests from the same user produce different context hashes, triggering unexpected `401` challenges during an active `challenge-hold` or repeated context-change re-analyses. Propagate the original `User-Agent` and trusted client IP across every gateway/BFF hop, list your gateway and BFF addresses in `contexa.security.tiered.security.trusted-proxies` (Contexa reads `X-Forwarded-For` only from a peer listed there; the list is empty by default), and set `server.forward-headers-strategy=framework` (`server.request.header.forwarded.strategy=framework` on Spring Boot 4.2) so downstream services resolve the same client address.
- **Set gateway and BFF timeouts above the longest wait for a verdict.** Asynchronous `@Protectable` methods normally do not wait for the AI model on the request thread. Calls that must be decided first (`@Protectable(sync = true)`, high-risk methods, agent requests with no decision) are held for up to `contexa.security.zerotrust.agent.flight.wait` (default `40s`): cold two-layer LLM decisions routinely take 5–12 s and upstream LLM provider retries during an outage can take up to ~29 s. Set the response timeout of those routes above that wait, for example `45s` (`spring.cloud.gateway.server.webflux.httpclient.response-timeout` or the equivalent `RestClient`/`WebClient` read timeout).
- **Name every microservice and know how Redis health behaves in `distributed` mode.**
  - Set a distinct `spring.application.name` per microservice (`contexa.namespace`, when set, takes its place). Contexa namespaces all Redis keys under `ctxa:<name>:*`, so services sharing one Redis server keep their decisions, sessions, and blocks isolated while replicas of the same service share state.
  - When `contexa.infrastructure.mode=distributed` is enabled in a host application that does not use Redis itself, Contexa automatically removes Spring Boot's auto-configured `redis` health indicator (both reactive and blocking) from `/actuator/health` so a Contexa Redis outage does not fail your Kubernetes liveness/readiness probes (`503 DOWN`). During such an outage only the restrictions a server has already read and those recorded in the database are enforced; other requests of people proceed without a decision, except calls to sensitive resources whose method policies cannot be read. If your application injects any Redis bean (`RedisConnectionFactory`, `RedisTemplate`, `StringRedisTemplate`, `ReactiveRedisTemplate`, `RedisCacheManager`, Spring Session/Data Redis) or declares its own Redis health indicator, names `redis` in a health group or sets `management.health.redis.enabled` to any value, Contexa leaves the `redis` health untouched. Set `management.health.redis.enabled=true` to keep it explicitly.
- **Spring Cloud Gateway 5.1.0 & Spring Boot 4.2 `X-Forwarded-*` / `StripPrefix` rules.**
  - In Spring Cloud Gateway 5.1.0, `XForwardedHeadersFilter.write()` filters every `X-Forwarded-For` entry through `trustedProxies::isTrusted`. Configure `spring.cloud.gateway.server.webflux.trusted-proxies` for your proxy network ranges and set `spring.cloud.gateway.server.webflux.forwarded.enabled=false` when standardizing on `X-Forwarded-*` (untrusted entries are stripped while trusted-proxy entries are forwarded and restored downstream by `ForwardedHeaderFilter`).
  - When a gateway strips a route prefix (for example `StripPrefix=2` on `/api/dsl/**`), Spring Boot 4.2.0 disables `X-Forwarded-Prefix` handling by default (`server.request.header.forwarded.use-prefix=false`; `server.forward-headers-strategy` is deprecated in favor of `server.request.header.forwarded.strategy=framework` for removal in 4.4.0). Without `server.request.header.forwarded.use-prefix=true` on the downstream service, `request.getContextPath()` remains empty and generated MFA pages request `/js/contexa-mfa-sdk.js` without the gateway prefix (`404` / `ContexaMFA is not defined`). Enable `server.request.header.forwarded.use-prefix=true` **only** behind a trusted gateway or reverse proxy, and keep `server.forward-headers-strategy=framework` configured as well.

### Operational & Identity DSL Notes (`0.6.0`)

- **Virtual threads and Windows:** On Windows, every Java 21, 22 and 23 (including `21.0.13`) can end without a message (`0xC0000005`) when a virtual thread goes on after a wait ([JDK-8335362](https://bugs.openjdk.org/browse/JDK-8335362), fixed in Java 24). Contexa leaves `spring.threads.virtual.enabled` to the application: do not turn it on there. `0.3.0` turned it on by itself on Java 21 or later; with that release set it to `false`. Linux, and Java 24 or later on Windows, are not affected.
- **Distributed `SESSION`, MFA, and WebAuthn without an external session store:** When `contexa.infrastructure.mode=distributed` is used with `StateType.SESSION` (or servlet `HttpSession`-backed MFA/WebAuthn handshakes) and no shared session store such as Spring Session Redis, enable sticky sessions (session affinity) on the load balancer or gateway.
- **Concurrent `CHALLENGE` initialization returns `503`:** `ZeroTrustChallengeFilter` defaults `contexa.security.zerotrust.challenge.lock-wait-time=PT0S` (`lock-lease-time=PT30S`, `busy-retry-after-seconds=3`). Under `FULL`, when parallel API requests from the same user collide while an MFA challenge is being initialized, one caller receives `401` with the challenge and concurrent callers receive `503 Service Unavailable` (under `SANDBOX` no such lock is taken) with a `Retry-After` header rather than duplicating challenge state. Clients should back off and retry using `Retry-After` (or increase `lock-wait-time` if brief queueing is preferred).
- **Passkey-only MFA startup log (`MfaPasskeyRegistrationPathValidator`):** An MFA flow configured with `passkey(...)` and without `ott(...)` still starts up (users who registered passkeys elsewhere can sign in) and intentionally emits one `ERROR`-level advisory log entry from `MfaPasskeyRegistrationPathValidator` at startup.
- **Identity DSL contracts:**
  - `requiredFactors(n)`: when explicitly set (`n > 0`), the specified count applies uniformly to all users, including admin roles. When omitted (`<= 0`, default `-1`), completing MFA takes as many factors as the flow has non-primary steps, for admin roles too: with a single factor step an administrator is signed in after that one. To require two factors, configure two factor steps.
  - `securityContextRepository(...)` in `StateType.SESSION`: when `AISessionSecurityContextRepository` is active on the filter chain, the form and REST adapters (`BaseFormAuthenticationAdapter`, `BaseRestAuthenticationAdapter`) retain `AISessionSecurityContextRepository` so Zero Trust session revocation/refresh cannot be bypassed, ignore a different custom repository passed via DSL, and log a `WARN` message naming the flow and adapter. The passkey sign-in filter always uses the repository of its filter chain and does not read a repository set on the passkey step. In `StateType.OAUTH2`, custom repositories remain applied to the form and REST sign-in filters.
  - Multi-chain ordering (`SecurityFilterChainRegistrar`): flows matching any request (`AnyRequestMatcher`) are placed at `Ordered.LOWEST_PRECEDENCE`; all other flows are ordered at `Ordered.HIGHEST_PRECEDENCE + Math.max(0, flowConfig.getOrder())` (negative orders are clamped to `0` before the offset).
  - Handler precedence: step-level `successHandler` and `failureHandler` take precedence over MFA flow-level handlers.
  - MFA JSON body limit: MFA factor selection JSON payloads exceeding `16 KiB` are rejected with HTTP `400` (`MISSING_FACTOR_PARAMETER`).
- **Reserved / unwired configuration in `0.6.0`:** The following entries exist for compatibility and have no runtime effect in `0.6.0`: `contexa.auth.enable-refresh-token`, `contexa.auth.refresh-rotate-threshold`, `contexa.auth.token-prefix`, `contexa.auth.roles-claim`, `contexa.auth.scopes-claim`, `contexa.auth.token-issuer`, `contexa.auth.factor-selection-type`, and `MfaSettings.validate()` (not invoked automatically).

## What Contexa adds to your JVM

Contexa runs in your application's JVM, so what it holds is yours to size. These figures were measured on one machine (20 cores, `-Xmx1g`, a small Spring Boot application, PostgreSQL, Redis and Kafka), with the same application with and without Contexa:

| | Without Contexa | With Contexa |
|---|---|---|
| One signed-in user, a few calls (heap in use after a full collection) | 65 MB | 154 MB |
| Process memory (RSS) in that state | 795 MB | 1,123 MB |
| 1,000 people at once for two rounds, the model deciding: heap in use after a full collection | 97 MB | about 530 MB |
| Threads, after that load has ended and a minute has passed | 197 | about 380 |

- **What the heap holds under load:** a heap dump of that state held about 340 MB of live objects (the 530 MB above is the JVM's own count, which rounds up by region and includes the buffers below). Contexa's own part is the decisions waiting for the model (about 10 KB for each event), the prompt and context caches, and the records Contexa keeps for its decisions, about 80 to 100 MB in all. Each of these stores has a limit in bytes that follows the maximum heap (`-Xmx`), so none grows without bound; the limits are the share Contexa may use. A full store of records or cache drops its oldest entries; a full line of waiting decisions takes no new one, and that request is not analyzed.
- **Netty buffers:** the clients Contexa uses (WebClient, and in `distributed` mode Lettuce and Redisson, which your application adds) allocate from Netty's default pool, which holds a 4 MB chunk for each arena in use and has twice as many arenas as cores. On the 20-core machine above that was 64 MB of heap and, estimated, 96 MB of direct memory; it is smaller on a smaller machine. It is shared by every Netty client in the JVM, so Contexa does not change it. On a server with many cores you can lower it with `-Dio.netty.allocator.numHeapArenas=4 -Dio.netty.allocator.numDirectArenas=4`: with 4 arenas on the machine above, process memory fell by 183 MB and the heap by 107 MB, and response times, errors and decisions did not change (one run of each).
- **Threads:** Contexa's pools start threads when they have work and give them back after a minute without any. The analysis pool is 64 threads by default (`contexa.security.plane.agent.analysis-stripes`), as many as the analysis threads can use. Contexa's own HTTP clients and its reactive time limits have two threads each (`contexa-ai-*`, `contexa-timer-*`), started at the first call and ended when the application closes; they do not use the JVM's shared `reactor-http-nio` and `parallel` threads. A chat or embedding model you configure under `spring.ai.*` keeps the HTTP client Spring AI builds for your own calls; Contexa's calls through a `RestClient` (Ollama) go over Reactor Netty on Contexa's event loop when your application's client is another one.

## How fast decisions are made

Decisions are made by your model, so how long a burst of new sessions waits for its first decisions depends on the model server, not on Contexa. Most calls do not wait for them: the analysis runs in the background. Calls that must be decided before they run do wait (see [the five decisions](#the-five-decisions)).

- **The speed** is the calls the model server takes at once divided by the time of one call. A decision makes at least one chat call, two in the runs below with the local model, and up to six when the first layer hands the request to the second. `contexa.llm.gate.remote-max-concurrent` (default 16) is the calls at once on a remote provider, and `contexa.llm.gate.self-hosted-max-concurrent` (default 2) on a self-hosted server such as Ollama: set the second to the parallel requests your server runs (`OLLAMA_NUM_PARALLEL`).
- **While decisions wait** they keep their order and the first decision of a session goes first; while a person's session has an analysis from the same address and browser in line or running, that person's further calls add none, whichever resource they ask for (a call from another address or browser is a new question and is decided). The analyses that run at once follow what the model server serves within the event budget (`contexa.security.plane.agent.event-timeout-ms`, 180 s), from the measured time of its chat calls, so an analysis does not fail by waiting for the server. `contexa.security.plane.agent.analysis-stripes` (default 64) is the most that run at once.
- **Measured**, with 1,000 users who sign in at once and make three protected calls each (one machine with 20 cores, `-Xmx1g`, an ALLOW valid for 15 minutes): Claude Haiku 5.5 (16 calls at once) made all 1,001 decisions about three and a half minutes after the first request. A local qwen3:8b on one 8 GB GPU (2 calls at once, about 12 s a call and two calls a decision) makes about 3.4 decisions a minute: 100 users were decided in 26 minutes, and 1,000 users in 4 hours 51 minutes. The application answered every request in both cases, and the decisions that waited stayed in order.
- **A slow model fills the line.** Asynchronous calls keep running while their decisions wait; calls that wait for a verdict are refused after the wait. A full line takes no new analysis and says so in the log; in `distributed` mode the log also says when an analysis did not end within the limit of its commit (`DecidedRecordAcknowledger`). A vector search that waits for a slow embedding model gives up, and the analysis goes on without it. Size the model server for the sessions you expect to start at once, or accept the wait.

## Documentation and examples

- **Documentation:** [docs.ctxa.ai](https://docs.ctxa.ai): [Getting started](https://docs.ctxa.ai/en/get-started), [How Contexa Works](https://docs.ctxa.ai/en/docs/reference/architecture/overview), [Configuration](https://docs.ctxa.ai/en/docs/install/configuration), [`@Protectable` reference](https://docs.ctxa.ai/en/docs/reference/iam/protectable).

Runnable applications in [contexa-examples](https://github.com/contexa73/contexa-examples), described in the [Examples Guide](https://docs.ctxa.ai/en/docs/install/examples):

| Example | What it shows |
|---|---|
| `contexa-example-quickstart` | The smallest setup |
| `contexa-example-protectable` | Four ways to use `@Protectable` |
| `contexa-example-identity-dsl` | The authentication DSL |
| `contexa-example-identity-mfa`, `-mfa-multi` | MFA with custom pages, and two MFA flows |
| `contexa-example-identity-oauth2` | OAuth2 stateless authentication |
| `contexa-example-legacy-system` | Adding Contexa to an existing login |

## Modules

| Module | Responsibility |
|---|---|
| `spring-boot-starter-contexa` | The one dependency an application adds |
| `contexa-autoconfigure` | Spring Boot auto-configuration and wiring |
| `contexa-core` | The decision engine: AI calls, analysis, learning, sealed evidence, audit |
| `contexa-identity` | Sign-in flows, MFA and passkeys, OAuth2, request-time filters |
| `contexa-iam` | Policy-based authorization, `@Protectable`, the admin console |
| `contexa-common` | Decision types, shared annotations, the authentication bridge |

These modules are the open-source runtime. Commercial and enterprise operational features are delivered separately.

## Project

Contexa is at an early stage (`0.6.x`) and licensed under [Apache 2.0](LICENSE).

- **Contribute:** [Contributing guide](CONTRIBUTING.md) ([한국어](CONTRIBUTING.ko.md)), [issues](https://github.com/contexa-security/contexa/issues), [maintainers](MAINTAINERS.md), [governance](GOVERNANCE.md), [code of conduct](CODE_OF_CONDUCT.md).
- **Report a vulnerability:** follow [SECURITY.md](SECURITY.md).
- **History:** [Changelog](CHANGELOG.md), [release notes](RELEASE_NOTES.md).
