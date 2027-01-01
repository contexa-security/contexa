# Release Notes

## v0.6.0

Release date: 2027-01-02
Release stage: one user per request for every kind of sign-in, and a model of its own for the requests of agents

- the requests of an agent acting for a person can be judged by a model of their own (`contexa.security.tiered.llm.layer1.agent-model`, `layer2.agent-model`); without the setting nothing changes
- the bridge, the decision and its enforcement name the same user, for a technical account, a principal of the application's own, a resolver, a request attribute, a certificate or a header
- each login of a user is decided for itself where the application gives the `sessionKey`
- a user id and a tenant of up to 255 characters, a long address and a long header no longer keep a decision from being enforced
- users Contexa cannot name no longer share a decision
- a `SecurityContextHolderStrategy` declared as a bean only is used
- one value Contexa cannot read leaves only itself out of the facts of a sign-in
- a user signed in on every request is not written on every request

Check before the update (each one is described in `CHANGELOG.md`):

- in `ENFORCE`, a `@Protectable` call of a signed-in user Contexa cannot name is answered with `403`: an application with a principal of its own declares a `ContexaSubjectMapper`, a `ContexaSubjectResolver` or the request attribute `ctxa.subject` first. `SHADOW` counts such users in the console
- a `ContexaSubjectMapper` that throws for a user it does not know has to return `Optional.empty()` instead
- with the resolver asked first, pass the real user's authorities in `authorities` of the `ContexaSubject`
- columns of Contexa's database are made longer at the start; with `contexa.iam.seed.enabled=false`, run `META-INF/contexa/db/schema.sql` first
- an application that gives a `sessionKey` beside a technical account has its users decided anew once
- one model server that serves both models needs `contexa.llm.gate.servers.<name>.one-model-at-a-time: false`

Supported: as in v0.5.0 (Java 17 or later, Spring Boot 4.x, PostgreSQL with pgvector).

## v0.5.0

Release date: 2026-12-31
Release stage: a console that shows what SHADOW saw before ENFORCE, and company rules that take a ticket

- moving between `SHADOW` and `ENFORCE` shows what the trial found, asks for confirmation and keeps the reason
- a company rule can take a ticket in place of the approval it asks for (exception `TICKET`, with `requiredTicketKind`)
- work that meets the company's rule and that the model stopped is marked and waits in the review queue
- a `sync = true` call that no model decided is refused as undecided and asks nobody for a step-up
- a reason the model's own input contradicts is not shown as the reason; the facts the model cited are
- confirming a breach takes back what the requests of its session taught
- the overview and the dashboard warn when the model or a store stopped deciding; the decisions are published as Micrometer meters
- the console counts by the mode in effect, and says each thing once
- a save of the system settings that names no mode no longer changes a stored `ENFORCE` to `SHADOW`

Check before the update (each one is described in `CHANGELOG.md`):

- a client of a `sync = true` method gets `503 ZERO_TRUST_PENDING_ANALYSIS` with `Retry-After: 10` where no model decided; it was `401`
- a script that changes the mode through the form of the system settings has to send `modeChangeReason`
- the figures of the console and the length of the review queue can differ from before the update
- a search or an alert on the text of a reason can meet a new text
- two columns are added to Contexa's database at the start; with `contexa.iam.seed.enabled=false`, run the schema first
- the `contexa-app` service of `docker-compose.yml` is set up for the Contexa model; on a general model, keep the `environment` values you had

Supported: as in v0.4.0 (Java 17 or later, Spring Boot 4.x, PostgreSQL with pgvector).

## v0.4.0

Release date: 2026-12-27
Release stage: company rules in the decision prompt, and a policy center that decides as enforcement does

- the security decision prompt has a new product version, `v1.2.0`: the model reads your company's rule in the words you wrote, and what an extra check settled; where no version was chosen, decisions use it from the update on
- one allowed request for ordinary data no longer makes a new network or device usual
- the simulator, the impact analysis and the access matrix decide as enforcement does, and the policy center tells before a save what a policy will do beside what its form says
- a policy can be asked for in words: the console shows how it read the request and saves only what was checked
- resources are loaded from the code alone; AI names are suggested for the resources you choose
- a sign-in that waits for its second factor passes no security filter chain of the application, and a passkey of another account completes no factor
- the reuse of a rotated refresh token ends the sign-in it came from (RFC 9700 section 4.14.2)
- an agent that signs in with its own account is known as the agent in every tenant's request, and its request is held when its delegation cannot be read
- a high-risk call made while its session is being analysed is analysed too
- a group that is switched off gives its members nothing

Check before the update (each one is described in `CHANGELOG.md`):

- with prompt `v1.2.0` the `statement` of a company rule is sent to your model provider with the requests it applies to
- Contexa no longer turns virtual threads on; set `spring.threads.virtual.enabled=true` to keep them (not on Windows with Java 21 to 23)
- the MFA configuration moved to `/contexa/api/mfa/config`, and the console's WebSocket to `/contexa/admin/api/ws-soar`
- look for groups that are switched off already, and for permissions whose name starts with `ROLE_`
- a policy limited to `GET` decides `HEAD` requests too

Supported: as in v0.3.0 (Java 17 or later, Spring Boot 4.x, PostgreSQL with pgvector).

## v0.3.0

Release date: 2026-12-04
Release stage: Spring Boot 4.x release

- runs on Spring Boot 4.x (Spring Framework 7, Spring Security 7, Spring AI 2.1, Jackson 3, Hibernate 7) with Java 17 or later; Spring Boot 3 does not start and Spring Boot 5 is not supported yet
- virtual threads by default on Java 21 or later (`spring.threads.virtual.enabled`; the application's own value wins)
- the authorization server serves the device authorization and device verification endpoints (RFC 8628)
- QueryDSL 5.6.1 with the fix for CVE-2024-49203; the MFA flows of distributed mode are stored with a registered Kryo class list (the path of CVE-2026-41862)
- servers that start together on an empty database install the schema one at a time, and one person seen by two servers gets one user copy
- a long account name in a failed sign-in answers 401, the console's condition endpoints answer 400 for unknown or empty input, an MFA failure is answered as an MFA failure, people signed in without Spring Security can use the agent confirmation pages, and the console can be signed in to behind an application chain that asks every request for a sign-in

Supported:

- Java 17 or later; Spring Boot 4.x on the servlet stack (WebFlux, Spring AOT processing and native images are not supported)
- a PostgreSQL database with the pgvector extension, dedicated to Contexa
- chat and embedding models: Ollama or OpenAI; Anthropic for chat, with OpenAI or Ollama for the embeddings
- security mode `SANDBOX` (default) or `FULL`; infrastructure `standalone` (default) or `distributed` (Redis and Kafka)
- decisions `ALLOW`, `CHALLENGE`, `BLOCK`, `ESCALATE` and `PENDING_ANALYSIS`, for people and AI agents

## v0.2.1

Release date: 2026-11-30
Release stage: fix release for 0.2.0, without breaking changes

- a decision SHADOW only observed is no longer counted as a past refusal in the next decision
- the SANDBOX isolation chain stays when Contexa turns itself off at start because its database or Redis is not reachable
- an agent's request a CHALLENGE stopped in the request gets 403 `AGENT_CONFIRMATION_REQUIRED` and its accountable person is asked to confirm
- a provider's 429 that outlasted the retries is recorded as `PROVIDER_RATE_LIMITED`
- trips are looked up on a company network as well, and a trip to another company site explains the network
- `contexa.security.zerotrust.challenge-validity`, `escalate-validity` and `technical-challenge-validity` set how long those decisions last
- `contexa.security.zerotrust.baseline.learning.shadow-challenge-as-verified` (off by default) learns a request that SHADOW only recorded as a CHALLENGE

## v0.2.0

Release date: 2026-11-27
Release stage: update of the initial public open-source release, with breaking changes listed in the upgrade notes of `CHANGELOG.md`

- the security mode (SANDBOX, FULL) and the ownership (HOST_OWNED, CONTEXA_OWNED) are two settings, and every pair starts with all of CONTEXA's features
- in SANDBOX the decision runs in a servlet filter slot after all of the application's filters
- the application names its user with one contract, `ContexaSubject`: the Spring Security `Authentication`, a `ContexaSubjectResolver` bean or the request attribute `ctxa.subject`; the session, request-attribute and header bridges and the handoff are removed
- the Java style check that runs before every compilation is part of the Gradle build and no longer needs Node.js

## v0.1.1

Release date: 2026-11-02
Release stage: fix release for the initial public open-source release

- IAM seed scripts are read as UTF-8 (Java 17 on Korean Windows and under a POSIX locale)
- first administrator from `contexa.iam.seed.admin.password`, for applications whose sign-in Contexa provides

## v0.1.0

Release date: 2026-04-13
Release stage: initial public open-source release

### Release Scope

This release establishes the public CONTEXA OSS core as an AI-native post-authentication runtime control plane for Spring applications.

### Included in the OSS Core

- request-time runtime zero-trust decisioning
- authenticated human runtime control
- workload and service-client control foundations
- delegated agent execution governance foundations
- Spring Boot starter integration
- public documentation, security policy, and trust surfaces

### Positioning

This release should be evaluated as early-stage security infrastructure rather than mature mass-adoption OSS.
The public scale of the repository is still developing, but the release establishes a clear category position: post-authentication runtime control inside the application layer.

### Public Review Surfaces

- Main site: https://ctxa.ai
- Demo / verification console: https://demo.ctxa.ai
- Documentation site: https://docs.ctxa.ai
- Public benchmark: https://ctxa.ai/benchmark
- Security contact: https://ctxa.ai/.well-known/security.txt

### Related Repository Documents

- [README.md](README.md)
- [CHANGELOG.md](CHANGELOG.md)
- [MAINTAINERS.md](MAINTAINERS.md)
- [GOVERNANCE.md](GOVERNANCE.md)
- [SECURITY.md](SECURITY.md)