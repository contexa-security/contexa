/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexacore.properties;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.EnumerationDetector;
import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import io.contexa.contexacore.autonomous.agent.LlmBudgetGuard;
import io.contexa.contexacore.autonomous.context.decision.LearningPromotionPolicy;
import io.contexa.contexacore.autonomous.context.decision.MinimumActionRules;
import io.contexa.contexacore.autonomous.execution.ObjectiveResourceCompatibilityCatalog;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import jakarta.annotation.PostConstruct;
import lombok.AccessLevel;
import lombok.Data;
import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.NestedConfigurationProperty;

import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Slf4j
@Data
@ConfigurationProperties(prefix = "contexa.security.zerotrust")
public class SecurityZeroTrustProperties {

    /** Whether a signed-in user's responses carry X-Contexa-Monitored, which Contexa's browser SDK reads, and X-Contexa-Blocked-Redirect. */
    private boolean monitoringHeaders = true;

    private boolean enabled = true;

    private EnforcementMode mode = EnforcementMode.ENFORCE;

    /** Whether the configured mode was OBSERVE, which is read as DISABLED. */
    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private boolean observeReadAsDisabled;

    private int maxBlockMfaAttempts = 2;

    /**
     * Whether every spelling of a name (capitals, full-width letters) reads one decision, so that a BLOCK of
     * {@code plain-k9} also stops {@code PLAIN-K9}. Turn it off when names of the application differ by case alone.
     */
    private boolean normalizeUserKeys = true;

    /**
     * How long an ALLOW answers the asynchronous requests of the same session, address and browser without a new
     * analysis. A change of any of the three is analysed at once, and a synchronous {@code @Protectable} call
     * every time. Production belongs between 10 and 20 minutes; a test lowers it to watch decisions follow each other.
     */
    private Duration allowValidity = ZeroTrustAction.ALLOW.getDefaultTtl();

    /**
     * How long a CHALLENGE restricts the user unless the step-up, an administrator or a stricter decision ends it
     * first. Production keeps 30 minutes; a test lowers it with allow-validity to run decisions faster. A time that is
     * not positive reads as the default.
     */
    private Duration challengeValidity = ZeroTrustAction.CHALLENGE.getDefaultTtl();

    /**
     * How long an ESCALATE stays stored before it ends. Production keeps 5 minutes; a time that is not positive
     * reads as the default.
     */
    private Duration escalateValidity = ZeroTrustAction.ESCALATE.getDefaultTtl();

    /**
     * How long a CHALLENGE no model decided (the analysis failed) stays in force before the next decision.
     * Production keeps 60 seconds; a time that is not positive reads as the default.
     */
    private Duration technicalChallengeValidity = ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL;

    public enum EnforcementMode {
        DISABLED,
        OBSERVE,
        SHADOW,
        ENFORCE;

        public boolean allowsLlmAnalysis() {
            return this == SHADOW || this == ENFORCE;
        }

        public boolean isEnforcementEnabled() {
            return this == ENFORCE;
        }
    }

    /**
     * The mode Contexa runs. OBSERVE analysed nothing and kept no decision data, like DISABLED, so
     * it is accepted for the configurations that name it and read as DISABLED; the console offers off,
     * SHADOW and ENFORCE only.
     */
    public void setMode(EnforcementMode mode) {
        this.observeReadAsDisabled = mode == EnforcementMode.OBSERVE;
        this.mode = observeReadAsDisabled ? EnforcementMode.DISABLED : mode;
    }

    /** Names a configured OBSERVE once at start: it runs as DISABLED. */
    @PostConstruct
    void reportObserveReadAsDisabled() {
        if (observeReadAsDisabled) {
            log.warn("contexa.security.zerotrust.mode=OBSERVE is read as DISABLED: no request is analysed or recorded; "
                    + "use SHADOW to analyse without enforcement");
        }
    }

    public boolean allowsLlmAnalysis() {
        return enabled && mode != null && mode.allowsLlmAnalysis();
    }

    public boolean isEnforcementEnabled() {
        return enabled && mode != null && mode.isEnforcementEnabled();
    }

    @NestedConfigurationProperty
    private SamplingSettings sampling = new SamplingSettings();

    @NestedConfigurationProperty
    private HotPathSettings hotpath = new HotPathSettings();

    @NestedConfigurationProperty
    private ThresholdsSettings thresholds = new ThresholdsSettings();

    @NestedConfigurationProperty
    private ProtectableSettings protectable = new ProtectableSettings();

    @NestedConfigurationProperty
    private AgentSettings agent = new AgentSettings();

    /** The revocation and risk signals Contexa receives. */
    private RiskSignals riskSignals = new RiskSignals();

    /** The OpenID AuthZEN evaluation API other enforcement points ask Contexa's decision through. */
    private Authzen authzen = new Authzen();

    /** The data of the Zero Trust console. */
    private Console console = new Console();

    @NestedConfigurationProperty
    private RedisSettings redis = new RedisSettings();

    @NestedConfigurationProperty
    private ThreatSettings threat = new ThreatSettings();

    @NestedConfigurationProperty
    private CacheSettings cache = new CacheSettings();

    @NestedConfigurationProperty
    private SessionSettings session = new SessionSettings();

    @NestedConfigurationProperty
    private SessionTrackingSettings sessionTracking = new SessionTrackingSettings();

    @NestedConfigurationProperty
    private ChallengeSettings challenge = new ChallengeSettings();

    @NestedConfigurationProperty
    private AnalysisSettings analysis = new AnalysisSettings();

    @NestedConfigurationProperty
    private BaselineSettings baseline = new BaselineSettings();

    /** The minimum-action rules of the security decision. */
    @NestedConfigurationProperty
    private MinimumActionSettings minimumAction = new MinimumActionSettings();

    /** The bounds of the stores of the standalone mode, which keep decisions and learning in memory. */
    @NestedConfigurationProperty
    private StandaloneSettings standalone = new StandaloneSettings();

    /** Failure-handling settings for URL policy enforcement filter on application requests. */
    @NestedConfigurationProperty
    private UrlPolicySettings urlPolicy = new UrlPolicySettings();

    @Data
    public static class ThreatSettings {
        private double initial = 0.3;
    }

    @Data
    public static class CacheSettings {
        private int ttlHours = 24;
        private int sessionTtlMinutes = 30;
        private int invalidatedTtlMinutes = 60;
    }

    @Data
    public static class SessionSettings {
        /**
         * Whether {@code AISessionSecurityContextRepository.saveContext} records sessions into
         * {@code SecurityContextDataStore.trackUserSession}. Active identifier tracking for forced logout inside
         * {@code ZeroTrustSecurityService} stays enabled regardless so forced logout remains enforceable.
         */
        private boolean trackingEnabled = true;
    }

    /** The session ids kept per user so a forced logout reaches every live session of the user. */
    @Data
    public static class SessionTrackingSettings {

        public static final int DEFAULT_MAX_UNTIMED_SESSIONS_PER_USER = 64;

        /**
         * An id is tracked until it is certainly dead: an OAuth2 token's until the token expires, an HTTP
         * session's until its idle limit has passed since its last request. This is the most ids per user kept among
         * those nothing on the request bounds the life of (an identity the host asserts without an HTTP session or a
         * token, a session that never times out); past it the least recently seen are no longer tracked, so a forced
         * logout does not reach them until their next request registers them again. 0 or less keeps them all.
         */
        private int maxUntimedSessionsPerUser = DEFAULT_MAX_UNTIMED_SESSIONS_PER_USER;
    }

    @Data
    public static class ChallengeSettings {
        private Duration lockWaitTime = Duration.ZERO;
        private Duration lockLeaseTime = Duration.ofSeconds(30);
        private int busyRetryAfterSeconds = 3;
    }

    @Data
    public static class StandaloneSettings {
        /**
         * The most users the in-memory decision store keeps; past it the users whose decision was written the
         * longest ago go first, never one whose state restricts (BLOCK, a CHALLENGE or ESCALATE in force, a pending
         * BLOCK MFA, a decision audit marker) nor one decided within the decision's TTL. 0 or less derives it from the
         * maximum heap: a twentieth of it at 2 KiB a user, between 1,000 and 1,000,000 (52,428 users for a 2 GiB heap).
         */
        private int maxDecisionUsers = 0;

        /**
         * The bytes the requests held for verification and promotion learning may take together in the
         * in-memory context store, counted at two bytes a character of their records; past it the requests held the
         * longest ago are released, whoever holds them, so their later verification or promotion is not learned (no
         * decision changes). 0 or less derives it from the maximum heap: a tenth of it, between 16 MiB and 1 GiB
         * (204.8 MiB for a 2 GiB heap). The Redis store is not bounded by it.
         */
        private long maxHeldLearningBytes = 0;
    }

    @Data
    public static class AnalysisSettings {
        private long maxAgeMs = 3_600_000L;

        /**
         * How long new analysis for an actor context is suspended after its final decision
         * could not be written to the decision observation store.
         */
        private long auditFailureCooldownMs = 30_000L;

        /**
         * Whether a restrictive final decision (BLOCK, ESCALATE, CHALLENGE) is still enforced when the decision
         * observation audit store is unavailable. Off by default.
         */
        private boolean enforceRestrictiveDecisionDuringAuditOutage = false;

        /**
         * How many decisions of a new context one person may ask the model for in a short window: a sign-in, and a
         * call from another session, address or browser than the person's decision was reached for. Past it the
         * model is not asked: such a call is refused with a CHALLENGE for itself alone, and a sign-in goes on
         * undecided while the person's next request is asked to verify.
         */
        @NestedConfigurationProperty
        private NewContextLimit newContextLimit = new NewContextLimit();
    }

    /**
     * The decisions of a new context one person may ask for within {@code window}, counted on each server: sign-ins and
     * calls from another session, address or browser together. Each asks the model, so without a limit whoever holds a
     * password or a session buys a model call with every sign-in or every new browser string. A person changes context
     * a few times an hour; a sign-in and its first call take two, and moving between two devices one at each move.
     */
    @Data
    public static class NewContextLimit {

        /** The decisions of a new context a person may ask for within the window; 0 or less sets no limit. */
        private int decisions = 6;

        /** The window the decisions are counted in, sliding; a time that is not positive reads as one minute. */
        private Duration window = Duration.ofMinutes(1);
    }

    @Data
    public static class BaselineSettings {
        /**
         * How long a stored baseline, personal or organization, is kept after its last learning; each
         * learning keeps it for this long again. A baseline not learned for this long is removed whole.
         */
        private Duration retention = Duration.ofDays(30);

        @NestedConfigurationProperty
        private LearningSettings learning = new LearningSettings();

        @NestedConfigurationProperty
        private StatisticalSettings statistical = new StatisticalSettings();

        @NestedConfigurationProperty
        private PromotionSettings promotion = new PromotionSettings();

        @Data
        public static class LearningSettings {
            private boolean enabled = true;
            private double alpha = 0.1;
            /**
             * The weight of a request learned after the user passed the step-up its decision asked for, or after an
             * administrator released its block, against an allowed request's 1.
             */
            private double verifiedWeight = 0.5;
            /**
             * SHADOW only: a request the memory of SHADOW holds a CHALLENGE for is learned as ENFORCE learns it
             * once its user passes the step-up (the baseline, and the work profile at {@code verifiedWeight}), with no
             * past record of it. SHADOW shows no step-up, so without this a user who is challenged is never learned and
             * keeps being challenged. A request a SHADOW BLOCK or ESCALATE holds is never learned. The request of an
             * attacker the CHALLENGE would have stopped is learned as well, so the detection SHADOW measures with this
             * is a lower bound.
             */
            private boolean shadowChallengeAsVerified = false;
            /**
             * How long a value learned without a verification stays in the stored baseline when it is
             * not seen again; the default is the usual comparison's fallback window.
             */
            private Duration unverifiedExpiry = Duration.ofDays(30);
            /**
             * The half-life by which a learned value's frequency counts less with its age when the
             * values of a dimension compete for its places; the default is the usual comparison's half-life.
             */
            private Duration halfLife = Duration.ofDays(14);
        }

        /**
         * When a personal baseline is established: enough learned requests, learned on enough company
         * dates, and its recent learnings no longer bringing values it had not seen.
         */
        @Data
        public static class StatisticalSettings {
            private int minSamples = 20;
            private int minDays = 5;
            private int convergenceWindow = 10;
            private double maxNewValueRatio = 0.2;
            /**
             * How many different members an organization baseline's learned requests must come from, on at least
             * {@code minDays} company dates, before it is established.
             */
            private int minOrganizationMembers = 3;
        }

        /**
         * The learning promotion: an allowed request on a resource of at least the minimum class
         * whose time, day, network or device differs from the usual behaviour with nothing to explain it is held
         * back, and learned once the same value is held on the given number of different days, or once the user
         * passes a verification on a request with that value.
         */
        @Data
        public static class PromotionSettings {
            private boolean enabled = true;
            private String minResourceClass = "SENSITIVE";
            /**
             * The lowest resource class at which a new network or device alone is held back. With {@code SENSITIVE} one
             * allowed request for ordinary data makes a network or device usual at once.
             */
            private String originMinResourceClass = LearningPromotionPolicy.Settings.ORIGIN_MIN_RESOURCE_CLASS;
            private int minObservations = 2;
            private int minDistinctDays = 2;
            private boolean verifiedPromotes = true;
            /** The agent rule: an agent's first values held back at any resource class. */
            @NestedConfigurationProperty
            private AgentPromotionSettings agent = new AgentPromotionSettings();

            /** The policy settings these keys give (contexa.security.zerotrust.baseline.promotion.*). */
            public LearningPromotionPolicy.Settings toPolicy() {
                return new LearningPromotionPolicy.Settings(enabled, minResourceClass, minObservations,
                        minDistinctDays, verifiedPromotes, agent == null || agent.isEnabled(),
                        originMinResourceClass);
            }
        }

        /**
         * Whether an agent's request holds back its first target, action, size, rate, network and
         * device at any resource class until they are seen on enough days or verified.
         */
        @Data
        public static class AgentPromotionSettings {
            private boolean enabled = true;
        }
    }

    @Data
    public static class SamplingSettings {
        private double rate = 1.0;
    }

    @Data
    public static class HotPathSettings {
        private boolean enabled = true;
    }

    @Data
    public static class ThresholdsSettings {
        private double skip = 0.3;
        private double optional = 0.5;
        private double required = 0.7;
        private double strict = 0.9;
    }

    @Data
    public static class ProtectableSettings {
        private long rapidReentryWindowMs = 5000;
        /**
         * How an agent's request to an asynchronous {@code @Protectable} method with no decision on record is handled.
         * By default it is decided in the request, so an agent is not let through without a decision (OWASP ASI02,
         * ASI05); a person's request keeps proceeding while it is analysed, unless its session, address or browser
         * changed since the user's last decision.
         */
        private UnrecordedAgentRequest unrecordedAgentRequest = UnrecordedAgentRequest.DECIDE_IN_PLACE;
        /**
         * How a person's request for a sensitive resource from a changed context (another session, address or browser
         * than the decision on record) is handled when no verdict for that context exists yet. {@code RETURN_BUSY}
         * (default) refuses with HTTP 429 and {@code Retry-After} while starting analysis once in the background;
         * {@code WAIT} waits within the request (up to {@code contexa.security.zerotrust.agent.flight.wait}) for the
         * verdict and answers directly, for clients or browsers that do not retry on 429.
         */
        private ChangedContextSensitive changedContextSensitive = ChangedContextSensitive.RETURN_BUSY;
        /**
         * Prevents a prior session-level ALLOW (e.g. from a normal READ) from answering a subsequent high-risk
         * asynchronous @Protectable call (sensitive/critical resource, exportSensitive, privileged, DELETE, or EXPORT).
         */
        private boolean bypassAllowReuseOnHighRiskAsync = true;
        /**
         * Also bypasses session-level ALLOW reuse on asynchronous WRITE/UPDATE/CREATE mutations when set to true.
         */
        private boolean bypassAllowReuseOnWrite = false;
        /**
         * Automatically promotes irreversible high-risk @Protectable(sync=false) methods (exportSensitive, privileged,
         * DELETE, or EXPORT) to synchronous pre-execution analysis so a single-shot bulk export or destructive action
         * cannot commit before LLM enforcement arrives. Routine READ endpoints remain asynchronous.
         */
        private boolean escalateHighRiskAsyncToSync = true;

        /**
         * Whether sensitive synchronous {@code @Protectable} calls fail closed when the decision store is unreachable.
         * Off by default to preserve fail-open availability during transient store outages.
         */
        private boolean failClosedOnStoreFailureForSensitive = false;

        /**
         * Opt-in deterministic data-flow guard: when an argument declared via {@code ArgumentOrigins} comes from an
         * untrusted {@code TOOL_OUTPUT} and flows into a high-risk operation ({@code EXPORT}, {@code DELETE},
         * {@code ADMIN}, or sensitive {@code WRITE}), require confirmation without waiting on the LLM (in ENFORCE).
         */
        private boolean deterministicArgumentOriginGuard = false;
    }

    @Data
    public static class AgentSettings {
        /**
         * How often the same agent's requests are written to the agent registry; requests in between only reach the
         * decision. The first request of an agent is always written.
         */
        private Duration registryWriteInterval = Duration.ofMinutes(1);

        /**
         * The longest a delegation recorded through Contexa's delegation API may last; a longer one is
         * refused. A delegation is given again when its work goes on.
         */
        private Duration delegationMaxValidity = Duration.ofDays(30);

        /**
         * How long an access token of an agent registered through Contexa's agent registration lives,
         * unless the registration names another lifetime.
         */
        private Duration clientTokenLifetime = Duration.ofMinutes(30);

        /**
         * How long a request of an agent waits for the accountable person's confirmation before it is
         * refused, and how long an approval may then be used by the request it is bound to.
         */
        private Duration confirmationTimeout = Duration.ofMinutes(15);

        /** How often the confirmations whose time ran out are refused and recorded. */
        private Duration confirmationSweepInterval = Duration.ofMinutes(1);

        /**
         * The absolute address the confirmation link in a notice starts with (for example
         * {@code https://app.example.com}), for a request Contexa stopped and an agent's own ask alike. Empty leaves the
         * link the application's path only: the address of the agent's request is the agent's to choose, and the link
         * goes to a person, so a mail needs this set to open.
         */
        private String confirmationLinkBaseUrl;

        /**
         * The largest request body a confirmation is bound to; a larger request that needs a
         * confirmation is refused.
         */
        private int confirmationMaxBodyBytes = 1024 * 1024;

        /** How a decision narrows an agent's later requests. */
        private ScopeNarrowing scopeNarrowing = new ScopeNarrowing();

        /** The call limits of agents and delegations, and what passing them does. */
        private CallLimit callLimit = new CallLimit();

        /** The alarm on an agent whose requests are refused unusually often. */
        private DenialAlarm denialAlarm = new DenialAlarm();

        /** How far an ALLOW in force answers an agent's later requests without a new decision. */
        private AllowReuse allowReuse = new AllowReuse();

        /**
         * What the engine does when one agent's requests come in numbers: the same question is
         * analysed once, the analyses one agent has running at once are limited, and a restriction stored while requests
         * wait answers them. On by default. Its {@code wait} applies on or off, and to a person's synchronous request as
         * well: see {@link Flight#wait}.
         */
        private Flight flight = new Flight();

        /** Deterministic two-bucket ingress rate limiting across GLOBAL, IP, AGENT, DELEGATION, and swarm tiers. */
        @NestedConfigurationProperty
        private IngressRateLimit ingressRateLimit = new IngressRateLimit();

        /** Deterministic sequential IDOR and object enumeration detector (opt-in, off by default). */
        @NestedConfigurationProperty
        private Enumeration enumeration = new Enumeration();

        /** Atomic per-minute call, per-hour token, and per-day estimated cost guard for LLM calls (opt-in). */
        @NestedConfigurationProperty
        private LlmBudget llmBudget = new LlmBudget();

        /**
         * The business objectives the application declares, by objective family (the family a delegation record or
         * token names). A delegation of one of these objectives is compared with its contract; Contexa's own security
         * objectives stay known. Empty by default.
         */
        private Map<String, ObjectiveContract> objectiveContracts = new LinkedHashMap<>();

        /** The declared contracts in the catalog's form. */
        public List<ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition> objectiveContractDefinitions() {
            List<ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition> definitions = new ArrayList<>();
            objectiveContracts.forEach((family, contract) -> definitions.add(
                    new ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition(family,
                            contract.getOperations(), contract.getResourceFamilies(), contract.isReadOnly(),
                            contract.isPrivilegedExportAllowed(), contract.getMaxExportItems())));
            return definitions;
        }
    }

    /**
     * The default narrowing. After a CHALLENGE, ESCALATE or BLOCK on an agent's request, or an ALLOW
     * whose risk reaches {@code riskThreshold}, the agent's later requests only read for {@code duration}.
     */
    /**
     * Requests that the engine cannot take in within {@code queueCapacity} and {@code wait} are
     * refused with HTTP 429; no request is let through for lack of a verdict, except the few reads of a resource the host
     * declared non-sensitive that {@code passBudget} allows while the first one is being decided.
     * <p>
     * {@code wait} is the one setting here that is not only an agent's. Every synchronous request, a person's
     * included, waits for its verdict at most this long, with the flights on or off. No setting of its own was added for
     * that, so raising it for agents raises it for people too.
     */
    @Data
    public static class Flight {
        /**
         * On by default so concurrent requests from the same agent coalesce onto one flight and respect per-subject
         * concurrency and queue caps; turn off only when every agent request must run an independent analysis.
         */
        private boolean enabled = true;
        /** The analyses one agent may have running at once, whatever the contexts it works in. */
        private int maxInFlightAnalyses = 3;
        /**
         * The requests of one agent that may wait for a place to be analysed. As many of a person's requests wait for
         * the verdict of their changed session, address or browser; past that they are told to come back.
         */
        private int queueCapacity = 20;
        /**
         * The longest a request waits for a place, or for the verdict it follows. It covers one whole analysis: the
         * first layer takes 4 to 10 seconds, and a case it passes to the second layer took 22 seconds in a measured
         * deployment (the second layer's own limit is 30 seconds). A wait shorter than that refused requests whose
         * verdict was a few seconds away. It is also the longest any synchronous request, a person's
         * too, holds the application's thread for its verdict, whether the flights are on or not: past it the
         * request is refused and the analysis goes on. A person's request from a changed session, address or browser
         * waits as long: past it a sensitive resource is refused and a general one goes on. An application on a model
         * slower than this raises it.
         */
        private Duration wait = Duration.ofSeconds(40);
        /** The requests that may pass before the first verdict is in; 0 for none. */
        private int passBudget = 3;
        /** The kinds of operation that may pass (READ, ...); only for a resource the host declared non-sensitive. */
        private List<String> passFamilies = new ArrayList<>(List.of("READ"));
    }

    @Data
    public static class ScopeNarrowing {
        private boolean enabled = true;
        private Duration duration = Duration.ofHours(1);
        private double riskThreshold = 0.7;
    }

    /**
     * The calls an agent may make in a minute, for one delegation (one person's work) and for
     * the agent across everyone it acts for. Past a limit the request is slowed down ({@code THROTTLE}: 429 with
     * Retry-After) or the agent is stopped ({@code STOP}: as a BLOCK stops it).
     */
    @Data
    public static class CallLimit {
        private boolean enabled = true;
        private int perDelegationPerMinute = 120;
        private int perAgentPerMinute = 600;
        /**
         * Optional aggregate calls per minute across every delegated agent acting for the same person (swarm defense).
         * {@code 0} (the default) disables the delegator-level aggregate cap.
         */
        private int perDelegatorPerMinute = 0;
        /**
         * Estimated node count used to split the local fallback limit ({@code Math.max(1, limit / estimatedClusterNodes)})
         * when Redis is unreachable.
         */
        private int estimatedClusterNodes = 1;
        private OnExceed onExceed = OnExceed.THROTTLE;

        public enum OnExceed {
            THROTTLE,
            STOP
        }
    }

    /**
     * An agent whose requests in {@code window} were refused at {@code rate} or more, over at least
     * {@code minRequests}, raises an alarm (audited, the accountable person told) once per window.
     */
    @Data
    public static class DenialAlarm {
        private boolean enabled = true;
        private Duration window = Duration.ofMinutes(5);
        private int minRequests = 10;
        private double rate = 0.5;
    }

    /**
     * An ALLOW in force answers an agent's later requests only for the same operation, for at most
     * {@code maxDistinctResources} resources and {@code maxRequests} requests; then the next one is decided again.
     */
    @Data
    public static class AllowReuse {
        private int maxRequests = 10;
        private int maxDistinctResources = 3;
        /**
         * The distinct resources an ALLOW answers when the resource is sensitive (SENSITIVE or CRITICAL); never more than
         * {@code maxDistinctResources}. An agent that reads sensitive records one by one is decided again at each new one.
         */
        private int sensitiveMaxDistinctResources = 1;
    }

    /**
     * The push endpoint {@code /contexa/api/risk-signals} for Security Event Tokens (OpenID SSF, CAEP,
     * RISC). Off by default; on, it takes the tokens of the configured transmitters addressed to {@code audience}.
     */
    @Data
    public static class RiskSignals {
        private boolean receiverEnabled = false;
        private String audience;
        private List<Transmitter> transmitters = new ArrayList<>();

        /** A transmitter: its issuer and where it publishes its keys. */
        @Data
        public static class Transmitter {
            private String issuer;
            private String jwksUri;
        }
    }

    /**
     * The OpenID AuthZEN Authorization API 1.0 evaluation endpoints ({@code {basePath}/access/v1/
     * evaluation}, {@code /evaluations}) and their metadata ({@code /.well-known/authzen-configuration}). Off by
     * default; on, an authenticated caller holding {@code requiredAuthority} (the enforcement point) asks Contexa's
     * decision about a request it received.
     */
    /**
     * The data the Zero Trust console reads: how long the decision rows and the hourly tables
     * are kept, how often the hourly tables are brought up to date, and how many decisions are sampled each day for a
     * person's review (the stopped ones, and the allowed ones by risk and at random).
     */
    @Data
    public static class Console {
        /** Whether the hourly tables, the coverage counts, the retention and the review sampling run. */
        private boolean enabled = true;
        /** How long a decision row, its reason codes, its outcomes and its review entry are kept, in days. */
        private int decisionRetentionDays = 90;
        /** How long the hourly tables are kept, in days. */
        private int aggregateRetentionDays = 730;
        /** How often the hourly tables and the coverage counts are written, in milliseconds. */
        private long aggregationIntervalMs = 60_000L;
        /** How many stopped decisions of a day are sampled for a person's review. */
        private int reviewDailySample = 20;
        /**
         * How many allowed decisions of a day are sampled for review by risk: those with a sign that
         * they may be misses, and those of a user blocked afterwards. 0 samples none.
         */
        private int reviewRiskSample = 10;
        /**
         * How many allowed decisions of a day without a sign are sampled for review at random, to fill
         * the number of the ordinary cases. 0 samples none.
         */
        private int reviewAllowedSample = 5;
        /** The days looked back from a block for the allowed decisions of the blocked user. */
        private int reviewBlockedLookbackDays = 7;
        /**
         * When the retention pass runs (a Spring cron expression in the server's zone); the operations screen says
         * when it runs next.
         */
        private String retentionCron = "0 17 3 * * *";
        /** The price of a million prompt tokens, for the estimated cost; null shows no cost. */
        private Double promptTokenPricePerMillion;
        /** The price of a million cached prompt tokens; null prices them as prompt tokens. */
        private Double cachedPromptTokenPricePerMillion;
        /** The price of a million output tokens; null shows no cost. */
        private Double outputTokenPricePerMillion;
        /** The currency the prices are in, as it is shown. */
        private String priceCurrency = "USD";
        /** The recommended criteria for moving from SHADOW to ENFORCE. */
        private Adoption adoption = new Adoption();
    }

    /**
     * The recommended criteria the adoption screen weighs. They are recommendations an operator
     * may change, not a guarantee of the product.
     */
    @Data
    public static class Adoption {
        /** The days of observed decisions at least. */
        private int minObservedDays = 14;
        /** The decisions at least. */
        private long minDecisions = 5_000L;
        /** The share of decisions the model set, at least. */
        private double minModelDecidedRatio = 0.95;
        /** The share of decisions set without the model, at most. */
        private double maxModelLessRatio = 0.05;
        /** The share of decisions of users with an established baseline, at least. */
        private double minBaselineEstablishedRatio = 0.70;
        /** The lower bound (95%) of the share of reviewed decisions found valid, at least. */
        private double minReviewValidLowerBound = 0.90;
        /**
         * The reviewed decisions at least, for the review criterion to count. Fewer than 35 cannot reach a lower bound of
         * 90% even when every one was found valid.
         */
        private int minReviewSample = 35;
        /** The challenges of the 95th percentile user in a week, at most. */
        private double maxBurdenP95PerWeek = 3.0;
        /** The 95th percentile of a user's wait for a synchronous decision, at most, in milliseconds. */
        private long maxUserWaitP95Ms = 10_000L;
    }

    @Data
    public static class Authzen {
        private boolean enabled = false;
        /** Where the evaluation endpoints are served, apart from the application's own paths. */
        private String basePath = "/contexa/authzen";
        /** The authority an enforcement point's credential must hold. */
        private String requiredAuthority = "SCOPE_contexa.authzen";
        /** The decision point's identifier in the metadata (an https URL); null for the request's base address. */
        private String policyDecisionPoint;
        /** The most evaluations one batch request may carry. */
        private int maxEvaluations = 20;
    }

    /** A business objective's contract. */
    @Data
    public static class ObjectiveContract {
        /** The operations the objective needs, as the {@code @Protectable} actions name them (READ, EXPORT, ...). */
        private List<String> operations = new ArrayList<>();
        /** The resource families it works on, as the {@code @Protectable} categories name them. */
        private List<String> resourceFamilies = new ArrayList<>();
        /** Whether the objective only reads. */
        private boolean readOnly;
        /** Whether the objective may export privileged data. */
        private boolean privilegedExportAllowed;
        /** The most items one export of the objective may carry; empty for no limit. */
        private Integer maxExportItems;
    }

    /** How an agent request with no decision on record is handled at an asynchronous {@code @Protectable} method. */
    public enum UnrecordedAgentRequest {
        /** Decide it in the request, as a {@code @Protectable(sync = true)} method does, and enforce the decision. */
        DECIDE_IN_PLACE,
        /** Let it proceed while it is analysed, as a person's request does. */
        PROCEED
    }

    /**
     * How a person's call to an asynchronous {@code @Protectable} sensitive resource from a changed context is
     * answered when no verdict for that context is on record yet.
     */
    public enum ChangedContextSensitive {
        /** Return HTTP 429 ({@code ZERO_TRUST_ANALYSIS_BUSY}) with {@code Retry-After} and analyse once in background. */
        RETURN_BUSY,
        /** Wait within the request (up to {@code agent.flight.wait}) for the verdict and answer with it directly. */
        WAIT
    }

    @Data
    public static class UrlPolicySettings {
        /** Whether {@code UrlPolicyEnforcementFilter} refuses a request when policy evaluation throws an error. */
        private boolean failClosedOnError = false;
    }

    @Data
    public static class IngressRateLimit {
        private boolean enabled = false;
        private Duration window = Duration.ofMinutes(1);
        private int estimatedClusterNodes = 1;
        private int maxLocalKeys = 100_000;
        private Map<IngressRateLimitService.Tier, Integer> limits =
                new EnumMap<>(IngressRateLimitService.Settings.defaults().limits());

        public IngressRateLimitService.Settings toSettings() {
            Map<IngressRateLimitService.Tier, Integer> merged =
                    new EnumMap<>(IngressRateLimitService.Settings.defaults().limits());
            if (limits != null) {
                merged.putAll(limits);
            }
            return new IngressRateLimitService.Settings(enabled, window, estimatedClusterNodes, maxLocalKeys,
                    Map.copyOf(merged));
        }
    }

    @Data
    public static class Enumeration {
        private boolean enabled = false;
        private Duration window = Duration.ofMinutes(1);
        private int distinctIdThreshold = 25;
        private int maxTrackedIdsPerSubject = 256;
        private int maxTrackedSubjects = 20_000;
        private double minNotFoundOrDeniedRatio = 0.4;
        private int minSequentialSteps = 8;

        public EnumerationDetector.Settings toSettings() {
            return new EnumerationDetector.Settings(enabled, window, distinctIdThreshold, maxTrackedIdsPerSubject,
                    maxTrackedSubjects, minNotFoundOrDeniedRatio, minSequentialSteps);
        }
    }

    @Data
    public static class LlmBudget {
        private boolean enabled = false;
        private long maxCallsPerMinute = 600;
        private long maxTokensPerHour = 2_000_000;
        private long maxMicroDollarsPerDay = 10_000_000;
        private int estimatedClusterNodes = 1;
        private long defaultEstimatedTokensPerCall = 2_000;
        private long defaultEstimatedMicroDollarsPerCall = 500;

        public LlmBudgetGuard.Settings toSettings() {
            return new LlmBudgetGuard.Settings(enabled, maxCallsPerMinute, maxTokensPerHour, maxMicroDollarsPerDay,
                    estimatedClusterNodes);
        }
    }

    @Data
    public static class RedisSettings {
        private int timeout = 5000;
        private int updateIntervalSeconds = 30;
    }

    /** How a decision weaker than a minimum-action rule is handled. */
    public enum MinimumActionMode {
        OBSERVE,
        ENFORCE
    }

    @Data
    public static class MinimumActionSettings {
        private MinimumActionMode mode = MinimumActionMode.OBSERVE;
        private IdentityRule identity = new IdentityRule();
        private RuleSwitch newDeviceExport = new RuleSwitch();
        private PolicySatisfactionRule policySatisfaction = new PolicySatisfactionRule();

        /** The rule settings these keys give (contexa.security.zerotrust.minimum-action.*). */
        public MinimumActionRules.Settings toRules() {
            return new MinimumActionRules.Settings(identity.isEnabled(), identity.getMinDeviations(),
                    identity.getMinResourceClass(), newDeviceExport.isEnabled(), policySatisfaction.isEnabled(),
                    policySatisfaction.getAction());
        }
    }

    @Data
    public static class IdentityRule {
        private boolean enabled = true;
        private int minDeviations = 2;
        private String minResourceClass = "SENSITIVE";
    }

    /**
     * P3: the switch and the floor (a review; a verification of the user does not supply a missing record). The
     * floor is CHALLENGE or ESCALATE; any other value stops the start-up.
     */
    @Data
    public static class PolicySatisfactionRule {
        private boolean enabled = true;
        private String action = "ESCALATE";
    }

    @Data
    public static class RuleSwitch {
        private boolean enabled = true;
    }
}
