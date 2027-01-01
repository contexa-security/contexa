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
package io.contexa.contexacommon.security.bridge.web;

import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.BridgeSemanticBoundaryPolicy;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.authentication.HostPrincipalSnapshotAdapter;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.identity.SubjectStamps;
import io.contexa.contexacommon.security.bridge.resolver.AgentAccountDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.AuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.AuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.DelegationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationEffect;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

public class BridgeResolutionFilter extends OncePerRequestFilter {

    private static final long REPORT_INTERVAL_MILLIS = 60_000L;

    private final BridgeProperties properties;
    private final RequestContextCollector requestContextCollector;
    private final List<AuthenticationStampResolver> authenticationStampResolvers;
    private final List<AuthorizationStampResolver> authorizationStampResolvers;
    private final List<DelegationStampResolver> delegationStampResolvers;
    private final BridgeCoverageEvaluator bridgeCoverageEvaluator;
    private final BridgeRuntimeSupport bridgeRuntimeSupport;
    private final AtomicLong failures = new AtomicLong();
    private final AtomicLong lastReport = new AtomicLong();
    @Nullable
    private final SecurityContextRepository securityContextRepository;
    private final IdentityResolution identityResolution;

    public BridgeResolutionFilter(
            BridgeProperties properties,
            RequestContextCollector requestContextCollector,
            List<AuthenticationStampResolver> authenticationStampResolvers,
            List<AuthorizationStampResolver> authorizationStampResolvers,
            List<DelegationStampResolver> delegationStampResolvers,
            BridgeCoverageEvaluator bridgeCoverageEvaluator) {
        this(
                properties,
                requestContextCollector,
                authenticationStampResolvers,
                authorizationStampResolvers,
                delegationStampResolvers,
                bridgeCoverageEvaluator,
                null,
                null,
                null
        );
    }

    public BridgeResolutionFilter(
            BridgeProperties properties,
            RequestContextCollector requestContextCollector,
            List<AuthenticationStampResolver> authenticationStampResolvers,
            List<AuthorizationStampResolver> authorizationStampResolvers,
            List<DelegationStampResolver> delegationStampResolvers,
            BridgeCoverageEvaluator bridgeCoverageEvaluator,
            @Nullable BridgeUserMirrorSyncService bridgeUserMirrorSyncService) {
        this(
                properties,
                requestContextCollector,
                authenticationStampResolvers,
                authorizationStampResolvers,
                delegationStampResolvers,
                bridgeCoverageEvaluator,
                bridgeUserMirrorSyncService,
                null,
                null
        );
    }

    public BridgeResolutionFilter(
            BridgeProperties properties,
            RequestContextCollector requestContextCollector,
            List<AuthenticationStampResolver> authenticationStampResolvers,
            List<AuthorizationStampResolver> authorizationStampResolvers,
            List<DelegationStampResolver> delegationStampResolvers,
            BridgeCoverageEvaluator bridgeCoverageEvaluator,
            @Nullable BridgeUserMirrorSyncService bridgeUserMirrorSyncService,
            @Nullable BridgeRuntimeSupport bridgeRuntimeSupport,
            @Nullable SecurityContextRepository securityContextRepository) {
        this(
                properties,
                requestContextCollector,
                authenticationStampResolvers,
                authorizationStampResolvers,
                delegationStampResolvers,
                bridgeCoverageEvaluator,
                bridgeUserMirrorSyncService,
                bridgeRuntimeSupport,
                securityContextRepository,
                null
        );
    }

    /**
     * @param identityResolution how the identity of a request is made; without one, the resolution of an
     *                           application that declared nothing for the bridge
     */
    public BridgeResolutionFilter(
            BridgeProperties properties,
            RequestContextCollector requestContextCollector,
            List<AuthenticationStampResolver> authenticationStampResolvers,
            List<AuthorizationStampResolver> authorizationStampResolvers,
            List<DelegationStampResolver> delegationStampResolvers,
            BridgeCoverageEvaluator bridgeCoverageEvaluator,
            @Nullable BridgeUserMirrorSyncService bridgeUserMirrorSyncService,
            @Nullable BridgeRuntimeSupport bridgeRuntimeSupport,
            @Nullable SecurityContextRepository securityContextRepository,
            @Nullable IdentityResolution identityResolution) {
        this.identityResolution = identityResolution != null ? identityResolution : IdentityResolution.standard();
        this.properties = properties != null ? properties : new BridgeProperties();
        this.requestContextCollector = requestContextCollector;
        this.authenticationStampResolvers = authenticationStampResolvers != null ? List.copyOf(authenticationStampResolvers) : List.of();
        this.authorizationStampResolvers = authorizationStampResolvers != null ? List.copyOf(authorizationStampResolvers) : List.of();
        this.delegationStampResolvers = delegationStampResolvers != null ? List.copyOf(delegationStampResolvers) : List.of();
        this.bridgeCoverageEvaluator = bridgeCoverageEvaluator;
        this.bridgeRuntimeSupport = bridgeRuntimeSupport != null
                ? bridgeRuntimeSupport
                : new BridgeRuntimeSupport(this.properties, bridgeUserMirrorSyncService);
        this.securityContextRepository = securityContextRepository;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !properties.isEnabled();
    }

    /**
     * Makes the identity of the request ({@link IdentityResolution}) and keeps it under
     * {@link BridgeRequestAttributes#SUBJECT_IDENTITY}. A request of the application's signed-in Spring Security user is
     * then resolved for that user as before; where Contexa keeps an identity of its own (SANDBOX), a request the
     * application's Spring Security signed nobody in to is resolved for the user the application named for Contexa alone
     * (its resolver or the request attribute), and the security context stays empty.
     * <p>
     * This filter only observes the application's request. Whatever goes wrong while the principal, the request and the
     * stamps are read (an authentication without a name, a resolver that fails, a mirror that cannot be written) must
     * never become the application's error: the request goes on. The application's own exceptions in the chain are not
     * caught here.
     */
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        try {
            ContexaIdentity identity = identityResolution.resolve(request, auth);
            request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
            if (ContexaIdentity.signedIn(auth)) {
                resolveForTheRequest(request, response, auth, identity, false);
            } else if (keepsAnIdentityOfItsOwn()) {
                resolveForContexaAlone(request, identity);
            }
        } catch (Exception | LinkageError | StackOverflowError e) {
            reportFailure(e);
        }
        filterChain.doFilter(request, response);
    }

    /**
     * The user a protected method is decided for, made known after this filter ran (an application that signs the
     * user in to Spring Security, or puts the user in the request attribute, in an MVC interceptor or a controller).
     * Called at the decision; a request resolved for its user already is left as it is, and the application's resolver,
     * called once a request, is not called again: the user it named stays the request's where the order of the sources asks
     * it first, or where the application's Spring Security holds somebody Contexa cannot name. Only where Contexa keeps an
     * identity of its own (SANDBOX): under FULL, Contexa's chain signs the users in. Nothing of it may fail the call.
     */
    public void resolveAtDecision(@Nullable HttpServletRequest request) {
        if (request == null || shouldNotFilter(request) || !keepsAnIdentityOfItsOwn()) {
            return;
        }
        try {
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            boolean signedIn = ContexaIdentity.signedIn(auth);
            ContexaIdentity known = ContexaIdentity.current(request);
            boolean forContexaAlone = request.getAttribute(BridgeRequestAttributes.IDENTITY) instanceof Authentication;
            boolean resolved = signedIn
                    ? request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT) != null && !forContexaAlone
                    : forContexaAlone;
            if (resolved && !identityResolution.isNamedSince(request, known)) {
                return;
            }
            ContexaIdentity identity = identityResolution.resolveAtDecision(request, auth, known);
            if (!identity.isResolved() && (!signedIn || (known != null && known.isResolved()))) {
                // Nothing new is known of the request's user, and a user known already stays the request's.
                return;
            }
            request.removeAttribute(BridgeRequestAttributes.IDENTITY);
            request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
            if (signedIn) {
                resolveForTheRequest(request, null, auth, identity, false);
            } else {
                resolveForContexaAlone(request, identity);
            }
        } catch (Exception | LinkageError | StackOverflowError e) {
            reportFailure(e);
        }
    }

    /**
     * Whom a protected call is decided for on a thread the application gave its user's security context to and no request
     * ({@link IdentityResolution#resolveWithoutRequest}): the user of its requests, so the decisions of the one are those
     * of the other. {@code null} when Spring Security's own name of the user stands. Nothing of it may fail the call.
     */
    @Nullable
    public ContexaIdentity identityWithoutRequest(@Nullable Authentication authentication) {
        if (!properties.isEnabled()) {
            return null;
        }
        try {
            return identityResolution.resolveWithoutRequest(authentication);
        } catch (Exception | LinkageError | StackOverflowError e) {
            reportFailure(e);
            return null;
        }
    }

    /** Where Contexa does not write the application's security context, its decisions read an identity of its own. */
    private boolean keepsAnIdentityOfItsOwn() {
        return !properties.operatingBehaviour().writesSecurityContext();
    }

    /**
     * A request without a signed-in user of the application's Spring Security: the user the application named for
     * Contexa alone (its resolver or the request attribute) becomes Contexa's identity of the request, with the
     * authorization its authorities state and the delegation it states. Nothing the application did not name is read: a
     * request whose identity did not resolve is left exactly as it came.
     */
    private void resolveForContexaAlone(HttpServletRequest request, ContexaIdentity identity) {
        if (identity.isNamedForContexa()) {
            recordNamed(request, null, identity, false);
        }
    }

    /**
     * ContexaBridge.signedIn: the application tells Contexa that the user it names signed in on this
     * request. The user becomes Contexa's identity of the request, as one the application names in the request attribute
     * does, and the sign-in waits for the copy of the user (within the guard's bound), which writes when and from where the
     * user signed in. A request on Contexa's own paths is left alone, as at any sign-in.
     *
     * @return the identity the subject made; unresolved when its user id breaks the rules, and nothing else is done then
     */
    public ContexaIdentity signedIn(HttpServletRequest request, ContexaSubject subject) {
        ContexaIdentity identity = identityResolution.named(subject, SecurityContextHolder.getContext().getAuthentication());
        if (shouldNotFilter(request)) {
            return identity;
        }
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
        if (identity.isResolved()) {
            recordNamed(request, null, identity, true);
        }
        return identity;
    }

    /**
     * A request of a user the application named for Contexa: the facts of the sign-in, the authorities and the delegation
     * are those the application stated of that user, and the copy is that user's. Where its Spring Security holds an
     * authentication too ({@code auth}), such as a technical account the application runs under or a principal only the
     * application knows, nothing of that one is the user's; only an agent named by a signed token is the request's still.
     */
    private void recordNamed(HttpServletRequest request, @Nullable Authentication auth, ContexaIdentity identity,
                             boolean signIn) {
        RequestContextSnapshot requestContext = requestContextCollector.collect(request);
        AuthenticationStamp authenticationStamp = SubjectStamps.authenticationStamp(identity, requestContext);
        AuthorizationStamp authorizationStamp = bridgeRuntimeSupport.deriveAuthorizationStamp(
                authenticationStamp, requestContext.requestUri(), requestContext.method()).orElse(null);
        DelegationStamp delegationStamp = (auth != null
                ? resolveDelegationStamp(request, requestContext, identity)
                : SubjectStamps.delegationStamp(identity)).orElse(null);
        Resolution resolution = record(request, null, auth, requestContext, authenticationStamp, authorizationStamp,
                delegationStamp, signIn);
        if (auth == null) {
            bridgeRuntimeSupport.bindRequestIdentity(request, resolution.result(), resolution.userSync());
        }
    }

    /**
     * The stamps of a sign-in. This filter met the request before its authentication existed, and a sign-in usually ends
     * the request there, so whoever sends the sign-in for analysis asks for them: the resolution of any request, with the
     * authentication the sign-in put in the security context. Nothing of it may fail the sign-in. The sign-in is where the
     * copy of the application's user is made, so it waits for it (within the guard's bound), and the requests after it
     * find the copy kept.
     */
    public void resolveSignIn(HttpServletRequest request, Authentication authentication) {
        if (shouldNotFilter(request)) {
            return;
        }
        try {
            ContexaIdentity identity = identityResolution.resolveAgainWithoutTheResolver(request, authentication);
            request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
            resolveForTheRequest(request, null, authentication, identity, true);
        } catch (Exception | LinkageError | StackOverflowError e) {
            reportFailure(e);
        }
    }

    private void reportFailure(Throwable failure) {
        long now = System.currentTimeMillis();
        long count = failures.incrementAndGet();
        long last = lastReport.get();
        if (now - last >= REPORT_INTERVAL_MILLIS && lastReport.compareAndSet(last, now)) {
            logger.warn("Contexa could not read this request's authentication and let the request go on ("
                    + count + " so far): " + failure, failure);
        }
    }

    /**
     * A request of the application's signed-in Spring Security user. What the application's mapper states about that user
     * and the sign-in comes before what the authentication says. The snapshot of the host's principal is of one the host
     * gives a name; for a principal object only the mapper can name there is none, and the request is resolved without it.
     * A user the mapper failed on is unknown: no facts of the sign-in and no copy are made under the name Spring Security
     * holds, which may not be that user's id.
     * A user the application named for Contexa is the user of the request, whoever its Spring Security holds.
     */
    private void resolveForTheRequest(HttpServletRequest request, @Nullable HttpServletResponse response, Authentication auth,
                                      ContexaIdentity identity, boolean signIn) {
        if (identity.isNamedForContexa()) {
            recordNamed(request, auth, identity, signIn);
            return;
        }
        if (!identity.isUnknownToTheMapper() && (!identity.isNamedByMapper()
                || ContexaIdentity.springSecurityName(auth) != null)) {
            request.setAttribute(
                    BridgeRequestAttributes.HOST_PRINCIPAL_SNAPSHOT,
                    HostPrincipalSnapshotAdapter.INSTANCE.snapshot(auth));
        }
        RequestContextSnapshot requestContext = requestContextCollector.collect(request);
        // A user the mapper failed on has another copy, maybe, than the one of the name Spring Security holds.
        AuthenticationStamp read = identity.isUnknownToTheMapper() ? null
                : resolveAuthenticationStamp(request, requestContext).orElse(null);
        AuthenticationStamp authenticationStamp = identity.isNamedByMapper()
                ? SubjectStamps.mappedAuthenticationStamp(identity, auth, read, requestContext)
                : read;
        AuthorizationStamp authorizationStamp = resolveAuthorizationStamp(request, requestContext)
                .or(() -> bridgeRuntimeSupport.deriveAuthorizationStamp(authenticationStamp, requestContext.requestUri(), requestContext.method()))
                .orElse(null);
        DelegationStamp delegationStamp = resolveDelegationStamp(request, requestContext, identity).orElse(null);
        record(request, response, auth, requestContext, authenticationStamp, authorizationStamp, delegationStamp, signIn);
    }

    /**
     * The stamps of the request, and the copy of its user, written to the request. The application's request never waits
     * for Contexa's database for the copy of its user; a sign-in does.
     */
    private Resolution record(HttpServletRequest request, @Nullable HttpServletResponse response, @Nullable Authentication auth,
                              RequestContextSnapshot requestContext, @Nullable AuthenticationStamp authenticationStamp,
                              @Nullable AuthorizationStamp authorizationStamp, @Nullable DelegationStamp delegationStamp,
                              boolean signIn) {
        BridgeUserMirrorSyncResult userSyncResult = bridgeRuntimeSupport.synchronizeUser(
                auth, authenticationStamp, authorizationStamp, requestContext, signIn);

        BridgeResolutionResult result = new BridgeResolutionResult(
                requestContext,
                authenticationStamp,
                authorizationStamp,
                delegationStamp,
                bridgeCoverageEvaluator.evaluate(authenticationStamp, authorizationStamp, delegationStamp)
        );

        bridgeRuntimeSupport.writeResolutionAttributes(request, result, userSyncResult);
        bridgeRuntimeSupport.populateSecurityContext(authenticationStamp, result, userSyncResult, false);
        if (authenticationStamp != null && authenticationStamp.authenticated()) {
            bridgeRuntimeSupport.persistSecurityContext(securityContextRepository, request, response);
        }
        return new Resolution(result, userSyncResult);
    }

    private record Resolution(BridgeResolutionResult result, @Nullable BridgeUserMirrorSyncResult userSync) {
    }

    private Optional<AuthenticationStamp> resolveAuthenticationStamp(HttpServletRequest request, RequestContextSnapshot requestContext) {
        for (AuthenticationStampResolver resolver : authenticationStampResolvers) {
            Optional<AuthenticationStamp> resolved = resolver.resolve(request, requestContext, properties);
            if (resolved.isPresent() && resolved.get().principalId() != null && !resolved.get().principalId().isBlank()) {
                return resolved;
            }
        }
        return Optional.empty();
    }

    private Optional<AuthorizationStamp> resolveAuthorizationStamp(HttpServletRequest request, RequestContextSnapshot requestContext) {
        List<AuthorizationStamp> candidates = new ArrayList<>();
        for (AuthorizationStampResolver resolver : authorizationStampResolvers) {
            Optional<AuthorizationStamp> resolved = resolver.resolve(request, requestContext, properties);
            if (resolved.isPresent()) {
                candidates.add(resolved.get());
            }
        }
        if (candidates.isEmpty()) {
            return Optional.empty();
        }
        boolean conflict = hasExplicitEffectConflict(candidates);
        AuthorizationStamp selected = selectBestAuthorizationEvidence(candidates, conflict);
        return Optional.of(mergeAuthorizationEvidence(candidates, selected, conflict));
    }

    private boolean hasExplicitEffectConflict(List<AuthorizationStamp> candidates) {
        boolean allow = candidates.stream().anyMatch(stamp -> stamp.effect() == AuthorizationEffect.ALLOW);
        boolean deny = candidates.stream().anyMatch(stamp -> stamp.effect() == AuthorizationEffect.DENY);
        return allow && deny;
    }

    private AuthorizationStamp selectBestAuthorizationEvidence(List<AuthorizationStamp> candidates, boolean conflict) {
        AuthorizationStamp selected = null;
        int selectedScore = Integer.MIN_VALUE;
        for (AuthorizationStamp candidate : candidates) {
            if (conflict && candidate.effect() != AuthorizationEffect.DENY) {
                continue;
            }
            int score = authorizationEvidenceScore(candidate);
            if (selected == null || score > selectedScore) {
                selected = candidate;
                selectedScore = score;
            }
        }
        return selected != null ? selected : candidates.get(0);
    }

    private int authorizationEvidenceScore(AuthorizationStamp stamp) {
        int score = stamp.effect() != AuthorizationEffect.UNKNOWN ? 100 : 0;
        String source = stamp.decisionSource();
        if ("SECURITY_CONTEXT".equalsIgnoreCase(source)) {
            score += 40;
        } else if ("SESSION".equalsIgnoreCase(source)) {
            score += 30;
        } else if ("REQUEST_ATTRIBUTE".equalsIgnoreCase(source)) {
            score += 20;
        } else if ("HEADER".equalsIgnoreCase(source)) {
            score += 10;
        } else if ("AUTHENTICATION_DERIVED".equalsIgnoreCase(source)) {
            score += 5;
        }
        score += hasText(stamp.policyId()) ? 4 : 0;
        score += hasText(stamp.policyVersion()) ? 2 : 0;
        score += stamp.privileged() != null ? 2 : 0;
        score += !stamp.scopeTags().isEmpty() ? 1 : 0;
        score += !stamp.effectiveRoles().isEmpty() ? 1 : 0;
        score += !stamp.effectiveAuthorities().isEmpty() ? 1 : 0;
        return score;
    }

    private AuthorizationStamp mergeAuthorizationEvidence(
            List<AuthorizationStamp> candidates,
            AuthorizationStamp selected,
            boolean conflict) {
        LinkedHashSet<String> scopeTags = new LinkedHashSet<>();
        LinkedHashSet<String> roles = new LinkedHashSet<>();
        LinkedHashSet<String> authorities = new LinkedHashSet<>();
        LinkedHashSet<String> evidenceSources = new LinkedHashSet<>();
        LinkedHashSet<String> conflictEvidence = new LinkedHashSet<>();
        Boolean privileged = null;
        String policyId = selected.policyId();
        String policyVersion = selected.policyVersion();

        for (AuthorizationStamp candidate : candidates) {
            scopeTags.addAll(candidate.scopeTags());
            roles.addAll(candidate.effectiveRoles());
            authorities.addAll(candidate.effectiveAuthorities());
            if (hasText(candidate.decisionSource())) {
                evidenceSources.add(candidate.decisionSource());
            }
            if (candidate.effect() != AuthorizationEffect.UNKNOWN) {
                conflictEvidence.add(candidate.decisionSource() + ":" + candidate.effect().name());
            }
            if (Boolean.TRUE.equals(candidate.privileged())) {
                privileged = true;
            } else if (privileged == null && Boolean.FALSE.equals(candidate.privileged())) {
                privileged = false;
            }
            policyId = firstNonBlank(policyId, candidate.policyId());
            policyVersion = firstNonBlank(policyVersion, candidate.policyVersion());
        }

        Map<String, Object> attributes = new LinkedHashMap<>(selected.attributes());
        attributes.put("authorizationEvidenceSources", List.copyOf(evidenceSources));
        attributes.put("authorizationEvidenceCount", candidates.size());
        if (conflict) {
            attributes.put("authorizationConflict", true);
            attributes.put("authorizationConflictResolution", "DENY_FAIL_SAFE");
            attributes.put("authorizationConflictEvidence", List.copyOf(conflictEvidence));
        }

        return new AuthorizationStamp(
                selected.subjectId(),
                selected.resourceId(),
                selected.action(),
                conflict ? AuthorizationEffect.DENY : selected.effect(),
                privileged,
                List.copyOf(scopeTags),
                policyId,
                policyVersion,
                conflict ? "CONFLICT_FAIL_SAFE" : selected.decisionSource(),
                selected.decisionTime(),
                List.copyOf(roles),
                List.copyOf(authorities),
                attributes
        );
    }

    private String firstNonBlank(String first, String second) {
        return hasText(first) ? first : second;
    }

    private boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    /**
     * The agent of the request: the one a signed access token names, else the one the application states of the user it
     * named (its mapper, its resolver or the request attribute), else the one the delegation resolvers know, such as an
     * approved agent signed in with its own account. The account the application's Spring Security holds is not the user
     * the application named for Contexa, so that account is not asked for then.
     */
    private Optional<DelegationStamp> resolveDelegationStamp(HttpServletRequest request, RequestContextSnapshot requestContext,
                                                             ContexaIdentity identity) {
        Optional<DelegationStamp> resolved = resolveDelegationStamp(request, requestContext, !identity.isNamedForContexa());
        if (!(identity.isNamedByMapper() || identity.isNamedForContexa())
                || resolved.filter(BridgeResolutionFilter::namedByASignedToken).isPresent()) {
            return resolved;
        }
        return SubjectStamps.delegationStamp(identity).or(() -> resolved);
    }

    private static boolean namedByASignedToken(DelegationStamp stamp) {
        return BridgeSemanticBoundaryPolicy.SIGNED_TOKEN_CLAIM.equals(stamp.attributes().get("delegationEvidenceState"));
    }

    private Optional<DelegationStamp> resolveDelegationStamp(HttpServletRequest request, RequestContextSnapshot requestContext,
                                                             boolean ofTheSignedInAccount) {
        for (DelegationStampResolver resolver : delegationStampResolvers) {
            if (!ofTheSignedInAccount && resolver instanceof AgentAccountDelegationStampResolver) {
                continue;
            }
            Optional<DelegationStamp> resolved = resolver.resolve(request, requestContext, properties);
            if (resolved.isPresent()) {
                return resolved;
            }
        }
        return Optional.empty();
    }
}
