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
package io.contexa.contexacommon.security.bridge.identity;

import io.contexa.contexacommon.security.bridge.BridgeSemanticBoundaryPolicy;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.bridge.subject.ContexaDelegation;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacommon.security.subject.SubjectKind;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * The stamps the readers of a request's identity read today, made from an identity the application named: for Contexa
 * alone (a resolver or the request attribute), or by its mapper for a user its Spring Security signed in. Until those
 * readers move to {@link ContexaIdentity} (bridge v2 step B4), this is how the decision, the enforcement, the step-up
 * and the copy of the user see such a user: the copy reads the stamp's {@code email} attribute, as it reads a mail
 * address the application stated.
 */
public final class SubjectStamps {

    /** The {@code authenticationSource} of a user a resolver named. */
    public static final String RESOLVER_SOURCE = "RESOLVER";
    /** The {@code authenticationSource} of a user the application put in the request attribute. */
    public static final String REQUEST_ATTRIBUTE_SOURCE = "REQUEST_ATTRIBUTE";

    /** The {@code authenticationSource} of a user the application's Spring Security signed in. */
    public static final String SECURITY_CONTEXT_SOURCE = "SECURITY_CONTEXT";
    /** What stated a delegation the application's {@link ContexaSubjectMapper} named. */
    public static final String MAPPER_SOURCE = "MAPPER";

    private static final String SUBJECT_TYPE = "ContexaSubject";

    private SubjectStamps() {
    }

    /** The authentication stamp of a resolved identity. */
    public static AuthenticationStamp authenticationStamp(ContexaIdentity identity, RequestContextSnapshot requestContext) {
        String source = source(identity);
        return stamp(identity, null, source, source, subject(identity).getAuthorities(), requestContext);
    }

    /**
     * The authentication stamp of a user the application's Spring Security signed in and its
     * {@link ContexaSubjectMapper} named. What the mapper states comes first: the user, the mail address, the tenant,
     * the organization, the kind of subject and the facts of the sign-in. What it leaves out is what the authentication
     * says, as for a user no mapper named. The authorities are always those Spring Security gave the user.
     *
     * @param read what was read from the authentication; {@code null} when it says nothing Contexa reads (a principal
     *             object of the application's own)
     */
    public static AuthenticationStamp mappedAuthenticationStamp(ContexaIdentity identity, Authentication authentication,
                                                                @Nullable AuthenticationStamp read,
                                                                RequestContextSnapshot requestContext) {
        Collection<String> authorities = read != null
                ? read.authorities()
                : authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                        .filter(Objects::nonNull).toList();
        return stamp(identity, read, read != null ? read.authenticationSource() : SECURITY_CONTEXT_SOURCE,
                authentication.getClass().getSimpleName(), authorities, requestContext);
    }

    private static AuthenticationStamp stamp(ContexaIdentity identity, @Nullable AuthenticationStamp read, String source,
                                             String methodStandIn, Collection<String> authorities,
                                             RequestContextSnapshot requestContext) {
        ContexaSubject subject = subject(identity);
        ContexaAuthentication facts = subject.getAuthentication() != null
                ? subject.getAuthentication()
                : ContexaAuthentication.of(null);
        SubjectKind declaredKind = subject.getSubjectKind();

        Map<String, Object> attributes = new LinkedHashMap<>(read != null ? read.attributes() : Map.of());
        put(attributes, "email", subject.getEmail());
        put(attributes, "tenantId", subject.getTenantId());
        put(attributes, "organizationId", subject.getOrganizationId());
        if (declaredKind != null) {
            attributes.put("declaredSubjectKind", declaredKind.name());
        }
        attributes.put("identitySource", IdentityResolution.name(identity.getSource()));

        String principalType = fact(attributes, "principalTypeEvidenceState",
                declaredKind != null ? declaredKind.subjectType() : null, read, AuthenticationStamp::principalType,
                SUBJECT_TYPE);
        String authenticationType = fact(attributes, "authenticationTypeEvidenceState", facts.getMethod(), read,
                AuthenticationStamp::authenticationType, methodStandIn);
        String assurance = fact(attributes, "authenticationAssuranceEvidenceState", facts.getAssurance(), read,
                AuthenticationStamp::authenticationAssurance, null);
        Boolean mfa = fact(attributes, "mfaCompletedEvidenceState", facts.getMfa(), read,
                AuthenticationStamp::mfaCompleted, null);
        Instant authenticatedAt = fact(attributes, "authenticationTimeEvidenceState", facts.getAuthenticatedAt(), read,
                AuthenticationStamp::authenticationTime, null);

        String displayName = subject.getDisplayName() == null && read != null
                ? read.displayName()
                : subject.getDisplayName();
        String sessionId = subject.getSessionKey() != null ? subject.getSessionKey() : requestContext.sessionId();
        return new AuthenticationStamp(
                subject.getUserId(),
                displayName != null ? displayName : subject.getUserId(),
                principalType,
                true,
                authenticationType,
                source,
                assurance,
                mfa,
                authenticatedAt,
                sessionId,
                List.copyOf(authorities),
                attributes
        );
    }

    /**
     * One fact of a stamp, with the state of its evidence among the attributes: what the application stated; else what
     * was read from the authentication, whose evidence state is among the attributes already; else the class name that
     * stands in for it, or nothing.
     */
    @Nullable
    private static <T> T fact(Map<String, Object> attributes, String evidenceState, @Nullable T stated,
                              @Nullable AuthenticationStamp read, Function<AuthenticationStamp, T> reader,
                              @Nullable T standIn) {
        if (stated == null && read != null) {
            return reader.apply(read);
        }
        attributes.put(evidenceState, stated == null && standIn != null
                ? BridgeSemanticBoundaryPolicy.CLASS_NAME_FALLBACK
                : BridgeSemanticBoundaryPolicy.explicitOrUnavailable(stated));
        return stated != null ? stated : standIn;
    }

    /** The delegation stamp of a resolved identity whose subject states a delegation or autonomous agent kind. */
    public static Optional<DelegationStamp> delegationStamp(ContexaIdentity identity) {
        ContexaSubject subject = subject(identity);
        ContexaDelegation delegation = subject.getDelegation();
        if (delegation != null) {
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("delegationResolver", source(identity));
            return Optional.of(new DelegationStamp(
                    subject.getUserId(),
                    delegation.getAgentId(),
                    true,
                    null,
                    null,
                    delegation.getObjective(),
                    List.copyOf(delegation.getAllowedOperations()),
                    List.copyOf(delegation.getAllowedResources()),
                    delegation.getApprovalRequired(),
                    null,
                    null,
                    delegation.getExpiresAt(),
                    attributes
            ));
        }
        if (subject.getSubjectKind() == SubjectKind.AUTONOMOUS_AGENT) {
            Map<String, Object> attributes = new LinkedHashMap<>();
            attributes.put("delegationResolver", source(identity));
            attributes.put("delegationEvidenceState", BridgeSemanticBoundaryPolicy.EXPLICIT_CUSTOMER_SIGNAL);
            return Optional.of(new DelegationStamp(
                    subject.getUserId(),
                    subject.getUserId(),
                    false,
                    null,
                    null,
                    null,
                    List.of(),
                    List.of(),
                    null,
                    null,
                    null,
                    null,
                    attributes
            ));
        }
        return Optional.empty();
    }

    private static ContexaSubject subject(ContexaIdentity identity) {
        if (!identity.isResolved() || identity.getSubject() == null) {
            throw new IllegalArgumentException("An unresolved identity has no stamp");
        }
        return identity.getSubject();
    }

    private static String source(ContexaIdentity identity) {
        if (identity.isNamedByMapper()) {
            return MAPPER_SOURCE;
        }
        return identity.getSource() == ContexaIdentity.Source.REQUEST_ATTRIBUTE ? REQUEST_ATTRIBUTE_SOURCE : RESOLVER_SOURCE;
    }

    private static void put(Map<String, Object> attributes, String key, @Nullable String value) {
        if (value != null) {
            attributes.put(key, value);
        }
    }
}
