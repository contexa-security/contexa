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
package io.contexa.contexacommon.security.bridge;

import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;

import java.security.Principal;
import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The identity Contexa resolved for a request: an immutable value of the request's scope with the user the
 * application named ({@link ContexaSubject}), where it came from ({@link Source}), the outcome ({@link Outcome}) and what
 * broke the legacy integration standard ({@link SubjectProblem}). Contexa keeps it under
 * {@link BridgeRequestAttributes#SUBJECT_IDENTITY}; {@link #current} reads it.
 * <p>
 * Until the readers of an identity move to this value, the static methods below keep the rule for the user Contexa
 * decides a request for, and the one rule that names the subject of an authentication:
 * <ul>
 *   <li>The application's signed-in user, when its security context holds one: Contexa reads it and never replaces it.</li>
 *   <li>Else the user the bridge resolved for Contexa alone ({@link BridgeRequestAttributes#IDENTITY}): a legacy
 *       application that signs its users in without Spring Security, through its session, a request attribute or an
 *       explicit handoff. It lives in the request only, so the application's security context stays as it left it.</li>
 *   <li>Else the security context as it is: nobody, or an anonymous visitor, as before.</li>
 * </ul>
 * Where Contexa signs the application's users in itself (FULL), its chain writes the security context and the bridge
 * keeps no identity of its own, so this is the security context's user.
 */
@Slf4j
public final class ContexaIdentity {

    private static final Set<Class<?>> UNNAMED_PRINCIPALS_REPORTED = ConcurrentHashMap.newKeySet();
    private static final ThreadLocal<ContexaIdentity> WITHOUT_REQUEST = new ThreadLocal<>();
    private static final ContexaIdentity ABSENT = new ContexaIdentity(null, null, Outcome.ABSENT, Set.of(), null, null, false);

    /** Where the identity of a request came from. */
    public enum Source {
        /** The application's Spring Security signed the user in, and its security context holds the user. */
        SPRING_SECURITY,
        /** The application's {@code ContexaSubjectResolver} named the user. */
        RESOLVER,
        /** The application put the user under {@link ContexaSubject#REQUEST_ATTRIBUTE}. */
        REQUEST_ATTRIBUTE,
        /** One of Contexa's own accounts: the console's administrator, or a user Contexa's main chain signs in. */
        CONTEXA_ACCOUNT
    }

    /** What resolving the identity of a request came to. */
    public enum Outcome {
        /** A user, perhaps without a mail address. */
        RESOLVED,
        /** Nobody signed in to the request. */
        ABSENT,
        /** The application named a user that breaks the standard: the request goes on without a Contexa identity. */
        INVALID,
        /** The application's resolver or mapper failed: the request goes on without a Contexa identity. */
        FAILED
    }

    @Nullable
    private final ContexaSubject subject;
    @Nullable
    private final Source source;
    private final Outcome outcome;
    private final Set<SubjectProblem> problems;
    @Nullable
    private final Authentication authentication;
    @Nullable
    private final Authentication beside;
    private final boolean namedByMapper;

    private ContexaIdentity(@Nullable ContexaSubject subject, @Nullable Source source, Outcome outcome,
                            Set<SubjectProblem> problems, @Nullable Authentication authentication,
                            @Nullable Authentication beside, boolean namedByMapper) {
        this.subject = subject;
        this.source = source;
        this.outcome = outcome;
        this.problems = problems;
        this.authentication = authentication;
        this.beside = beside;
        this.namedByMapper = namedByMapper;
    }

    /**
     * A resolved identity.
     *
     * @param authentication the application's signed-in authentication it was read from (Spring Security or one of
     *                       Contexa's accounts), whose standard token facts the decisions read; {@code null} otherwise
     */
    public static ContexaIdentity resolved(ContexaSubject subject, Source source, Collection<SubjectProblem> problems,
                                           @Nullable Authentication authentication) {
        return resolved(subject, source, problems, authentication, null, false);
    }

    /**
     * The resolved identity of a user the application named for Contexa, with its {@code ContexaSubjectResolver} or the
     * request attribute.
     *
     * @param beside the authentication the application's Spring Security held meanwhile, such as a technical account the
     *               whole application runs under: none of the user's, and the one the user was named with
     */
    public static ContexaIdentity namedForContexa(ContexaSubject subject, Source source,
                                                  Collection<SubjectProblem> problems, @Nullable Authentication beside) {
        return resolved(subject, source, problems, null, signedIn(beside) ? beside : null, false);
    }

    /**
     * The resolved identity of a user the application's Spring Security signed in and its {@code ContexaSubjectMapper}
     * named, so what the subject states about the user and the sign-in is the application's own word.
     */
    public static ContexaIdentity mapped(ContexaSubject subject, Collection<SubjectProblem> problems,
                                         Authentication authentication) {
        Objects.requireNonNull(authentication, "authentication");
        return resolved(subject, Source.SPRING_SECURITY, problems, authentication, null, true);
    }

    private static ContexaIdentity resolved(ContexaSubject subject, Source source, Collection<SubjectProblem> problems,
                                            @Nullable Authentication authentication, @Nullable Authentication beside,
                                            boolean namedByMapper) {
        Objects.requireNonNull(subject, "subject");
        Objects.requireNonNull(source, "source");
        if (!subject.hasUserId()) {
            throw new IllegalArgumentException("A subject without a user id is no resolved identity");
        }
        return new ContexaIdentity(subject, source, Outcome.RESOLVED, copy(problems), authentication, beside, namedByMapper);
    }

    /** An identity that did not resolve: nobody, a user that breaks the standard, or a failure. */
    public static ContexaIdentity unresolved(Outcome outcome, Collection<SubjectProblem> problems) {
        Objects.requireNonNull(outcome, "outcome");
        if (outcome == Outcome.RESOLVED) {
            throw new IllegalArgumentException("A resolved identity has a subject");
        }
        if (outcome == Outcome.ABSENT && problems.isEmpty()) {
            return ABSENT;
        }
        return new ContexaIdentity(null, null, outcome, copy(problems), null, null, false);
    }

    /**
     * The identity of a user the application's Spring Security signed in, whose {@code ContexaSubjectMapper} failed and
     * whom no other source named. The mapper may give that user another id than the name Spring Security holds, so the
     * name does not stand in for it ({@link #userId}): the decisions of the one are not those of the other.
     */
    public static ContexaIdentity unknownToTheMapper(Collection<SubjectProblem> problems, Authentication authentication) {
        Objects.requireNonNull(authentication, "authentication");
        return new ContexaIdentity(null, null, Outcome.FAILED, copy(problems), authentication, null, false);
    }

    /** A request nobody signed in to. */
    public static ContexaIdentity absent() {
        return ABSENT;
    }

    /**
     * Says whom this thread's protected call is for, where it has no request to keep the identity on: a thread of the
     * application's own that was given its user's security context. {@link #userId(HttpServletRequest, Principal)}
     * answers with it for the very authentication it was read from, as it does with the identity of a request.
     *
     * @return what was said before, which the caller says again when the call is over
     */
    @Nullable
    public static ContexaIdentity bindWithoutRequest(@Nullable ContexaIdentity identity) {
        ContexaIdentity before = WITHOUT_REQUEST.get();
        if (identity != null) {
            WITHOUT_REQUEST.set(identity);
        } else {
            WITHOUT_REQUEST.remove();
        }
        return before;
    }

    @Nullable
    private static ContexaIdentity currentWithoutRequest(@Nullable Principal principal) {
        ContexaIdentity identity = WITHOUT_REQUEST.get();
        return identity != null && principal != null && identity.getAuthentication() == principal ? identity : null;
    }

    /** The identity Contexa resolved for a request; {@code null} when it resolved none yet. */
    @Nullable
    public static ContexaIdentity current(@Nullable HttpServletRequest request) {
        return request != null && request.getAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY) instanceof ContexaIdentity identity
                ? identity
                : null;
    }

    /**
     * The identity Contexa resolved for a request or, on a thread without one, for the very authentication the application
     * gave the thread ({@link #bindWithoutRequest}); {@code null} when it resolved none.
     */
    @Nullable
    public static ContexaIdentity current(@Nullable HttpServletRequest request, @Nullable Principal principal) {
        return request != null ? current(request) : currentWithoutRequest(principal);
    }

    private static Set<SubjectProblem> copy(Collection<SubjectProblem> problems) {
        if (problems == null || problems.isEmpty()) {
            return Set.of();
        }
        return Collections.unmodifiableSet(EnumSet.copyOf(problems));
    }

    /** The user, when the identity resolved. */
    @Nullable
    public ContexaSubject getSubject() {
        return subject;
    }

    /** The user id, when the identity resolved. */
    @Nullable
    public String getUserId() {
        return subject != null ? subject.getUserId() : null;
    }

    @Nullable
    public Source getSource() {
        return source;
    }

    public Outcome getOutcome() {
        return outcome;
    }

    /** What broke the standard on the way, whether the identity resolved or not. */
    public Set<SubjectProblem> getProblems() {
        return problems;
    }

    /** The application's signed-in authentication the identity was read from, when it came from one. */
    @Nullable
    public Authentication getAuthentication() {
        return authentication;
    }

    public boolean isResolved() {
        return outcome == Outcome.RESOLVED;
    }

    /**
     * Whether the identity is the one of a request whose security context holds the given authentication: it was read from
     * that very one, or the application named the user for Contexa while its Spring Security held that one. When nobody is
     * signed in there, it is the user the application named itself. An identity met before a sign-in of the same request,
     * and not resolved again since, is not the one of the authentication that sign-in left.
     */
    public boolean isOf(@Nullable Authentication current) {
        return signedIn(current)
                ? Objects.equals(authentication != null ? authentication : beside, current)
                : authentication == null;
    }

    /**
     * Whether the application named the user for Contexa, with its {@code ContexaSubjectResolver} or the request attribute:
     * what it stated is all that is known of the user. Its Spring Security may hold another authentication meanwhile, such
     * as a technical account the whole application runs under, whose authorities and facts are not the user's.
     */
    public boolean isNamedForContexa() {
        return isResolved() && (source == Source.RESOLVER || source == Source.REQUEST_ATTRIBUTE);
    }

    /** Whether the application's {@code ContexaSubjectMapper} named the user its Spring Security signed in. */
    public boolean isNamedByMapper() {
        return namedByMapper;
    }

    /** Whether the application's mapper failed on the user its Spring Security signed in, and nothing else named that user. */
    public boolean isUnknownToTheMapper() {
        return !isResolved() && authentication != null;
    }

    /** Whether the identity resolved without a mail address a verification code can be sent to. */
    public boolean isEmailMissing() {
        return subject != null && !subject.hasEmail();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof ContexaIdentity that
                && Objects.equals(subject, that.subject)
                && source == that.source
                && outcome == that.outcome
                && problems.equals(that.problems)
                && Objects.equals(authentication, that.authentication)
                && Objects.equals(beside, that.beside)
                && namedByMapper == that.namedByMapper;
    }

    @Override
    public int hashCode() {
        return Objects.hash(subject, source, outcome, problems, authentication, beside, namedByMapper);
    }

    @Override
    public String toString() {
        return "ContexaIdentity[outcome=" + outcome + ", source=" + source + ", subject=" + subject + ", problems="
                + problems + "]";
    }

    /** The user a request is decided for; the application's security context when the request is unknown. */
    @Nullable
    public static Authentication of(@Nullable HttpServletRequest request) {
        Authentication application = SecurityContextHolder.getContext().getAuthentication();
        if (signedIn(application) || request == null) {
            return application;
        }
        return request.getAttribute(BridgeRequestAttributes.IDENTITY) instanceof Authentication bridged && signedIn(bridged)
                ? bridged
                : application;
    }

    /**
     * The user id Contexa decides a request for: the identity it resolved for the request
     * ({@link #current}), so a user the application's {@code ContexaSubjectMapper} or resolver named is the one keyed;
     * without a resolved identity (a request the bridge filter has not seen yet, or a user the application signed in
     * after it), the subject of the request's authentication ({@link #of}, {@link #subjectId}); null when the request
     * names nobody, or a user the application's mapper failed on ({@link #isUnknownToTheMapper}).
     */
    @Nullable
    public static String userId(@Nullable HttpServletRequest request) {
        ContexaIdentity identity = current(request);
        if (identity != null && identity.isResolved()) {
            return identity.getUserId();
        }
        Authentication authentication = of(request);
        return signedIn(authentication) ? nameStandingIn(identity, authentication) : null;
    }

    /**
     * The user id Contexa decides a request for, with the principal the caller holds standing in when the request has no
     * resolved identity: the identity Contexa resolved for the request ({@link #current}), else the subject of the given
     * authentication ({@link #subjectId}). For a caller that is handed the authentication, such as a sign-in, where the
     * security context may not hold that authentication yet, or a controller given its principal; null when neither
     * names a user (an anonymous visitor names none). A principal that is no authentication, such as the servlet
     * container's signed-in user, is named by its standard {@link Principal#getName()}.
     */
    @Nullable
    public static String userId(@Nullable HttpServletRequest request, @Nullable Principal principal) {
        ContexaIdentity identity = current(request, principal);
        if (identity != null && identity.isResolved()) {
            return identity.getUserId();
        }
        if (principal == null || principal instanceof AnonymousAuthenticationToken) {
            return null;
        }
        if (principal instanceof Authentication authentication) {
            return nameStandingIn(identity, authentication);
        }
        return usable(principal.getName());
    }

    /**
     * The name of an authentication, where the request has no resolved identity: none for the user the application's mapper
     * failed on, as the name may not be the id the mapper gives that user.
     */
    @Nullable
    private static String nameStandingIn(@Nullable ContexaIdentity identity, Authentication authentication) {
        String name = subjectId(authentication);
        boolean unknown = name != null && identity != null && identity.isUnknownToTheMapper()
                && name.equals(subjectId(identity.getAuthentication()));
        return unknown ? null : name;
    }

    /**
     * What names the sign-in of a request for an application without sessions: the session key of the identity Contexa
     * resolved for it ({@code ContexaSubject.getSessionKey()}, the {@code sid} claim of a token); null when it states none.
     */
    @Nullable
    public static String sessionKey(@Nullable HttpServletRequest request) {
        ContexaIdentity identity = current(request);
        return identity != null && identity.isResolved() && identity.getSubject() != null
                ? identity.getSubject().getSessionKey()
                : null;
    }

    /**
     * The subject an authentication's decisions are keyed by: its name, trimmed, as Spring Security gives it (a token's
     * principal claim, {@code sub} by default; a user's username), for the kinds Spring Security names a user by. Every
     * reader of a subject from an authentication alone uses this, so one person is one subject whichever way the request
     * came; null when it names nobody. A reader that has the request uses {@link #userId}.
     * <p>
     * A principal of none of those kinds (an application's own object, a map) is named by its {@code toString()} only,
     * which for such an object differs from one request to the next or carries every field. Contexa does not read its
     * fields: it names no subject, the application is told once for each class, and the application names
     * the user with a {@code ContexaSubjectMapper}.
     */
    @Nullable
    public static String subjectId(@Nullable Authentication authentication) {
        return nameOf(authentication, true);
    }

    /**
     * The same name as {@link #subjectId}, for a reader of what Spring Security itself says about a user the application's
     * {@code ContexaSubjectMapper} may have named: a principal of no kind Spring Security names a user by has none, and the
     * application is not told to declare the mapper it has.
     */
    @Nullable
    public static String springSecurityName(@Nullable Authentication authentication) {
        return nameOf(authentication, false);
    }

    @Nullable
    private static String nameOf(@Nullable Authentication authentication, boolean tellTheApplication) {
        if (authentication == null) {
            return null;
        }
        String name = authentication.getName();
        Object principal = authentication.getPrincipal();
        String webAuthnName = WebAuthnAuthenticationSupport.userName(principal);
        if (webAuthnName != null) {
            return usable(webAuthnName);
        }
        if (namedByItsText(principal, name)) {
            if (tellTheApplication && UNNAMED_PRINCIPALS_REPORTED.add(principal.getClass())) {
                log.error("[Contexa] The signed-in principal of type {} is none of the kinds Spring Security names a user"
                                + " by, so Contexa does not know who it is and reads none of its fields. Add a"
                                + " ContexaSubjectMapper bean that names the user, or sign the user in with a UserDetails.",
                        principal.getClass().getName());
            }
            return null;
        }
        return usable(name);
    }

    /**
     * A name as a user id: without the white space around it, and none at all when it is longer than a user id may be
     * ({@link ContexaSubject#MAX_TEXT_LENGTH}), since no decision on such a user can be stored and cutting the name off
     * would take two users for one.
     */
    @Nullable
    private static String usable(@Nullable String name) {
        String stripped = name != null ? name.strip() : "";
        return stripped.isEmpty() || stripped.length() > ContexaSubject.MAX_TEXT_LENGTH ? null : stripped;
    }

    private static boolean namedByItsText(@Nullable Object principal, @Nullable String name) {
        return principal != null && name != null
                && !(principal instanceof UserDetails)
                && !(principal instanceof AuthenticatedPrincipal)
                && !(principal instanceof Principal)
                && !(principal instanceof CharSequence)
                && name.equals(principal.toString());
    }

    /** Whether an authentication is a signed-in user: authenticated, and no anonymous visitor. */
    public static boolean signedIn(@Nullable Authentication authentication) {
        return authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken);
    }
}
