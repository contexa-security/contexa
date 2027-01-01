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
package io.contexa.contexaiam.security.xacml.pdp.evaluation;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.CustomMethodSecurityExpressionRoot;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.url.CustomWebSecurityExpressionRoot;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.when;

/**
 * The AI conditions of a policy ({@code #ai.isAllowed()}) read the decision of the user Contexa decides the request for. An
 * application whose mapper or resolver names that user has the decision stored under that name, not under the name its
 * Spring Security holds.
 */
@DisplayName("The AI conditions of a policy read the decision of the user Contexa decides the request for")
class StoredDecisionOfANamedUserTest {

    private final ZeroTrustActionRepository decisions = mock(ZeroTrustActionRepository.class);
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");

    @AfterEach
    void clear() {
        RequestContextHolder.resetRequestAttributes();
        SecurityContextHolder.clearContext();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"url, named by the mapper", "url, named by the resolver", "method, named by the mapper",
            "method, named by the resolver"})
    void theStoredBlockIsRead(String where) {
        String user = "kim-" + UUID.randomUUID();
        Authentication spring = UsernamePasswordAuthenticationToken.authenticated("E-1001", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        ContexaSubject subject = ContexaSubject.of(user, user + "@corp.example").build();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, where.endsWith("mapper")
                ? ContexaIdentity.mapped(subject, Set.of(), spring)
                : ContexaIdentity.resolved(subject, ContexaIdentity.Source.RESOLVER, Set.of(), null));
        SecurityContextHolder.setContext(new SecurityContextImpl(spring));
        blocked(user);

        assertThat(root(where, spring).isBlocked()).as(where).isTrue();
    }

    /** A policy simulation, and the second look at an agent's request as its delegator, evaluate another person's authentication. */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"url", "method"})
    void anotherPersonsConditionDoesNotReadTheDecisionOfTheRequestsUser(String where) {
        Authentication spring = UsernamePasswordAuthenticationToken.authenticated("E-1001", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        Authentication simulated = UsernamePasswordAuthenticationToken.authenticated("lee-2", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.mapped(
                ContexaSubject.of("kim-1", "kim-1@corp.example").build(), Set.of(), spring));
        SecurityContextHolder.setContext(new SecurityContextImpl(spring));

        blocked("kim-1");
        assertThat(root(where, simulated).isBlocked()).isFalse();
        blocked("lee-2");
        assertThat(root(where, simulated).isBlocked()).isTrue();
    }

    private void blocked(String user) {
        reset(decisions);
        when(decisions.getCurrentAction(any())).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);
        when(decisions.getCurrentAction(any(), any())).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);
        when(decisions.getCurrentAction(eq(user))).thenReturn(ZeroTrustAction.BLOCK);
        when(decisions.getCurrentAction(eq(user), any())).thenReturn(ZeroTrustAction.BLOCK);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    private AbstractAISecurityExpressionRoot root(String where, Authentication evaluated) {
        return where.startsWith("url")
                ? new CustomWebSecurityExpressionRoot(evaluated, request, null, null, decisions)
                : new CustomMethodSecurityExpressionRoot(evaluated, null, null, decisions);
    }
}
