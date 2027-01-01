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
package io.contexa.contexaiam.security.xacml.pep;

import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexaiam.security.xacml.pep.DelegatorAuthority.Outcome;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/** Whether the request of an agent was made as the very person the agent acts for, whom the application may know by two names. */
@DisplayName("The request of an agent that authenticated as its delegator")
class DelegatorAuthorityTest {

    private final DelegatorAuthority authority = new DelegatorAuthority(delegatorId -> Optional.empty());
    private final Authentication spring = UsernamePasswordAuthenticationToken.authenticated("E-1001", null,
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    private final ContexaSubject kim = ContexaSubject.of("kim01", "kim01@corp.example").build();

    @Test
    @DisplayName("is the delegator's when the application's mapper gives the signed-in user the delegator's id")
    void aMappedDelegatorCarriesTheRequest() {
        assertThat(outcome("kim01", ContexaIdentity.mapped(kim, List.of(), spring), spring)).isEqualTo(Outcome.CARRIED);
        assertThat(outcome("E-1001", ContexaIdentity.mapped(kim, List.of(), spring), spring)).isEqualTo(Outcome.CARRIED);
    }

    @Test
    @DisplayName("is not the delegator's when only Contexa was told that id: the authorities evaluated were another account's")
    void aUserNamedForContexaAloneDoesNotCarryTheRequest() {
        ContexaIdentity resolved = ContexaIdentity.resolved(kim, ContexaIdentity.Source.RESOLVER, List.of(), null);

        assertThat(outcome("kim01", resolved, spring)).isEqualTo(Outcome.UNKNOWN);
        assertThat(outcome("kim01", null, spring)).isEqualTo(Outcome.UNKNOWN);
    }

    @Test
    @DisplayName("is not the delegator's when the identity is of another authentication")
    void theIdentityOfAnotherAuthenticationDoesNotCarryTheRequest() {
        Authentication agent = UsernamePasswordAuthenticationToken.authenticated("report-bot", null, List.of());

        assertThat(outcome("kim01", ContexaIdentity.mapped(kim, List.of(), spring), agent)).isEqualTo(Outcome.UNKNOWN);
        assertThat(outcome("lee02", ContexaIdentity.mapped(kim, List.of(), spring), spring)).isEqualTo(Outcome.UNKNOWN);
    }

    private Outcome outcome(String delegatorId, ContexaIdentity identity, Authentication requester) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp(delegatorId, "report-bot", true,
                null, null, null, List.of(), List.of(), null, null, null, null, Map.of()));
        if (identity != null) {
            request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
        }
        return authority.prepare(request, requester).orElseThrow().outcome();
    }
}
