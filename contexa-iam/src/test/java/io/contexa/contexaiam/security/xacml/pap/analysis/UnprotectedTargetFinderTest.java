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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

/** The addresses and methods that no policy in force names any more once some policies are gone. */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class UnprotectedTargetFinderTest {

    @Mock
    private PolicyRepository policyRepository;

    private final PolicyCombiningProperties settings = new PolicyCombiningProperties();

    @Test
    @DisplayName("the only policy of an address goes away: the address is told, with its HTTP method")
    void theOnlyPolicyOfAnAddress() {
        Policy going = policy(1L, url("/orders", "GET"), url("/orders/{id}", null));
        stored(going);

        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L)))
                .containsExactly("/orders/{id}", "GET /orders");
    }

    @Test
    @DisplayName("an address another policy in force names is not told, however that one writes it")
    void anAddressAnotherPolicyNames() {
        Policy going = policy(1L, url("/orders", "GET"), url("/orders/{id}", "POST"), url("/orders/all", "HEAD"));
        stored(going, policy(2L, url("/orders/**", "ANY")));
        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L))).isEmpty();

        // A policy of GET decides HEAD requests too; it says nothing of a POST.
        stored(going, policy(2L, url("/orders/**", "GET")));
        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L))).containsExactly("POST /orders/{id}");
    }

    @Test
    @DisplayName("a policy that names only some requests of a pattern leaves the pattern open")
    void aPolicyOfSomeRequestsOnly() {
        Policy going = policy(1L, url("/orders/**", "GET"));
        stored(going, policy(2L, url("/orders/{id}", "GET")));

        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L))).containsExactly("GET /orders/**");
    }

    @Test
    @DisplayName("an address of every HTTP method is told with the methods that are left open")
    void onlySomeHttpMethodsAreLeft() {
        Policy going = policy(1L, url("/orders", null));
        stored(going, policy(2L, url("/orders", "GET")), policy(3L, url("/orders", "POST")));

        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L)))
                .containsExactly("DELETE /orders", "PATCH /orders", "PUT /orders");
    }

    @Test
    @DisplayName("a policy that is switched off or waits for approval protects nothing")
    void onlyPoliciesInForceCount() {
        Policy going = policy(1L, url("/orders", "GET"));
        Policy off = policy(2L, url("/orders", "GET"));
        off.setIsActive(false);
        Policy pending = policy(3L, url("/orders", "GET"));
        pending.setApprovalStatus(Policy.ApprovalStatus.PENDING);
        stored(going, off, pending);
        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L))).containsExactly("GET /orders");

        // The one that goes away was not in force, so nothing opens that was not open before.
        stored(off, pending);
        assertThat(finder().leftWithoutPolicy(off.getTargets(), Set.of(2L))).isEmpty();
    }

    @Test
    @DisplayName("a method is told by its identifier when no other policy is bound to it")
    void aMethodLeftWithoutPolicy() {
        Policy going = policy(1L, method("com.shop.Orders.cancel(Long)"), method("com.shop.Orders.find(Long)"));
        stored(going, policy(2L, method("com.shop.Orders.find(Long)")));

        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L)))
                .containsExactly("com.shop.Orders.cancel(Long)");
    }

    @Test
    @DisplayName("several policies that go away together do not stand in for one another")
    void policiesThatGoAwayTogether() {
        Policy first = policy(1L, url("/orders", "GET"));
        stored(first, policy(2L, url("/orders", "GET")));

        assertThat(finder().leftWithoutPolicy(first.getTargets(), Set.of(1L))).isEmpty();
        assertThat(finder().leftWithoutPolicy(first.getTargets(), Set.of(1L, 2L))).containsExactly("GET /orders");
    }

    @Test
    @DisplayName("a policy that stays with fewer targets still protects what the ones it keeps name")
    void aPolicyThatKeepsSomeTargets() {
        Policy changing = policy(1L, url("/orders/a", "GET"), url("/orders/b", "GET"), url("/reports/a", "GET"));
        stored(changing);

        assertThat(finder().leftWithoutPolicy(List.of(url("/orders/a", "GET"), url("/reports/a", "GET")), Set.of(1L),
                List.of(url("/orders/*", "GET")))).containsExactly("GET /reports/a");
    }

    @Test
    @DisplayName("nothing is left open when the settings deny what no policy names")
    void theSettingsDenyWithoutAPolicy() {
        Policy going = policy(1L, url("/orders", "GET"), method("com.shop.Orders.cancel(Long)"));
        stored(going);
        settings.setNoMatchingUrlPolicyDecision(NoPolicyDecision.DENY);
        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L)))
                .containsExactly("com.shop.Orders.cancel(Long)");

        settings.setMissingMethodPolicyDecision(NoPolicyDecision.DENY);
        assertThat(finder().leftWithoutPolicy(going.getTargets(), Set.of(1L))).isEmpty();
    }

    private UnprotectedTargetFinder finder() {
        return new UnprotectedTargetFinder(policyRepository, settings);
    }

    private void stored(Policy... policies) {
        when(policyRepository.findAllWithDetails()).thenReturn(List.of(policies));
    }

    private static Policy policy(Long id, PolicyTarget... targets) {
        return Policy.builder().id(id).name("policy-" + id).effect(Policy.Effect.ALLOW).priority(100).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.NOT_REQUIRED).targets(Set.of(targets)).build();
    }

    private static PolicyTarget url(String address, String httpMethod) {
        return PolicyTarget.builder().targetType("URL").targetIdentifier(address).httpMethod(httpMethod).build();
    }

    private static PolicyTarget method(String identifier) {
        return PolicyTarget.builder().targetType("METHOD").targetIdentifier(identifier).build();
    }
}
