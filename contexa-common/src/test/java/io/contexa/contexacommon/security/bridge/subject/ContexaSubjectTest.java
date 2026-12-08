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
package io.contexa.contexacommon.security.bridge.subject;

import io.contexa.contexacommon.security.subject.SubjectKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The rules of the value an application hands Contexa. */
@DisplayName("The rules of ContexaSubject")
class ContexaSubjectTest {

    @Test
    @DisplayName("A valid user id and address make the identity and the address as they are, with no problem")
    void aUserWithIdAndMail() {
        ContexaSubject subject = ContexaSubject.of("  Kim01 ", " kim01@corp.example ").displayName("김철수").build();

        assertThat(subject.hasUserId()).isTrue();
        assertThat(subject.getUserId()).isEqualTo("Kim01");
        assertThat(subject.hasEmail()).isTrue();
        assertThat(subject.getEmail()).isEqualTo("kim01@corp.example");
        assertThat(subject.getDisplayName()).isEqualTo("김철수");
        assertThat(subject.getProblems()).isEmpty();
    }

    @Test
    @DisplayName("A missing or blank user id makes no identity (no exception is thrown)")
    void aBlankUserIdIsNoIdentity() {
        assertThatCode(() -> ContexaSubject.of(null, null).build()).doesNotThrowAnyException();
        ContexaSubject subject = ContexaSubject.of("   ", "kim01@corp.example").build();

        assertThat(subject.hasUserId()).isFalse();
        assertThat(subject.getUserId()).isNull();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.USER_ID_BLANK);
    }

    @Test
    @DisplayName("A user id longer than 255 characters makes no identity")
    void aTooLongUserIdIsNoIdentity() {
        ContexaSubject subject = ContexaSubject.of("a".repeat(256), "kim01@corp.example").build();

        assertThat(subject.hasUserId()).isFalse();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.USER_ID_TOO_LONG);
        assertThat(ContexaSubject.of("a".repeat(255), "kim01@corp.example").build().hasUserId()).isTrue();
    }

    @Test
    @DisplayName("A user id with a control character makes no identity (against log and prompt injection)")
    void aUserIdWithAControlCharacterIsNoIdentity() {
        ContexaSubject subject = ContexaSubject.of("kim01\nadmin", "kim01@corp.example").build();

        assertThat(subject.hasUserId()).isFalse();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.USER_ID_CONTROL_CHARACTER);
        assertThat(ContexaSubject.of("kim01\u0000", "kim01@corp.example").build().getProblems())
                .containsExactly(SubjectProblem.USER_ID_CONTROL_CHARACTER);
        assertThat(ContexaSubject.of("kim01\n", "kim01@corp.example").build().getUserId()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("The case of the user id is kept")
    void theCaseOfTheUserIdIsKept() {
        assertThat(ContexaSubject.of("PLAIN-K9", "k9@corp.example").build().getUserId()).isEqualTo("PLAIN-K9");
    }

    @Test
    @DisplayName("Without an address the identity still holds and only the missing address is marked")
    void aMissingMailKeepsTheIdentity() {
        ContexaSubject subject = ContexaSubject.of("kim01", null).build();

        assertThat(subject.hasUserId()).isTrue();
        assertThat(subject.hasEmail()).isFalse();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.EMAIL_MISSING);
    }

    @ParameterizedTest
    @ValueSource(strings = {"kim01", "kim01@", "@corp.example", "kim@01@corp.example", "kim 01@corp.example",
            "kim01@.corp.example", "kim01@corp.example.", "kim01@corp..example"})
    @DisplayName("An address that is not in address form is dropped and the identity stays")
    void aMalformedMailKeepsTheIdentity(String address) {
        ContexaSubject subject = ContexaSubject.of("kim01", address).build();

        assertThat(subject.hasUserId()).isTrue();
        assertThat(subject.getEmail()).isNull();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.EMAIL_MALFORMED);
    }

    @Test
    @DisplayName("An internal mail domain without a dot is taken as an address")
    void aLocalMailDomainIsAnAddress() {
        assertThat(ContexaSubject.of("kim01", "kim01@mailhost").build().getEmail()).isEqualTo("kim01@mailhost");
    }

    @Test
    @DisplayName("An address longer than 255 characters counts as missing")
    void aTooLongMailIsMissing() {
        ContexaSubject subject = ContexaSubject.of("kim01", "a".repeat(250) + "@corp.example").build();

        assertThat(subject.getEmail()).isNull();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.EMAIL_TOO_LONG);
    }

    @Test
    @DisplayName("An optional value that breaks its rule is dropped alone and reported as a problem")
    void anOptionalValueThatBreaksItsRuleIsLeftOut() {
        ContexaSubject subject = ContexaSubject.of("kim01", "kim01@corp.example")
                .displayName("x".repeat(101))
                .organizationId("org\u0007")
                .tenantId("t".repeat(256))
                .sessionKey("line\r\nbreak")
                .build();

        assertThat(subject.hasUserId()).isTrue();
        assertThat(subject.getDisplayName()).isNull();
        assertThat(subject.getOrganizationId()).isNull();
        assertThat(subject.getTenantId()).isNull();
        assertThat(subject.getSessionKey()).isNull();
        assertThat(subject.getProblems()).containsExactlyInAnyOrder(SubjectProblem.DISPLAY_NAME_DROPPED,
                SubjectProblem.ORGANIZATION_DROPPED, SubjectProblem.TENANT_DROPPED, SubjectProblem.SESSION_KEY_DROPPED);
    }

    @Test
    @DisplayName("Authorities keep their order, blank ones are skipped, and only those past the limit or breaking the rule are dropped")
    void authoritiesAreKeptInOrderWithinTheLimit() {
        List<String> many = new ArrayList<>(Arrays.asList("ROLE_USER", null, " ", "MENU_HR", "ROLE_USER"));
        for (int index = 0; index < ContexaSubject.MAX_AUTHORITIES + 5; index++) {
            many.add("P" + index);
        }
        ContexaSubject subject = ContexaSubject.of("kim01", "kim01@corp.example").authorities(many).build();

        assertThat(subject.getAuthorities()).hasSize(ContexaSubject.MAX_AUTHORITIES);
        assertThat(subject.getAuthorities()).startsWith("ROLE_USER", "MENU_HR", "P0");
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.AUTHORITIES_TRIMMED);
        assertThatThrownBy(() -> subject.getAuthorities().add("ROLE_ADMIN"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    @DisplayName("The sign-in facts are immutable, and a method that is too long is dropped")
    void theSignInFactsAreImmutableAndBounded() {
        Instant loginAt = Instant.parse("2026-11-26T01:00:00Z");
        ContexaAuthentication facts = ContexaAuthentication.of("PASSWORD+OTP");
        ContexaAuthentication verified = facts.mfa(true).authenticatedAt(loginAt).assurance("AAL2");

        assertThat(facts.getMfa()).isNull();
        assertThat(verified.getMethod()).isEqualTo("PASSWORD+OTP");
        assertThat(verified.getMfa()).isTrue();
        assertThat(verified.getAuthenticatedAt()).isEqualTo(loginAt);

        ContexaSubject subject = ContexaSubject.of("kim01", "kim01@corp.example")
                .authentication(ContexaAuthentication.of("M".repeat(65)).mfa(false))
                .build();
        assertThat(subject.getAuthentication().getMethod()).isNull();
        assertThat(subject.getAuthentication().getMfa()).isFalse();
        assertThat(subject.getProblems()).containsExactly(SubjectProblem.AUTHENTICATION_FIELD_DROPPED);
    }

    @Test
    @DisplayName("A delegation that names no agent is dropped")
    void aDelegationWithoutAnAgentIsLeftOut() {
        ContexaSubject withAgent = ContexaSubject.of("kim01", "kim01@corp.example")
                .delegation(ContexaDelegation.of("report-agent").approvalRequired(true).build())
                .build();
        ContexaSubject withoutAgent = ContexaSubject.of("kim01", "kim01@corp.example")
                .delegation(ContexaDelegation.of(" ").build())
                .build();

        assertThat(withAgent.getDelegation().getAgentId()).isEqualTo("report-agent");
        assertThat(withAgent.getDelegation().getApprovalRequired()).isTrue();
        assertThat(withoutAgent.getDelegation()).isNull();
        assertThat(withoutAgent.getProblems()).containsExactly(SubjectProblem.DELEGATION_DROPPED);
    }

    @Test
    @DisplayName("A copy with only another address checks the address by the same rule and keeps the problems recorded for the other values")
    void anotherMailAddressKeepsTheOtherProblems() {
        ContexaSubject withoutMail = ContexaSubject.of("kim01", null).displayName("x".repeat(101)).build();

        ContexaSubject withMail = withoutMail.withEmail("kim01@corp.example");
        ContexaSubject withBadMail = withoutMail.withEmail("kim01");

        assertThat(withMail.getEmail()).isEqualTo("kim01@corp.example");
        assertThat(withMail.getUserId()).isEqualTo("kim01");
        assertThat(withMail.getProblems()).containsExactly(SubjectProblem.DISPLAY_NAME_DROPPED);
        assertThat(withBadMail.getEmail()).isNull();
        assertThat(withBadMail.getProblems()).containsExactlyInAnyOrder(SubjectProblem.DISPLAY_NAME_DROPPED,
                SubjectProblem.EMAIL_MALFORMED);
    }

    @Test
    @DisplayName("The text of a subject leaves the mail address out")
    void theTextOfASubjectKeepsTheMailAddressOut() {
        assertThat(ContexaSubject.of("kim01", "kim01@corp.example").build().toString())
                .contains("kim01")
                .doesNotContain("corp.example");
    }

    @Test
    @DisplayName("The request attribute a legacy application fills is apart from Contexa's output names (ctxa.bridge.*)")
    void theRequestAttributeIsApartFromContexasOutput() {
        assertThat(ContexaSubject.REQUEST_ATTRIBUTE).isEqualTo("ctxa.subject").doesNotStartWith("ctxa.bridge.");
    }

    @Test
    @DisplayName("Service clients and autonomous agents declare their subject kind without requiring a mail address")
    void serviceClientsAndAutonomousAgentsDeclareSubjectKind() {
        ContexaSubject service = ContexaSubject.serviceClient("SVC_ERP_SYNC")
                .authentication(ContexaAuthentication.of("CLIENT_SECRET").mfa(false))
                .build();
        ContexaSubject agent = ContexaSubject.autonomousAgent("SVC_AGT_TRP03").build();
        ContexaSubject consoleIgnored = ContexaSubject.of("kim01", "kim01@corp.example")
                .subjectKind(SubjectKind.CONSOLE_ADMIN)
                .build();

        assertThat(service.getSubjectKind()).isEqualTo(SubjectKind.SERVICE_CLIENT);
        assertThat(service.hasUserId()).isTrue();
        assertThat(service.getEmail()).isNull();
        assertThat(service.getProblems()).isEmpty();
        assertThat(service.withEmail("ops@corp.example").getSubjectKind()).isEqualTo(SubjectKind.SERVICE_CLIENT);

        assertThat(agent.getSubjectKind()).isEqualTo(SubjectKind.AUTONOMOUS_AGENT);
        assertThat(agent.getProblems()).isEmpty();

        assertThat(consoleIgnored.getSubjectKind()).isNull();
    }
}
