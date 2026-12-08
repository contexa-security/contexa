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
package io.contexa.contexaidentity.security.agent;

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacore.autonomous.agent.AgentNotice;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A notice reaches the person by mail through the application's mail sender, escaped; without a
 * mail sender or a mailable address it is kept for the console only.
 */
class MailAgentNoticeChannelTest {

    private final EmailService email = mock(EmailService.class);
    private final UserRepository users = mock(UserRepository.class);
    private final MailAgentNoticeChannel channel = new MailAgentNoticeChannel(email, users);

    @Test
    @DisplayName("A notice is mailed to the person's address, escaped")
    void aNoticeIsMailedToThePersonsAddressEscaped() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("alice")).thenReturn(Optional.of(Users.builder().username("alice")
                .email("alice@example.test").build()));

        assertThat(channel.deliver(notice("alice", "Stopped: <script>x</script>", "https://console.test/n?a=1&b=2")))
                .isEqualTo(MailAgentNoticeChannel.MAIL);

        verify(email).sendHtmlMessage("alice@example.test", "The agent report-agent was stopped",
                "<p>Stopped: &lt;script&gt;x&lt;/script&gt;</p>"
                        + "<p><a href=\"https://console.test/n?a=1&amp;b=2\">https://console.test/n?a=1&amp;b=2</a></p>");
    }

    @Test
    @DisplayName("Without a mail sender or an address, the notice is not mailed")
    void withoutAMailSenderOrAnAddressTheNoticeIsNotMailed() {
        when(email.isMailSenderConfigured()).thenReturn(false);
        assertThat(channel.deliver(notice("alice", "Stopped", null))).isNull();

        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("bob")).thenReturn(Optional.of(Users.builder().username("bob").build()));
        when(users.findByUsername("ghost")).thenReturn(Optional.empty());
        assertThat(channel.deliver(notice("bob", "Stopped", null))).isNull();
        assertThat(channel.deliver(notice("ghost", "Stopped", null))).isNull();

        verify(email, never()).sendHtmlMessage(anyString(), anyString(), anyString());
    }

    @Test
    @DisplayName("A notice to a user the application signs in is mailed to the address of the bridge's copy")
    void aNoticeToAUserTheApplicationSignsInIsMailedToTheAddressOfTheBridgesCopy() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("Lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03"))
                .thenReturn(List.of(copy("brg_1", "lee03", "lee03@example.test", null)));

        assertThat(channel.deliver(notice("Lee03", "Stopped", null))).isEqualTo(MailAgentNoticeChannel.MAIL);

        verify(email).sendHtmlMessage(eq("lee03@example.test"), anyString(), anyString());
    }

    @Test
    @DisplayName("A copy an older version kept under the name as given is found too")
    void aCopyAnOlderVersionKeptUnderTheNameAsGivenIsFoundToo() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("Lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03")).thenReturn(List.of());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("Lee03"))
                .thenReturn(List.of(copy("brg_1", "Lee03", "lee03@example.test", null)));

        assertThat(channel.deliver(notice("Lee03", "Stopped", null))).isEqualTo(MailAgentNoticeChannel.MAIL);

        verify(email).sendHtmlMessage(eq("lee03@example.test"), anyString(), anyString());
    }

    @Test
    @DisplayName("Copies of one user that name one address are mailed once, whatever the case of the address")
    void copiesOfOneUserThatNameOneAddressAreMailedOnce() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03")).thenReturn(List.of(
                copy("brg_1", "lee03", "lee03@example.test", null),
                copy("brg_2", "lee03", "LEE03@example.test", null),
                copy("brg_3", "lee03", null, null)));

        assertThat(channel.deliver(notice("lee03", "Stopped", null))).isEqualTo(MailAgentNoticeChannel.MAIL);

        verify(email).sendHtmlMessage(eq("lee03@example.test"), anyString(), anyString());
    }

    @Test
    @DisplayName("Copies that name different addresses are not mailed: the notice stays for the console")
    void copiesThatNameDifferentAddressesAreNotMailed() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03")).thenReturn(List.of(
                copy("brg_1", "lee03", "lee03@example.test", null),
                copy("brg_2", "lee03", "other@example.test", null)));

        assertThat(channel.deliver(notice("lee03", "Stopped", null))).isNull();

        verify(email, never()).sendHtmlMessage(anyString(), anyString(), anyString());
    }

    @Test
    @DisplayName("A notice of a tenant goes to the copy of that organization, and never to another organization's")
    void aNoticeOfATenantGoesToTheCopyOfThatOrganization() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03")).thenReturn(List.of(
                copy("brg_1", "lee03", "lee03@acme.test", "acme"),
                copy("brg_2", "lee03", "lee03@other.test", "other")));

        assertThat(channel.deliver(notice("acme", "lee03"))).isEqualTo(MailAgentNoticeChannel.MAIL);
        assertThat(channel.deliver(notice("third", "lee03"))).isNull();

        verify(email).sendHtmlMessage(eq("lee03@acme.test"), anyString(), anyString());
        verify(email, never()).sendHtmlMessage(eq("lee03@other.test"), anyString(), anyString());
    }

    @Test
    @DisplayName("A notice of a tenant goes to a copy kept without an organization when the tenant has none of its own")
    void aNoticeOfATenantGoesToACopyKeptWithoutAnOrganization() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("lee03")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("lee03")).thenReturn(List.of(
                copy("brg_1", "lee03", "lee03@example.test", null),
                copy("brg_2", "lee03", "lee03@other.test", "other")));

        assertThat(channel.deliver(notice("acme", "lee03"))).isEqualTo(MailAgentNoticeChannel.MAIL);

        verify(email).sendHtmlMessage(eq("lee03@example.test"), anyString(), anyString());
    }

    @Test
    @DisplayName("An account of that name is the recipient: a copy is not looked for when the account has no address")
    void anAccountOfThatNameIsTheRecipient() {
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("bob")).thenReturn(Optional.of(Users.builder().username("bob").build()));

        assertThat(channel.deliver(notice("bob", "Stopped", null))).isNull();

        verify(users, never()).findByExternalSubjectIdAndBridgeManagedTrue(anyString());
        verify(email, never()).sendHtmlMessage(anyString(), anyString(), anyString());
    }

    @Test
    @DisplayName("Synthetic placeholder email domains are skipped so notices stay console-only")
    void syntheticEmailDomainAddressesAreNotMailed() {
        MailAgentNoticeChannel sandboxChannel = new MailAgentNoticeChannel(email, users, "contexa.invalid");
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(users.findByUsername("S2099999")).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("s2099999"))
                .thenReturn(List.of(copy("brg_syn", "s2099999", "s2099999@contexa.invalid", null)));

        assertThat(sandboxChannel.deliver(notice("S2099999", "Synthetic only", null))).isNull();

        verify(email, never()).sendHtmlMessage(anyString(), anyString(), anyString());
    }

    private static Users copy(String username, String subject, String address, String organization) {
        return Users.builder().username(username).externalSubjectId(subject).bridgeManaged(true).email(address)
                .organizationId(organization).build();
    }

    private static AgentNotice notice(String tenant, String recipient) {
        return new AgentNotice("n-1", AgentNotice.AGENT_STOPPED, tenant, recipient, "report-agent", null,
                "The agent report-agent was stopped", "Stopped", null, null, Instant.parse("2026-10-24T01:00:00Z"),
                AgentNotice.CONSOLE, null);
    }

    private static AgentNotice notice(String recipient, String message, String link) {
        return new AgentNotice("n-1", AgentNotice.AGENT_STOPPED, null, recipient, "report-agent", null,
                "The agent report-agent was stopped", message, link, null, Instant.parse("2026-10-24T01:00:00Z"),
                AgentNotice.CONSOLE, null);
    }
}
