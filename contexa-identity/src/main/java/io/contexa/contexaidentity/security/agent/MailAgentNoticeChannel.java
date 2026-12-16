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
import io.contexa.contexacore.autonomous.agent.AgentNoticeChannel;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;
import org.springframework.web.util.HtmlUtils;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Mails a notice to the person accountable for an agent through the mail sender of the e-mail service
 * (the application's one sender, or, where the application has no single sender to take, the one Contexa builds from
 * spring.mail.*, the same in every way of running Contexa), to the address the person's account names, or, for a user
 * the application signs in, the address the bridge's copy of that user names (excluding synthetic placeholder domains).
 * Without a mail sender or a mailable address the notice stays for the console.
 */
@Slf4j
public class MailAgentNoticeChannel implements AgentNoticeChannel {

    /** The name a delivered notice is kept with. */
    public static final String MAIL = "MAIL";

    private final EmailService emailService;
    private final UserRepository users;
    @Nullable
    private final String syntheticEmailDomain;

    public MailAgentNoticeChannel(EmailService emailService, UserRepository users) {
        this(emailService, users, null);
    }

    public MailAgentNoticeChannel(EmailService emailService, UserRepository users,
                                  @Nullable String syntheticEmailDomain) {
        this.emailService = emailService;
        this.users = users;
        this.syntheticEmailDomain = StringUtils.hasText(syntheticEmailDomain) ? syntheticEmailDomain.trim() : null;
    }

    @Override
    public String deliver(AgentNotice notice) {
        if (emailService == null || !emailService.isMailSenderConfigured() || users == null
                || notice == null || !StringUtils.hasText(notice.recipientId())) {
            return null;
        }
        Optional<String> address = addressOf(notice);
        if (address.isEmpty()) {
            return null;
        }
        StringBuilder body = new StringBuilder()
                .append("<p>").append(HtmlUtils.htmlEscape(notice.message())).append("</p>");
        if (StringUtils.hasText(notice.link())) {
            body.append("<p><a href=\"").append(HtmlUtils.htmlEscape(notice.link())).append("\">")
                    .append(HtmlUtils.htmlEscape(notice.link())).append("</a></p>");
        }
        emailService.sendHtmlMessage(address.get(), notice.subject(), body.toString());
        return MAIL;
    }

    /**
     * The address the notice goes to. An account of the recipient's name is the recipient, with the address it names or
     * none. A user the application signs in has no account of that name: the bridge keeps its copy under the user's
     * decision key, and the notice goes to the address the copies of that user name when they name one, whatever its
     * case. Copies that name different addresses name no one address, and the notice stays for the console.
     */
    private Optional<String> addressOf(AgentNotice notice) {
        Optional<Users> account = users.findByUsername(notice.recipientId()).filter(Users::isEnabled);
        if (account.isPresent()) {
            return account.map(Users::getEmail).filter(this::mailable).map(String::trim);
        }
        Map<String, String> addresses = new LinkedHashMap<>();
        for (Users copy : copiesOf(notice.recipientId(), notice.tenantId())) {
            String named = copy.getEmail();
            if (mailable(named)) {
                addresses.putIfAbsent(named.trim().toLowerCase(Locale.ROOT), named.trim());
            }
        }
        return addresses.size() == 1 ? Optional.of(addresses.values().iterator().next()) : Optional.empty();
    }

    /**
     * The bridge's copies of the application's user: those kept under the user's decision key, or, when there is none,
     * those an older version kept under the name as given. A notice of a tenant reads the copies of that organization,
     * or the ones kept without an organization when the tenant has none of its own; a copy of another organization is
     * another person's.
     */
    private List<Users> copiesOf(String recipient, @Nullable String tenant) {
        String decisionKey = ZeroTrustUserKey.of(recipient);
        List<Users> copies = users.findByExternalSubjectIdAndBridgeManagedTrue(decisionKey);
        if ((copies == null || copies.isEmpty()) && !decisionKey.equals(recipient)) {
            copies = users.findByExternalSubjectIdAndBridgeManagedTrue(recipient);
        }
        if (copies == null || copies.isEmpty()) {
            return List.of();
        }
        if (!StringUtils.hasText(tenant)) {
            return copies;
        }
        String organization = tenant.trim();
        List<Users> ofTheTenant = copies.stream()
                .filter(copy -> organization.equals(copy.getOrganizationId()))
                .toList();
        return !ofTheTenant.isEmpty() ? ofTheTenant : copies.stream()
                .filter(copy -> !StringUtils.hasText(copy.getOrganizationId()))
                .toList();
    }

    private boolean mailable(@Nullable String address) {
        if (!StringUtils.hasText(address) || !address.contains("@")) {
            return false;
        }
        if (syntheticEmailDomain != null
                && address.trim().toLowerCase(Locale.ROOT)
                        .endsWith("@" + syntheticEmailDomain.toLowerCase(Locale.ROOT))) {
            return false;
        }
        return true;
    }
}
