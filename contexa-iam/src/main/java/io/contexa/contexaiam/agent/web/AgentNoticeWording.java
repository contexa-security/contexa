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
package io.contexa.contexaiam.agent.web;

import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentNotice;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Says the notices to the people accountable for agents in the language of the screen. A notice is kept as it was
 * mailed, in English; what it tells is read again from the record its correlation id names: the confirmation, or the
 * audit record of the stop or the alarm. A notice whose record is not found is shown as it was mailed, and what the
 * decision, a person or the agent wrote is shown as they wrote it.
 */
@Slf4j
public class AgentNoticeWording {

    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final MessageSource messages;
    private final AgentConfirmationService confirmations;
    private final AuditLogRepository records;

    public AgentNoticeWording(MessageSource messages, @Nullable AgentConfirmationService confirmations,
                              @Nullable AuditLogRepository records) {
        this.messages = Objects.requireNonNull(messages, "messages");
        this.confirmations = confirmations;
        this.records = records;
    }

    /** The notices with their subject and message in the language, everything else as kept. */
    public List<AgentNotice> in(Locale locale, List<AgentNotice> notices) {
        return notices.stream().map(notice -> in(locale, notice)).toList();
    }

    private AgentNotice in(Locale locale, AgentNotice notice) {
        if (!StringUtils.hasText(notice.correlationId())) {
            return notice;
        }
        try {
            return switch (notice.kind()) {
                case AgentNotice.CONFIRMATION_REQUESTED -> requested(locale, notice);
                case AgentNotice.CONFIRMATION_EXPIRED -> expired(locale, notice);
                case AgentNotice.AGENT_STOPPED -> stopped(locale, notice);
                case AgentNotice.DENIAL_RATE_ALARM -> alarm(locale, notice);
                default -> notice;
            };
        } catch (RuntimeException e) {
            log.error("The record of an agent notice could not be read; the notice is shown as it was sent: noticeId={}",
                    notice.noticeId(), e);
            return notice;
        }
    }

    private AgentNotice requested(Locale locale, AgentNotice notice) {
        AgentConfirmation confirmation = confirmation(notice);
        if (confirmation == null) {
            return notice;
        }
        boolean waits = confirmation.status() == AgentConfirmation.Status.PENDING;
        List<String> message = new ArrayList<>();
        message.add(say(locale, waits ? "agent.notice.requested.waits" : "agent.notice.requested.asked",
                notice.agentId(), request(confirmation)));
        routed(locale, confirmation, message);
        // An approval moves the time the confirmation ends at, so the time to answer by is told only while it waits.
        message.add(waits ? say(locale, "agent.notice.requested.until", time(confirmation.expiresAt()))
                : say(locale, "agent.notice.requested.status", say(locale, "agent.confirmation.status."
                + confirmation.status().name().toLowerCase(Locale.ROOT))));
        if (AgentNotice.CONSOLE.equals(notice.deliveredBy()) && keptOffTheMail(confirmation)) {
            message.add(say(locale, "agent.notice.requested.not.mailed"));
        }
        if (StringUtils.hasText(confirmation.reason())) {
            message.add(say(locale, AgentConfirmation.REQUESTED.equals(confirmation.trigger())
                    ? "agent.confirmation.agent.written" : "agent.confirmation.reason") + ": " + confirmation.reason());
        }
        return worded(notice, say(locale, "agent.notice.requested.subject", notice.agentId()), message);
    }

    private AgentNotice expired(Locale locale, AgentNotice notice) {
        AgentConfirmation confirmation = confirmation(notice);
        if (confirmation == null) {
            return notice;
        }
        List<String> message = new ArrayList<>();
        message.add(say(locale, "agent.notice.expired", notice.agentId(), request(confirmation),
                time(confirmation.expiresAt())));
        routed(locale, confirmation, message);
        return worded(notice, say(locale, "agent.notice.expired.subject", notice.agentId()), message);
    }

    private AgentNotice stopped(Locale locale, AgentNotice notice) {
        AuditLog stop = record(notice, "AGENT_STOPPED");
        if (stop == null || !StringUtils.hasText(stop.getReason())) {
            return notice;
        }
        boolean delegated = "DELEGATED_AGENT".equals(stop.getSubjectKind());
        List<String> message = new ArrayList<>();
        if (delegated) {
            boolean revoked = List.of(detail(stop, "steps").split(",\\s*")).contains("DELEGATION_REVOKED");
            message.add(say(locale, "agent.notice.stopped.delegated", notice.agentId()));
            message.add(say(locale, revoked ? "agent.notice.stopped.delegation.revoked"
                    : "agent.notice.stopped.tokens.revoked"));
            message.add(say(locale, "agent.notice.stopped.delegated.next"));
        } else {
            message.add(say(locale, "agent.notice.stopped.autonomous", notice.agentId()));
        }
        message.add(say(locale, "agent.confirmation.reason") + ": " + stop.getReason());
        return worded(notice, say(locale, delegated ? "agent.notice.stopped.delegated.subject"
                : "agent.notice.stopped.autonomous.subject", notice.agentId()), message);
    }

    private AgentNotice alarm(Locale locale, AgentNotice notice) {
        AuditLog alarm = record(notice, "AGENT_DENIAL_RATE_ALARM");
        if (alarm == null) {
            return notice;
        }
        String refused = detail(alarm, "refused");
        String requests = detail(alarm, "requests");
        String minutes = detail(alarm, "minutes");
        if (refused.isEmpty() || requests.isEmpty() || minutes.isEmpty()) {
            return notice;
        }
        return worded(notice, say(locale, "agent.notice.alarm.subject", notice.agentId()),
                List.of(say(locale, "agent.notice.alarm", refused, requests, minutes)));
    }

    /** The confirmation the notice is about, when it is one of the notice's person and agent. */
    @Nullable
    private AgentConfirmation confirmation(AgentNotice notice) {
        return confirmations == null ? null : confirmations.kept(notice.correlationId())
                .filter(kept -> kept.recipientId().equals(notice.recipientId())
                        && kept.agentId().equals(notice.agentId())
                        && AgentConfirmationService.sameTenant(kept.tenantId(), notice.tenantId()))
                .orElse(null);
    }

    /** The audit record of what the notice tells, when it is one of the notice's agent. */
    @Nullable
    private AuditLog record(AgentNotice notice, String category) {
        return records == null ? null
                : records.findTopByCorrelationIdAndEventCategoryOrderByIdDesc(notice.correlationId(), category)
                .filter(row -> notice.agentId().equals(row.getAgentId())
                        && AgentConfirmationService.sameTenant(row.getTenantId(), notice.tenantId()))
                .orElse(null);
    }

    /** Whether the person was not mailed because another request of the agent waited for them already. */
    private boolean keptOffTheMail(AgentConfirmation confirmation) {
        if (records == null || !StringUtils.hasText(confirmation.correlationId())) {
            return false;
        }
        return records.findTopByCorrelationIdAndEventCategoryOrderByIdDesc(confirmation.correlationId(),
                        "AGENT_CONFIRMATION_REQUESTED")
                .filter(row -> confirmation.confirmationId().equals(detail(row, "confirmationId")))
                .filter(row -> AgentNotice.CONSOLE.equals(detail(row, "notice")))
                .isPresent();
    }

    private void routed(Locale locale, AgentConfirmation confirmation, List<String> message) {
        if (confirmation.routedPath() != null) {
            message.add(say(locale, "agent.notice.routed", confirmation.routedPath()));
        }
    }

    private String say(Locale locale, String key, Object... values) {
        return messages.getMessage(key, values.length > 0 ? values : null, locale);
    }

    private static String request(AgentConfirmation confirmation) {
        return confirmation.method() + " " + confirmation.target();
    }

    private static String time(Instant at) {
        return TIME.format(at.atZone(ZoneId.systemDefault()));
    }

    private static String detail(AuditLog row, String name) {
        if (!StringUtils.hasText(row.getDetails())) {
            return "";
        }
        return Objects.toString(JSON.readValue(row.getDetails(), Map.class).get(name), "");
    }

    private static AgentNotice worded(AgentNotice notice, String subject, List<String> message) {
        return new AgentNotice(notice.noticeId(), notice.kind(), notice.tenantId(), notice.recipientId(),
                notice.agentId(), notice.delegationId(), subject, String.join(" ", message), notice.link(),
                notice.correlationId(), notice.createdAt(), notice.deliveredBy(), notice.readAt());
    }
}
