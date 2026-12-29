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
package io.contexa.contexaiam.admin.web.auth.service;

import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.entity.SystemSettings;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.SystemSettingsRepository;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.contexaiam.admin.web.auth.dto.SystemSettingsDtos.RoleOption;
import io.contexa.contexaiam.admin.web.auth.dto.SystemSettingsDtos.SystemSettingsForm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

/**
 * Manages the singleton {@link SystemSettings} row.
 *
 * <p>The singleton row is seeded by {@code schema.sql} at boot, so {@link #getSettings()}
 * is purely read-only and cannot race a concurrent INSERT. The {@link SystemSettings#builder()}
 * fallback covers the unlikely case where the seed is missing without creating a duplicate row.</p>
 *
 * <p>Defence-in-depth: a method-level {@code @PreAuthorize} guard runs in addition to the
 * URL-pattern protection on {@code /contexa/admin/**}.</p>
 */
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
@RequiredArgsConstructor
public class SystemSettingsService {

    private final SystemSettingsRepository repository;
    private final RoleRepository roleRepository;
    private SecurityZeroTrustProperties zeroTrustProperties;

    /** The mode in effect, which the form shows while no mode is stored; without it a submitted mode is stored. */
    public void setZeroTrustProperties(SecurityZeroTrustProperties zeroTrustProperties) {
        this.zeroTrustProperties = zeroTrustProperties;
    }

    private PolicyCombiningProperties policyCombiningProperties;

    /** A change of the settings other than the Zero Trust mode is audited; without the facade nothing is. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;

    /**
     * The settings a change is recorded by, other than the Zero Trust mode (its change has a record of its own,
     * ZERO_TRUST_MODE_CHANGED), by their form field, with the label each is shown under.
     */
    public static final Map<String, String> FIELD_LABELS = fieldLabels();

    private static final Map<String, Function<SystemSettings, Object>> FIELD_VALUES = fieldValues();

    private static Map<String, String> fieldLabels() {
        Map<String, String> labels = new LinkedHashMap<>();
        labels.put("auditLogRetentionDays", "admin.system.settings.audit.retention");
        labels.put("defaultRole", "admin.system.settings.default.role");
        labels.put("policyCombiningAlgorithm", "admin.system.settings.combining.algorithm");
        labels.put("noMatchingUrlPolicyDecision", "admin.system.settings.no.matching.url.decision");
        labels.put("missingMethodPolicyDecision", "admin.system.settings.missing.method.decision");
        labels.put("mvcResourceScannerBasePackages", "admin.system.settings.resource.scan.base.packages");
        labels.put("zeroTrustConsoleSettings", "admin.system.settings.zt.title");
        return Collections.unmodifiableMap(labels);
    }

    private static Map<String, Function<SystemSettings, Object>> fieldValues() {
        Map<String, Function<SystemSettings, Object>> values = new LinkedHashMap<>();
        values.put("auditLogRetentionDays", SystemSettings::getAuditLogRetentionDays);
        values.put("defaultRole", SystemSettings::getDefaultRole);
        values.put("policyCombiningAlgorithm", SystemSettings::getPolicyCombiningAlgorithm);
        values.put("noMatchingUrlPolicyDecision", SystemSettings::getNoMatchingUrlPolicyDecision);
        values.put("missingMethodPolicyDecision", SystemSettings::getMissingMethodPolicyDecision);
        values.put("mvcResourceScannerBasePackages", SystemSettings::getMvcResourceScannerBasePackages);
        values.put("zeroTrustConsoleSettings", SystemSettings::getZeroTrustConsoleSettings);
        return Collections.unmodifiableMap(values);
    }

    /** Records the changes of the settings. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    private static Map<String, Object> values(SystemSettings settings) {
        Map<String, Object> values = new LinkedHashMap<>();
        FIELD_VALUES.forEach((field, value) -> values.put(field, value.apply(settings)));
        return values;
    }

    /** The settings the save changed, before and after; a save that changed none of them records nothing. */
    private void auditChange(Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> was = new LinkedHashMap<>();
        Map<String, Object> now = new LinkedHashMap<>();
        after.forEach((field, value) -> {
            if (!Objects.equals(before.get(field), value)) {
                was.put(field, before.get(field));
                now.put(field, value);
            }
        });
        if (now.isEmpty()) {
            return;
        }
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("changed", List.copyOf(now.keySet()));
        details.put("before", was);
        details.put("after", now);
        audit.record(AuditEventCategory.SYSTEM_SETTINGS_CHANGED, AuditEventCategory.SYSTEM_SETTINGS_CHANGED.name(),
                String.join(",", now.keySet()), details);
    }

    /**
     * The decision for URLs no policy names in effect, which the form shows while no decision is stored; without it a
     * submitted decision is stored.
     */
    public void setPolicyCombiningProperties(PolicyCombiningProperties policyCombiningProperties) {
        this.policyCombiningProperties = policyCombiningProperties;
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public SystemSettings getSettings() {
        return repository.findAll().stream()
                .findFirst()
                .orElseGet(SystemRuntimeSettingsService::defaultSettings);
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<RoleOption> getDefaultRoleOptions() {
        Map<String, String> roles = new LinkedHashMap<>();
        roleRepository.findAllRolesWithoutExpression().stream()
                .filter(Role::isEnabled)
                .filter(role -> !"ROLE_ADMIN".equalsIgnoreCase(role.getRoleName()))
                .sorted(Comparator.comparing(Role::getRoleName, String.CASE_INSENSITIVE_ORDER))
                .forEach(role -> roles.put(role.getRoleName(), role.getRoleDesc()));
        // The operator reads the roles by their descriptions; a role's name shows only beside a shared one.
        return RoleOption.of(roles);
    }

    /**
     * Persists operator-supplied values onto the singleton row. Only fields carried by
     * {@link SystemSettingsForm} are written; entity identifiers and timestamps remain JPA-managed.
     *
     * @return the change of the mode the save made, empty when it changed none
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public Optional<ModeChange> updateSettings(SystemSettingsForm form) {
        validate(form);
        SystemSettings existing = existingSettings();
        // a console value out of its range is refused before any setting changes
        String consoleSettings = ZeroTrustConsoleSettings.merge(existing.getZeroTrustConsoleSettings(),
                form.getZeroTrustConsole(), zeroTrustProperties);
        Optional<ModeChange> modeChange = modeChange(existing, form.getSecurityZeroTrustMode(), form.getModeChangeReason());
        NoPolicyDecision chosenUrlDecision = chosenNoMatchingUrlDecision(existing, form);
        Map<String, Object> before = values(existing);
        existing.setAuditLogRetentionDays(form.getAuditLogRetentionDays());
        existing.setDefaultRole(form.getDefaultRole());
        existing.setPolicyCombiningAlgorithm(
                SystemRuntimeSettingsService.parseCombiningAlgorithm(form.getPolicyCombiningAlgorithm()).name());
        if (chosenUrlDecision != null) {
            existing.setNoMatchingUrlPolicyDecision(chosenUrlDecision.name());
        }
        existing.setMissingMethodPolicyDecision(SystemRuntimeSettingsService.parseMissingMethodPolicyDecision(
                form.getMissingMethodPolicyDecision()).name());
        if (operatorChoseMode(existing, form)) {
            existing.setSecurityZeroTrustMode(
                    SystemRuntimeSettingsService.normalizeSecurityZeroTrustModeForStorage(form.getSecurityZeroTrustMode()));
        }
        existing.setMvcResourceScannerBasePackages(
                SystemRuntimeSettingsService.normalizePackagePrefixesForStorage(form.getMvcResourceScannerBasePackages()));
        existing.setZeroTrustConsoleSettings(consoleSettings);
        repository.save(existing);
        auditChange(before, values(existing));
        return modeChange;
    }

    /**
     * Moves between SHADOW and ENFORCE without the rest of the settings, as the adoption screen asks. Turning the
     * decisions off is a choice of the system settings alone.
     *
     * @return the change, empty when the mode was already the one asked for
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public Optional<ModeChange> changeMode(String mode, String reason) {
        String label = "admin.system.settings.llm.mode";
        if (!StringUtils.hasText(mode)) {
            throw new SettingRefusedException("admin.system.settings.refused.required", label);
        }
        choice(label, mode, () -> SystemRuntimeSettingsService.normalizeSecurityZeroTrustModeForStorage(mode));
        if (SystemRuntimeSettingsService.normalizeSecurityZeroTrustMode(mode) == EnforcementMode.DISABLED) {
            throw new SettingRefusedException("admin.system.settings.refused.choice", label, mode);
        }
        SystemSettings existing = existingSettings();
        Optional<ModeChange> modeChange = modeChange(existing, mode, reason);
        modeChange.ifPresent(change -> {
            existing.setSecurityZeroTrustMode(change.to().name());
            repository.save(existing);
        });
        return modeChange;
    }

    private SystemSettings existingSettings() {
        return repository.findAll().stream()
                .findFirst()
                .orElseGet(() -> repository.save(SystemRuntimeSettingsService.defaultSettings()));
    }

    /** A change of the AI decision mode an operator made: what it was, what it is now, and why. */
    public record ModeChange(EnforcementMode from, EnforcementMode to, String reason) {
    }

    /**
     * A change of the mode starts or ends the stopping of requests at once, so it is made on purpose: it must say why,
     * and the reason stays in the mode history. The mode is compared with the stored one, which the form shows; the mode
     * in effect counts only while none is stored. An instance that has not read the stored mode yet would otherwise take
     * a save of any other setting for a change of the mode.
     */
    private Optional<ModeChange> modeChange(SystemSettings existing, String asked, String reason) {
        String current = StringUtils.hasText(existing.getSecurityZeroTrustMode()) ? existing.getSecurityZeroTrustMode()
                : zeroTrustProperties != null && zeroTrustProperties.getMode() != null
                ? zeroTrustProperties.getMode().name() : null;
        if (!StringUtils.hasText(asked) || current == null) {
            return Optional.empty();
        }
        EnforcementMode from = SystemRuntimeSettingsService.normalizeSecurityZeroTrustMode(current);
        EnforcementMode to = SystemRuntimeSettingsService.normalizeSecurityZeroTrustMode(asked);
        if (from == to) {
            return Optional.empty();
        }
        if (!StringUtils.hasText(reason)) {
            throw new SettingRefusedException("admin.system.settings.refused.required",
                    "admin.system.settings.llm.mode.reason");
        }
        return Optional.of(new ModeChange(from, to, reason.trim()));
    }

    /**
     * While no mode is stored {@code contexa.security.zerotrust.mode} applies, and the form shows that mode. A save
     * of any other setting sends it back, and storing it would freeze the mode: the setting of the next deployment would
     * no longer apply, without a word. So a form that names no mode, or the mode in effect, chose nothing. Choosing the
     * mode in effect on purpose looks the same; the setting keeps deciding then, which is what the operator sees.
     */
    private boolean operatorChoseMode(SystemSettings existing, SystemSettingsForm form) {
        boolean named = StringUtils.hasText(form.getSecurityZeroTrustMode());
        if (StringUtils.hasText(existing.getSecurityZeroTrustMode())) {
            return named;
        }
        if (zeroTrustProperties == null) {
            return true;
        }
        return named
                && SystemRuntimeSettingsService.normalizeSecurityZeroTrustMode(form.getSecurityZeroTrustMode())
                != zeroTrustProperties.getMode();
    }

    /**
     * While no decision is stored, {@code contexa.policy.no-matching-url-policy-decision} applies and the form shows the
     * decision in effect. A save of any other setting sends it back, and storing it would freeze the decision: the setting
     * of the next deployment would no longer apply, without a word. So a form that names no decision, or the decision in
     * effect, chose nothing (null here). A decision already stored follows the form, which must name one. Choosing the
     * decision in effect on purpose looks the same as choosing nothing; the setting keeps deciding then, which is what the
     * operator sees.
     *
     * @return the decision to store, null when the form chose none
     * @throws IllegalArgumentException when the decision is not a {@link NoPolicyDecision}, or is missing where one is stored
     */
    private NoPolicyDecision chosenNoMatchingUrlDecision(SystemSettings existing, SystemSettingsForm form) {
        boolean stored = StringUtils.hasText(existing.getNoMatchingUrlPolicyDecision());
        boolean inEffectKnown = policyCombiningProperties != null;
        if (!stored && inEffectKnown && !StringUtils.hasText(form.getNoMatchingUrlPolicyDecision())) {
            return null;
        }
        NoPolicyDecision submitted = SystemRuntimeSettingsService.parseNoPolicyDecision(
                "noMatchingUrlPolicyDecision", form.getNoMatchingUrlPolicyDecision());
        if (stored || !inEffectKnown) {
            return submitted;
        }
        return submitted != policyCombiningProperties.getNoMatchingUrlPolicyDecision() ? submitted : null;
    }

    /**
     * Refuses a form with a value the settings may not take, before anything is written: a value out of range, a choice
     * not on the list, or a default role new users could not be given (one that does not exist, is disabled or is an
     * expression role, none of which the form lists).
     */
    private void validate(SystemSettingsForm form) {
        if (form == null) {
            throw new IllegalArgumentException("Settings form is required.");
        }
        Bound retention = Bound.AUDIT_LOG_RETENTION_DAYS;
        if (form.getAuditLogRetentionDays() < retention.min() || form.getAuditLogRetentionDays() > retention.max()) {
            throw new SettingRefusedException("admin.system.settings.refused.range", retention.labelKey(),
                    retention.min(), retention.max());
        }
        choice("admin.system.settings.combining.algorithm", form.getPolicyCombiningAlgorithm(),
                () -> SystemRuntimeSettingsService.parseCombiningAlgorithm(form.getPolicyCombiningAlgorithm()));
        // a form that names no URL decision chose none: the one in effect stays (chosenNoMatchingUrlDecision)
        if (StringUtils.hasText(form.getNoMatchingUrlPolicyDecision())) {
            choice("admin.system.settings.no.matching.url.decision", form.getNoMatchingUrlPolicyDecision(),
                    () -> SystemRuntimeSettingsService.parseNoPolicyDecision(
                            "noMatchingUrlPolicyDecision", form.getNoMatchingUrlPolicyDecision()));
        }
        choice("admin.system.settings.missing.method.decision", form.getMissingMethodPolicyDecision(),
                () -> SystemRuntimeSettingsService.parseMissingMethodPolicyDecision(form.getMissingMethodPolicyDecision()));
        choice("admin.system.settings.llm.mode", form.getSecurityZeroTrustMode(),
                () -> SystemRuntimeSettingsService.normalizeSecurityZeroTrustModeForStorage(form.getSecurityZeroTrustMode()));
        String defaultRole = form.getDefaultRole();
        if (!StringUtils.hasText(defaultRole)) {
            throw new SettingRefusedException("admin.system.settings.refused.required", "admin.system.settings.default.role");
        }
        if ("ROLE_ADMIN".equalsIgnoreCase(defaultRole.trim())) {
            throw new SettingRefusedException("admin.system.settings.refused.role", null, defaultRole);
        }
        boolean assignable = roleRepository.findAllRolesWithoutExpression().stream()
                .anyMatch(role -> role.isEnabled() && defaultRole.equals(role.getRoleName()));
        if (!assignable) {
            throw new SettingRefusedException("admin.system.settings.refused.role", null, defaultRole);
        }
        SystemRuntimeSettingsService.normalizePackagePrefixesForStorage(form.getMvcResourceScannerBasePackages());
    }

    private static void choice(String labelKey, String value, Runnable parse) {
        try {
            parse.run();
        } catch (IllegalArgumentException notAChoice) {
            SettingRefusedException refused = StringUtils.hasText(value)
                    ? new SettingRefusedException("admin.system.settings.refused.choice", labelKey, value)
                    : new SettingRefusedException("admin.system.settings.refused.required", labelKey);
            // the log keeps what the parse said of the field and the value
            refused.initCause(notAChoice);
            throw refused;
        }
    }

    /** A number of the settings, the label it is shown under, and the values it may take. */
    public enum Bound {
        AUDIT_LOG_RETENTION_DAYS("auditLogRetentionDays", "admin.system.settings.audit.retention", 0, 3650);

        private final String field;
        private final String labelKey;
        private final int min;
        private final int max;

        Bound(String field, String labelKey, int min, int max) {
            this.field = field;
            this.labelKey = labelKey;
            this.min = min;
            this.max = max;
        }

        public String field() {
            return field;
        }

        public String labelKey() {
            return labelKey;
        }

        public int min() {
            return min;
        }

        public int max() {
            return max;
        }
    }

    /**
     * Settings the console refuses to keep, with the message that says why: the key, the label key of the value that is
     * refused (null when the refusal names none) and the other arguments.
     */
    public static final class SettingRefusedException extends IllegalArgumentException {

        private final String messageKey;
        private final String labelKey;
        private final Object[] messageArgs;

        public SettingRefusedException(String messageKey, String labelKey, Object... messageArgs) {
            super("System settings refused: " + messageKey + (labelKey != null ? " " + labelKey : ""));
            this.messageKey = messageKey;
            this.labelKey = labelKey;
            this.messageArgs = messageArgs;
        }

        @Override
        public String getMessage() {
            return getCause() != null ? super.getMessage() + ": " + getCause().getMessage() : super.getMessage();
        }

        public String getMessageKey() {
            return messageKey;
        }

        public String getLabelKey() {
            return labelKey;
        }

        public Object[] getMessageArgs() {
            return messageArgs.clone();
        }
    }
}
