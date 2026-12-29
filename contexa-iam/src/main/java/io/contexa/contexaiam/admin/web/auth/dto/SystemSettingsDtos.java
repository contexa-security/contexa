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
package io.contexa.contexaiam.admin.web.auth.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.contexa.contexacommon.entity.SystemSettings;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import lombok.Data;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Form-binding DTOs for the {@code /contexa/admin/system-settings} screen.
 *
 * <p>Binding the form straight onto the {@link SystemSettings} entity exposes a
 * mass-assignment surface. Restricting the bindable fields to this DTO keeps the
 * contract explicit and ignores any other form parameter submitted by a client.</p>
 */
public final class SystemSettingsDtos {

    private SystemSettingsDtos() {
    }

    /** The mode the adoption screen asks for and why. */
    public record ModeRequest(String mode, String reason) {
    }

    /** What the change of the mode came to: the mode now in effect, or why the change was refused. */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record ModeAnswer(@Nullable String mode, @Nullable String message) {

        public static ModeAnswer changedTo(String mode) {
            return new ModeAnswer(mode, null);
        }

        public static ModeAnswer refused(String message) {
            return new ModeAnswer(null, message);
        }
    }

    @Data
    public static class SystemSettingsForm {
        private int auditLogRetentionDays = 90;
        private String defaultRole = "ROLE_USER";
        private String policyCombiningAlgorithm = SystemRuntimeSettingsService.DEFAULT_POLICY_COMBINING_ALGORITHM.name();
        private String noMatchingUrlPolicyDecision = SystemRuntimeSettingsService.DEFAULT_NO_MATCHING_URL_POLICY_DECISION.name();
        private String missingMethodPolicyDecision = SystemRuntimeSettingsService.DEFAULT_MISSING_METHOD_POLICY_DECISION.name();
        private String securityZeroTrustMode = SystemRuntimeSettingsService.DEFAULT_SECURITY_ZEROTRUST_MODE.name();
        /**
         * Why the operator changes the mode, kept with the mode change in the audit record; not
         * stored with the settings.
         */
        private String modeChangeReason;
        private String mvcResourceScannerBasePackages = SystemRuntimeSettingsService.DEFAULT_MVC_RESOURCE_SCANNER_BASE_PACKAGES;
        /**
         * The Zero Trust console's settings by their key ({@code ZeroTrustConsoleSettings.SETTINGS}), in the screen's
         * units; a key the form does not send changes nothing.
         */
        private Map<String, String> zeroTrustConsole = new LinkedHashMap<>();

        public static SystemSettingsForm from(SystemSettings entity) {
            return from(entity, null, null);
        }

        public static SystemSettingsForm from(SystemSettings entity,
                                              SecurityZeroTrustProperties.EnforcementMode effectiveZeroTrustMode) {
            return from(entity, effectiveZeroTrustMode, null);
        }

        /**
         * Builds the form from the stored settings.
         *
         * @param effectiveZeroTrustMode the zero trust mode in effect, shown when no mode is stored
         * @param effectiveNoMatchingUrlPolicyDecision the decision for URLs no policy names in effect, shown when no
         *                                             decision is stored; the default of the code when it is null
         */
        public static SystemSettingsForm from(SystemSettings entity,
                                              SecurityZeroTrustProperties.EnforcementMode effectiveZeroTrustMode,
                                              NoPolicyDecision effectiveNoMatchingUrlPolicyDecision) {
            SystemSettings source = entity == null ? SystemRuntimeSettingsService.defaultSettings() : entity;
            SystemSettingsForm form = new SystemSettingsForm();
            form.setAuditLogRetentionDays(source.getAuditLogRetentionDays());
            form.setDefaultRole(source.getDefaultRole());
            form.setPolicyCombiningAlgorithm(source.getPolicyCombiningAlgorithm());
            form.setNoMatchingUrlPolicyDecision(valueOrDefault(source.getNoMatchingUrlPolicyDecision(),
                    (effectiveNoMatchingUrlPolicyDecision != null
                            ? effectiveNoMatchingUrlPolicyDecision
                            : SystemRuntimeSettingsService.DEFAULT_NO_MATCHING_URL_POLICY_DECISION).name()));
            form.setMissingMethodPolicyDecision(valueOrDefault(source.getMissingMethodPolicyDecision(),
                    SystemRuntimeSettingsService.DEFAULT_MISSING_METHOD_POLICY_DECISION.name()));
            String storedZeroTrustMode = source.getSecurityZeroTrustMode();
            form.setSecurityZeroTrustMode(!StringUtils.hasText(storedZeroTrustMode) && effectiveZeroTrustMode != null
                    ? effectiveZeroTrustMode.name()
                    : SystemRuntimeSettingsService.normalizeSecurityZeroTrustModeForStorage(storedZeroTrustMode));
            form.setMvcResourceScannerBasePackages(
                    SystemRuntimeSettingsService.normalizePackagePrefixesForStorage(source.getMvcResourceScannerBasePackages()));
            return form;
        }

        private static String valueOrDefault(String value, String defaultValue) {
            return value == null || value.isBlank() ? defaultValue : value;
        }
    }

    /**
     * Single role option rendered in the default-role drop-down. {@code value} is the
     * canonical role name persisted in {@link SystemSettings#getDefaultRole()}; {@code label}
     * is the human-readable text shown to the operator.
     */
    public record RoleOption(String value, String label) {

        /** A role's option on its own: its description, else its name when it has none. */
        public static RoleOption of(String roleName, String roleDesc) {
            return new RoleOption(roleName, hasText(roleDesc) ? roleDesc.trim() : roleName);
        }

        /**
         * The options of the roles in their order, each labelled by its description alone. Only roles that share
         * a description also name their role, since nothing else tells them apart in the drop-down.
         *
         * @param roles the role names with their descriptions, in the order the drop-down lists them
         */
        public static List<RoleOption> of(Map<String, String> roles) {
            Map<String, Integer> labels = new HashMap<>();
            roles.forEach((name, desc) -> labels.merge(of(name, desc).label(), 1, Integer::sum));
            List<RoleOption> options = new ArrayList<>();
            roles.forEach((name, desc) -> {
                RoleOption option = of(name, desc);
                options.add(labels.get(option.label()) > 1 && !option.label().equals(name)
                        ? new RoleOption(name, option.label() + " (" + name + ")") : option);
            });
            return options;
        }

        private static boolean hasText(String value) {
            return value != null && !value.isBlank();
        }
    }
}
