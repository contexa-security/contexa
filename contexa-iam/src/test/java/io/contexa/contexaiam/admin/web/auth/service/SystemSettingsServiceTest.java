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
import io.contexa.contexacommon.entity.SystemSettings;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.SystemSettingsRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.auth.dto.SystemSettingsDtos.SystemSettingsForm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("SystemSettingsService")
class SystemSettingsServiceTest {

    @Mock
    private SystemSettingsRepository repository;

    @Mock
    private RoleRepository roleRepository;

    @InjectMocks
    private SystemSettingsService service;

    /** The roles a default role may be: the form lists the enabled roles without an expression. */
    @BeforeEach
    void assignableRoles() {
        lenient().when(roleRepository.findAllRolesWithoutExpression()).thenReturn(List.of(
                Role.builder().roleName("ROLE_USER").build(),
                Role.builder().roleName("ROLE_MEMBER").build(),
                Role.builder().roleName("ROLE_ADMIN").build(),
                Role.builder().roleName("ROLE_RETIRED").enabled(false).build()));
    }

    @Nested
    @DisplayName("getSettings")
    class GetSettings {

        @Test
        @DisplayName("should return default settings when repository is empty")
        void emptyRepository() {
            when(repository.findAll()).thenReturn(Collections.emptyList());

            SystemSettings settings = service.getSettings();

            assertThat(settings).isNotNull();
            assertThat(settings.getDefaultRole()).isEqualTo("ROLE_USER");
            assertThat(settings.getMvcResourceScannerBasePackages()).isEqualTo("io.contexa.contexaiam.");
        }

        @Test
        @DisplayName("should return first settings when repository has elements")
        void hasElements() {
            SystemSettings mockSettings = SystemSettings.builder()
                    .defaultRole("ROLE_USER")
                    .build();
            when(repository.findAll()).thenReturn(List.of(mockSettings));

            SystemSettings settings = service.getSettings();

            assertThat(settings).isEqualTo(mockSettings);
        }
    }

    @Nested
    @DisplayName("updateSettings")
    class UpdateSettings {

        @Test
        @DisplayName("should create new settings and save when repository is empty")
        void emptyRepository() {
            when(repository.findAll()).thenReturn(Collections.emptyList());
            SystemSettings newSettings = new SystemSettings();
            when(repository.save(any(SystemSettings.class))).thenReturn(newSettings);

            SystemSettingsForm form = validForm();
            form.setAuditLogRetentionDays(30);
            form.setDefaultRole("ROLE_MEMBER");
            form.setPolicyCombiningAlgorithm("DENY_OVERRIDES");

            service.updateSettings(form);

            verify(repository, times(1)).save(argThat(settings ->
                    settings.getAuditLogRetentionDays() == 90 &&
                    "ROLE_USER".equals(settings.getDefaultRole())
            ));
            verify(repository, times(2)).save(any(SystemSettings.class));
            assertThat(newSettings.getAuditLogRetentionDays()).isEqualTo(30);
            assertThat(newSettings.getDefaultRole()).isEqualTo("ROLE_MEMBER");
            assertThat(newSettings.getPolicyCombiningAlgorithm()).isEqualTo("DENY_OVERRIDES");
            assertThat(newSettings.getMvcResourceScannerBasePackages()).isEqualTo("io.contexa.contexaiam.\nio.contexa.contexaiamenterprise.");
        }

        @Test
        @DisplayName("should update existing settings when repository has elements")
        void hasElements() {
            SystemSettings existing = SystemSettings.builder()
                    .auditLogRetentionDays(10)
                    .defaultRole("ROLE_USER")
                    .build();
            when(repository.findAll()).thenReturn(List.of(existing));

            SystemSettingsForm form = validForm();
            form.setAuditLogRetentionDays(90);
            form.setDefaultRole("ROLE_MEMBER");
            form.setPolicyCombiningAlgorithm("PERMIT_OVERRIDES");

            service.updateSettings(form);

            verify(repository).save(existing);
            assertThat(existing.getAuditLogRetentionDays()).isEqualTo(90);
            assertThat(existing.getDefaultRole()).isEqualTo("ROLE_MEMBER");
            assertThat(existing.getPolicyCombiningAlgorithm()).isEqualTo("PERMIT_OVERRIDES");
            assertThat(existing.getNoMatchingUrlPolicyDecision()).as("the form's default").isEqualTo("AUTHENTICATED");
            assertThat(existing.getMissingMethodPolicyDecision()).isEqualTo("PERMIT");
        }

        @Test
        @DisplayName("should refuse ROLE_ADMIN as default role for newly created accounts")
        void refusesRoleAdminAsDefaultRole() {
            SystemSettingsForm form = validForm();
            form.setDefaultRole("ROLE_ADMIN");

            assertThatThrownBy(() -> service.updateSettings(form))
                    .isInstanceOf(SystemSettingsService.SettingRefusedException.class);
        }

        @Test
        @DisplayName("should store AUTHENTICATED for URLs and refuse it for methods")
        void authenticatedIsADecisionForUrlsOnly() {
            SystemSettings existing = SystemSettings.builder().noMatchingUrlPolicyDecision("PERMIT").build();
            when(repository.findAll()).thenReturn(List.of(existing));

            SystemSettingsForm urls = validForm();
            urls.setNoMatchingUrlPolicyDecision("AUTHENTICATED");
            service.updateSettings(urls);
            assertThat(existing.getNoMatchingUrlPolicyDecision()).isEqualTo("AUTHENTICATED");

            SystemSettingsForm methods = validForm();
            methods.setNoMatchingUrlPolicyDecision("PERMIT");
            methods.setMissingMethodPolicyDecision("AUTHENTICATED");
            assertThatThrownBy(() -> service.updateSettings(methods))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("missingMethodPolicyDecision");
            assertThat(existing.getNoMatchingUrlPolicyDecision()).as("nothing of a refused form is stored")
                    .isEqualTo("AUTHENTICATED");
            assertThat(existing.getMissingMethodPolicyDecision()).isEqualTo("PERMIT");
        }

        @Test
        @DisplayName("should store no-matching URL and missing method decisions")
        void storesNoPolicyDecisions() {
            SystemSettings existing = SystemSettings.builder().build();
            when(repository.findAll()).thenReturn(List.of(existing));

            SystemSettingsForm form = validForm();
            form.setPolicyCombiningAlgorithm("DENY_UNLESS_PERMIT");
            form.setNoMatchingUrlPolicyDecision("DENY");
            form.setMissingMethodPolicyDecision("DENY");

            service.updateSettings(form);

            verify(repository).save(existing);
            assertThat(existing.getPolicyCombiningAlgorithm()).isEqualTo("DENY_UNLESS_PERMIT");
            assertThat(existing.getNoMatchingUrlPolicyDecision()).isEqualTo("DENY");
            assertThat(existing.getMissingMethodPolicyDecision()).isEqualTo("DENY");
        }

        @Test
        @DisplayName("A console value the operator changed is stored; one out of range changes nothing")
        void theConsoleSettingsAreStoredAsChosen() {
            running(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
            SystemSettings row = SystemSettings.builder().build();
            when(repository.findAll()).thenReturn(List.of(row));
            SystemSettingsForm form = validForm();
            form.getZeroTrustConsole().put("decisionRetentionDays", "90");
            form.getZeroTrustConsole().put("reviewDailySample", "30");

            service.updateSettings(form);

            verify(repository).save(row);
            assertThat(row.getZeroTrustConsoleSettings()).isEqualTo("{\"reviewDailySample\":30}");

            SystemSettingsForm refused = validForm();
            refused.setDefaultRole("ROLE_MEMBER");
            refused.getZeroTrustConsole().put("adoption.minModelDecidedRatio", "120");
            assertThatThrownBy(() -> service.updateSettings(refused))
                    .isInstanceOf(SystemSettingsService.SettingRefusedException.class)
                    .satisfies(error -> assertThat(((SystemSettingsService.SettingRefusedException) error).getLabelKey())
                            .isEqualTo("admin.system.settings.zt.minModelDecidedRatio"));
            assertThat(row.getDefaultRole()).isNotEqualTo("ROLE_MEMBER");
        }

        private SecurityZeroTrustProperties running(SecurityZeroTrustProperties.EnforcementMode mode) {
            SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
            properties.setMode(mode);
            service.setZeroTrustProperties(properties);
            return properties;
        }

        private PolicyCombiningProperties urlsDecidedBy(NoPolicyDecision decision) {
            PolicyCombiningProperties properties = new PolicyCombiningProperties();
            properties.setNoMatchingUrlPolicyDecision(decision);
            service.setPolicyCombiningProperties(properties);
            return properties;
        }

        private SystemSettings aRowWithUrlDecision(String decision) {
            SystemSettings row = SystemSettings.builder().noMatchingUrlPolicyDecision(decision).build();
            when(repository.findAll()).thenReturn(List.of(row));
            return row;
        }

        private void savedUrlDecision(String decision) {
            SystemSettingsForm form = validForm();
            form.setNoMatchingUrlPolicyDecision(decision);
            service.updateSettings(form);
        }

        @Test
        @DisplayName("A save of another setting shows the URL decision in effect and does not store it as a choice")
        void theFormsOwnUrlDecisionIsNoChoice() {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettings row = aRowWithUrlDecision(null);
            SystemSettingsForm form = validForm();
            form.setNoMatchingUrlPolicyDecision("AUTHENTICATED");
            form.setMvcResourceScannerBasePackages("com.example.");

            service.updateSettings(form);

            verify(repository).save(row);
            assertThat(row.getNoMatchingUrlPolicyDecision()).isNull();
            assertThat(row.getMvcResourceScannerBasePackages()).isEqualTo("com.example.");
        }

        @Test
        @DisplayName("A configured PERMIT shown on the form is no choice of PERMIT: a save of something else keeps it free")
        void aConfiguredPermitIsNoChoiceEither() {
            urlsDecidedBy(NoPolicyDecision.PERMIT);
            SystemSettings row = aRowWithUrlDecision(null);

            savedUrlDecision("PERMIT");

            assertThat(row.getNoMatchingUrlPolicyDecision()).isNull();
        }

        @Test
        @DisplayName("Another decision than the one in effect is the operator's choice and is stored")
        void anotherUrlDecisionIsStored() {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettings row = aRowWithUrlDecision(null);

            savedUrlDecision("PERMIT");

            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("PERMIT");
        }

        @Test
        @DisplayName("A deployment's configured decision is the one compared: choosing the other of two is stored")
        void aConfiguredPermitIsLeftByChoosingAuthenticated() {
            urlsDecidedBy(NoPolicyDecision.PERMIT);
            SystemSettings row = aRowWithUrlDecision(null);

            savedUrlDecision("AUTHENTICATED");

            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("AUTHENTICATED");
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", "   "})
        @DisplayName("A form that names no URL decision stores none and is no error where none was chosen")
        void aFormWithoutAUrlDecision(String submitted) {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettings row = aRowWithUrlDecision(null);

            savedUrlDecision(submitted);

            verify(repository).save(row);
            assertThat(row.getNoMatchingUrlPolicyDecision()).isNull();
        }

        @ParameterizedTest
        @ValueSource(strings = {"PERMIT", "DENY", "AUTHENTICATED"})
        @DisplayName("A URL decision already stored follows the form as before, the decision in effect included")
        void aStoredUrlDecisionFollowsTheForm(String stored) {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettings row = aRowWithUrlDecision(stored);

            savedUrlDecision("DENY");
            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("DENY");

            savedUrlDecision("AUTHENTICATED");
            assertThat(row.getNoMatchingUrlPolicyDecision()).as("back to the decision in effect")
                    .isEqualTo("AUTHENTICATED");
        }

        @Test
        @DisplayName("A stored PERMIT is not lowered by a save that shows it: nothing is changed without a choice")
        void aStoredPermitStaysWhenTheFormShowsIt() {
            urlsDecidedBy(NoPolicyDecision.PERMIT);
            SystemSettings row = aRowWithUrlDecision("PERMIT");

            savedUrlDecision("PERMIT");

            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("PERMIT");
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", "   "})
        @DisplayName("A stored decision is still required on the form")
        void aStoredUrlDecisionStillNeedsAFormValue(String submitted) {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettings row = aRowWithUrlDecision("PERMIT");
            SystemSettingsForm form = validForm();
            form.setNoMatchingUrlPolicyDecision(submitted);

            assertThatThrownBy(() -> service.updateSettings(form)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("noMatchingUrlPolicyDecision");

            verify(repository, never()).save(any());
            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("PERMIT");
        }

        @Test
        @DisplayName("A URL decision that does not exist is refused before the row is read, where none is stored too")
        void anUnknownUrlDecisionIsRefused() {
            urlsDecidedBy(NoPolicyDecision.AUTHENTICATED);
            SystemSettingsForm form = validForm();
            form.setNoMatchingUrlPolicyDecision("MAYBE");

            assertThatThrownBy(() -> service.updateSettings(form)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("noMatchingUrlPolicyDecision");

            verify(repository, never()).findAll();
            verify(repository, never()).save(any());
        }

        @Test
        @DisplayName("A service that is not told the decision in effect stores the one the form shows, as it did")
        void withoutTheDecisionInEffectTheFormsIsStored() {
            SystemSettings row = aRowWithUrlDecision(null);

            savedUrlDecision("AUTHENTICATED");

            assertThat(row.getNoMatchingUrlPolicyDecision()).isEqualTo("AUTHENTICATED");
        }

        private SystemSettings aRowWithMode(String mode) {
            SystemSettings row = SystemSettings.builder().securityZeroTrustMode(mode).build();
            when(repository.findAll()).thenReturn(List.of(row));
            return row;
        }

        private void saved(String mode) {
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode(mode);
            form.setModeChangeReason("trial");
            service.updateSettings(form);
        }

        @Test
        @DisplayName("A save of another setting shows the mode in effect and does not store it as a choice")
        void theFormsOwnModeIsNoChoice() {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode(null);
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode("ENFORCE");
            form.setMvcResourceScannerBasePackages("com.example.");

            service.updateSettings(form);

            verify(repository).save(row);
            assertThat(row.getSecurityZeroTrustMode()).isNull();
            assertThat(row.getMvcResourceScannerBasePackages()).isEqualTo("com.example.");
        }

        @ParameterizedTest
        @ValueSource(strings = {"enforce", " ENFORCE ", "Enforce"})
        @DisplayName("The mode in effect in another spelling is no choice either")
        void aSpellingOfTheModeInEffect(String submitted) {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode(null);

            saved(submitted);

            assertThat(row.getSecurityZeroTrustMode()).isNull();
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", "   "})
        @DisplayName("A form that names no mode stores none: it used to store the built-in default")
        void aFormWithoutAMode(String submitted) {
            running(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
            SystemSettings row = aRowWithMode(null);

            saved(submitted);

            assertThat(row.getSecurityZeroTrustMode()).isNull();
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "  "})
        @DisplayName("A stored blank reads as not set, here as where the mode is applied")
        void aBlankStoredModeIsNotSet(String stored) {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode(stored);

            saved("ENFORCE");

            assertThat(row.getSecurityZeroTrustMode()).isEqualTo(stored);
        }

        @Test
        @DisplayName("A later deployment's mode is the one compared: the row stays free to follow the setting")
        void aLaterDeployment() {
            SecurityZeroTrustProperties properties = running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode(null);

            saved("ENFORCE");
            properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
            saved("SHADOW");

            assertThat(row.getSecurityZeroTrustMode()).isNull();
        }

        @Test
        @DisplayName("Another mode is the operator's choice and is stored")
        void anotherModeIsStored() {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode(null);

            saved("SHADOW");

            assertThat(row.getSecurityZeroTrustMode()).isEqualTo("SHADOW");
        }

        /** The mode starts or ends the stopping of requests at once: the change says why, or nothing of the form is saved. */
        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", "   "})
        @DisplayName("A change of the mode without a reason is refused, and no other value of the form is saved")
        void aChangeWithoutAReasonIsRefused(String reason) {
            running(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
            SystemSettings row = aRowWithMode(null);
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode("ENFORCE");
            form.setModeChangeReason(reason);
            form.setMvcResourceScannerBasePackages("com.example.");

            assertThatThrownBy(() -> service.updateSettings(form)).isInstanceOf(SystemSettingsService.SettingRefusedException.class);

            verify(repository, never()).save(any());
            assertThat(row.getSecurityZeroTrustMode()).isNull();
            assertThat(row.getMvcResourceScannerBasePackages()).isNotEqualTo("com.example.");
        }

        @Test
        @DisplayName("A mode already stored follows the form as before, the mode in effect included")
        void aStoredModeFollowsTheForm() {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode("SHADOW");

            saved("SHADOW");
            assertThat(row.getSecurityZeroTrustMode()).isEqualTo("SHADOW");

            saved("ENFORCE");
            assertThat(row.getSecurityZeroTrustMode()).as("back to the mode in effect").isEqualTo("ENFORCE");
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", "   "})
        @DisplayName("A form that names no mode keeps the stored one")
        void aFormWithoutAModeKeepsTheStoredOne(String submitted) {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode("ENFORCE");
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode(submitted);

            assertThat(service.updateSettings(form)).isEmpty();
            assertThat(row.getSecurityZeroTrustMode()).as("the default SHADOW would end the enforcement unasked").isEqualTo("ENFORCE");
        }

        /** An instance that has not read the stored mode yet runs another one: the form shows the stored mode. */
        @Test
        @DisplayName("A save of another setting on an instance that lags behind is no change of the mode")
        void aSaveOnALaggingInstanceIsNoChangeOfTheMode() {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettings row = aRowWithMode("SHADOW");
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode("SHADOW");

            assertThat(service.updateSettings(form)).as("asks for no reason and tells of no change").isEmpty();
            assertThat(row.getSecurityZeroTrustMode()).isEqualTo("SHADOW");

            form.setSecurityZeroTrustMode("ENFORCE");
            assertThatThrownBy(() -> service.updateSettings(form)).as("the mode it lags with is a change of the stored one")
                    .isInstanceOf(SystemSettingsService.SettingRefusedException.class);
            form.setModeChangeReason(" trial over ");
            assertThat(service.updateSettings(form)).contains(new SystemSettingsService.ModeChange(
                    SecurityZeroTrustProperties.EnforcementMode.SHADOW,
                    SecurityZeroTrustProperties.EnforcementMode.ENFORCE, "trial over"));
        }

        @Test
        @DisplayName("The adoption screen moves between SHADOW and ENFORCE with a reason, and never turns the decisions off")
        void changesTheModeAlone() {
            running(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
            SystemSettings row = aRowWithMode(null);
            row.setMvcResourceScannerBasePackages("com.example.");

            assertThatThrownBy(() -> service.changeMode("ENFORCE", " "))
                    .isInstanceOf(SystemSettingsService.SettingRefusedException.class)
                    .extracting("messageKey").isEqualTo("admin.system.settings.refused.required");
            for (String refused : new String[] {"DISABLED", "OBSERVE", "OFF-ISH", "", null}) {
                assertThatThrownBy(() -> service.changeMode(refused, "why")).as(String.valueOf(refused))
                        .isInstanceOf(SystemSettingsService.SettingRefusedException.class);
            }
            assertThat(service.changeMode("SHADOW", null)).as("already the mode in effect").isEmpty();
            verify(repository, never()).save(any());

            assertThat(service.changeMode("ENFORCE", "the trial met its criteria")).contains(
                    new SystemSettingsService.ModeChange(SecurityZeroTrustProperties.EnforcementMode.SHADOW,
                            SecurityZeroTrustProperties.EnforcementMode.ENFORCE, "the trial met its criteria"));
            verify(repository).save(row);
            assertThat(row.getSecurityZeroTrustMode()).isEqualTo("ENFORCE");
            assertThat(row.getMvcResourceScannerBasePackages()).isEqualTo("com.example.");
        }

        @Test
        @DisplayName("A mode that does not exist is still refused, on an empty row too")
        void anUnknownModeIsRefused() {
            running(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode("OFF-ISH");

            assertThatThrownBy(() -> service.updateSettings(form)).isInstanceOf(IllegalArgumentException.class);

            verify(repository, never()).save(any());
        }

        @Test
        @DisplayName("should store the submitted zero trust mode on a row whose mode is not set")
        void storesExplicitZeroTrustMode() {
            SystemSettings existing = SystemSettings.builder().securityZeroTrustMode(null).build();
            when(repository.findAll()).thenReturn(List.of(existing));

            SystemSettingsForm form = validForm();
            form.setSecurityZeroTrustMode("ENFORCE");

            service.updateSettings(form);

            verify(repository).save(existing);
            assertThat(existing.getSecurityZeroTrustMode()).isEqualTo("ENFORCE");
        }

        @Test
        @DisplayName("should reject values that are not enum constants without saving")
        void rejectsNonEnumValues() {
            SystemSettingsForm invalidUrlDecision = validForm();
            invalidUrlDecision.setNoMatchingUrlPolicyDecision("MAYBE");
            SystemSettingsForm lowerCaseMethodDecision = validForm();
            lowerCaseMethodDecision.setMissingMethodPolicyDecision("deny");
            SystemSettingsForm invalidAlgorithm = validForm();
            invalidAlgorithm.setPolicyCombiningAlgorithm("INVALID");
            SystemSettingsForm blankAlgorithm = validForm();
            blankAlgorithm.setPolicyCombiningAlgorithm(" ");

            for (SystemSettingsForm form : List.of(invalidUrlDecision, lowerCaseMethodDecision,
                    invalidAlgorithm, blankAlgorithm)) {
                assertThatThrownBy(() -> service.updateSettings(form))
                        .isInstanceOf(IllegalArgumentException.class);
            }
            verify(repository, never()).save(any(SystemSettings.class));
        }

        /** Every refusal names the value in the administrator's language, and nothing is kept. */
        @Test
        @DisplayName("refuses a default role new users could not be given, and every value it may not take")
        void refusesWhatTheSettingsMayNotTake() {
            SystemSettingsForm unknownRole = validForm();
            unknownRole.setDefaultRole("ROLE_NOPE");
            SystemSettingsForm disabledRole = validForm();
            disabledRole.setDefaultRole("ROLE_RETIRED");
            SystemSettingsForm noRole = validForm();
            noRole.setDefaultRole(" ");
            SystemSettingsForm tooLong = validForm();
            tooLong.setAuditLogRetentionDays(3651);
            SystemSettingsForm negative = validForm();
            negative.setAuditLogRetentionDays(-1);
            SystemSettingsForm loudMode = validForm();
            loudMode.setSecurityZeroTrustMode("LOUD");
            SystemSettingsForm majority = validForm();
            majority.setPolicyCombiningAlgorithm("MAJORITY");

            assertRefused(unknownRole, "admin.system.settings.refused.role");
            assertRefused(disabledRole, "admin.system.settings.refused.role");
            assertRefused(noRole, "admin.system.settings.refused.required");
            assertRefused(tooLong, "admin.system.settings.refused.range");
            assertRefused(negative, "admin.system.settings.refused.range");
            assertRefused(loudMode, "admin.system.settings.refused.choice");
            assertRefused(majority, "admin.system.settings.refused.choice");
            verify(repository, never()).save(any(SystemSettings.class));
        }

        private void assertRefused(SystemSettingsForm form, String messageKey) {
            assertThatThrownBy(() -> service.updateSettings(form))
                    .isInstanceOf(SystemSettingsService.SettingRefusedException.class)
                    .extracting("messageKey").isEqualTo(messageKey);
        }
    }

    /**
     * A save that changed a setting other than the Zero Trust mode is audited with the settings it changed, before
     * and after; a save that changed only the mode (its change has a record of its own) or nothing records nothing.
     */
    @Test
    void aChangeOfTheSettingsOtherThanTheModeIsAudited() {
        CentralAuditFacade audit = mock(CentralAuditFacade.class);
        service.setCentralAuditFacade(audit);
        SystemSettings row = SystemSettings.builder().build();
        when(repository.findAll()).thenReturn(List.of(row));
        service.updateSettings(validForm());
        reset(audit);

        SystemSettingsForm modeOnly = validForm();
        modeOnly.setSecurityZeroTrustMode("ENFORCE");
        modeOnly.setModeChangeReason("The trial met its criteria");
        service.updateSettings(modeOnly);
        verify(audit, never()).recordAsync(any());

        SystemSettingsForm retention = validForm();
        retention.setSecurityZeroTrustMode("ENFORCE");
        retention.setAuditLogRetentionDays(30);
        service.updateSettings(retention);

        ArgumentCaptor<AuditRecord> record = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit).recordAsync(record.capture());
        assertThat(record.getValue().getEventCategory()).isEqualTo(AuditEventCategory.SYSTEM_SETTINGS_CHANGED);
        assertThat(record.getValue().getResourceIdentifier()).isEqualTo("auditLogRetentionDays");
        assertThat(record.getValue().getDetails()).containsEntry("before", Map.of("auditLogRetentionDays", 90))
                .containsEntry("after", Map.of("auditLogRetentionDays", 30));
    }

    private SystemSettingsForm validForm() {
        SystemSettingsForm form = new SystemSettingsForm();
        form.setAuditLogRetentionDays(90);
        form.setDefaultRole("ROLE_USER");
        form.setPolicyCombiningAlgorithm("FIRST_APPLICABLE");
        form.setMvcResourceScannerBasePackages("io.contexa.contexaiam, io.contexa.contexaiamenterprise");
        return form;
    }
}
