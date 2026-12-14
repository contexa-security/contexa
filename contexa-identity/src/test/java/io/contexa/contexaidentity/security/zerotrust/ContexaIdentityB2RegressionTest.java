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
package io.contexa.contexaidentity.security.zerotrust;

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexaidentity.security.core.bootstrap.AdapterRegistry;
import io.contexa.contexaidentity.security.core.bootstrap.PlatformBootstrap;
import io.contexa.contexaidentity.security.core.bootstrap.SecurityPlatform;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContextAttributes;
import io.contexa.contexaidentity.security.core.mfa.model.MfaDecision;
import io.contexa.contexaidentity.security.core.mfa.policy.AIAdaptiveMfaPolicyProvider;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.CompositeMfaPolicyEvaluator;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.ZeroTrustPolicyEvaluator;
import io.contexa.contexaidentity.security.core.validator.DslValidator;
import io.contexa.contexaidentity.security.core.validator.LoginProcessingUrlUniquenessValidator;
import io.contexa.contexaidentity.security.core.validator.ValidationResult;
import io.contexa.contexaidentity.security.exception.DslConfigurationException;
import io.contexa.contexaidentity.security.handler.SavedRequestTarget;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.webauthn.codec.PasskeyCreationOptionsCodec;
import io.contexa.contexaidentity.security.webauthn.repository.SerializablePasskeyCreationOptionsRepository;
import io.contexa.contexaidentity.security.webauthn.state.PasskeyCreationOptionsState;
import io.contexa.contexaidentity.security.zerotrust.stepup.InMemoryStepUpOptionsStore;
import io.contexa.contexaidentity.security.zerotrust.stepup.SandboxStepUpService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Regression tests for conditional defects B-08 through B-13.
 */
class ContexaIdentityB2RegressionTest {

    @AfterEach
    void cleanUp() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("B-08: SandboxStepUpService.bridgedUser resolves multi-tenant user by organizationId when externalSubjectId collides")
    void sandboxStepUpResolvesMultiTenantBridgedUserByOrgId() {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.saveAction("alice", ZeroTrustAction.CHALLENGE, Map.of());
        UserRepository users = mock(UserRepository.class);
        Users orgA = mock(Users.class);
        when(orgA.getId()).thenReturn(1L);
        when(orgA.getOrganizationId()).thenReturn("org-a");
        when(orgA.getEmail()).thenReturn("alice@a.example");
        Users orgB = mock(Users.class);
        when(orgB.getId()).thenReturn(2L);
        when(orgB.getOrganizationId()).thenReturn("org-b");
        when(orgB.getEmail()).thenReturn("alice@b.example");
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("alice")).thenReturn(List.of(orgA, orgB));

        SandboxStepUpService stepUp = new SandboxStepUpService(actions, null, users, "shadow.contexa.local",
                new InMemoryStepUpOptionsStore(), null, null, null, null, null, null, null, 5);

        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/contexa/step-up");
        Authentication auth = new TestingAuthenticationToken("alice", null, "ROLE_USER");
        req.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY,
                ContexaIdentity.resolved(
                        ContexaSubject.of("alice", "alice@b.example").organizationId("org-b").build(),
                        ContexaIdentity.Source.RESOLVER, Set.of(), auth));

        SandboxStepUpService.Situation situation = stepUp.situation(req, auth);
        assertThat(situation).isNotNull();
        assertThat(situation.user()).isSameAs(orgB);
    }

    @Test
    @DisplayName("B-09: ZeroTrustPolicyEvaluator honors DB-restored BLOCK flag even when analysis hash is absent")
    void zeroTrustPolicyEvaluatorHonorsRestoredBlockFlag() {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.setBlockedFlag("alice");

        UserRepository userRepo = mock(UserRepository.class);
        when(userRepo.findByUsernameWithGroupsRolesAndPermissions("alice")).thenReturn(Optional.of(mock(Users.class)));
        ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(
                userRepo, mock(ApplicationContext.class), actions, new SecurityZeroTrustProperties());

        FactorContext ctx = new FactorContext("mfa-1",
                new TestingAuthenticationToken("alice", null, "ROLE_USER"), MfaState.NONE, "mfa");
        MfaDecision decision = evaluator.evaluatePolicy(ctx);
        assertThat(decision.getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);
    }

    @Test
    @DisplayName("B-10: SavedRequestTarget rejects control characters including CR, LF, and TAB")
    void savedRequestTargetRejectsControlCharacters() {
        assertThat(SavedRequestTarget.sameSite("/orders?a=1")).isEqualTo("/orders?a=1");
        assertThat(SavedRequestTarget.sameSite("/\t/evil.example")).isNull();
        assertThat(SavedRequestTarget.sameSite("/orders\r\nSet-Cookie: a=b")).isNull();
        assertThat(SavedRequestTarget.sameSite("/orders\nLocation: https://evil.example")).isNull();
    }

    @Test
    @DisplayName("B-11: LoginProcessingUrlUniquenessValidator honors urlPrefix and PlatformBootstrap aborts on ValidationResult errors")
    void validatorHonorsUrlPrefixAndPlatformBootstrapAbortsOnErrors() {
        // 1. Two flows with same raw "/login" but different urlPrefix MUST NOT collide
        AuthenticationFlowConfig adminFlow = mock(AuthenticationFlowConfig.class);
        when(adminFlow.getTypeName()).thenReturn("mfa_contexa_admin");
        when(adminFlow.getUrlPrefix()).thenReturn("/contexa/admin");
        when(adminFlow.getOrder()).thenReturn(10);
        FormOptions adminForm = mock(FormOptions.class);
        when(adminForm.getLoginProcessingUrl()).thenReturn("/login");
        AuthenticationStepConfig adminStep = new AuthenticationStepConfig();
        adminStep.setType("mfa_form");
        adminStep.setOrder(0);
        adminStep.getOptions().put(AuthenticationStepConfig.OPTIONS_KEY, adminForm);
        when(adminFlow.getStepConfigs()).thenReturn(List.of(adminStep));

        AuthenticationFlowConfig appFlow = mock(AuthenticationFlowConfig.class);
        when(appFlow.getTypeName()).thenReturn("mfa");
        when(appFlow.getUrlPrefix()).thenReturn("");
        when(appFlow.getOrder()).thenReturn(100);
        FormOptions appForm = mock(FormOptions.class);
        when(appForm.getLoginProcessingUrl()).thenReturn("/login");
        AuthenticationStepConfig appStep = new AuthenticationStepConfig();
        appStep.setType("mfa_form");
        appStep.setOrder(0);
        appStep.getOptions().put(AuthenticationStepConfig.OPTIONS_KEY, appForm);
        when(appFlow.getStepConfigs()).thenReturn(List.of(appStep));

        LoginProcessingUrlUniquenessValidator validator = new LoginProcessingUrlUniquenessValidator();
        assertThat(validator.validate(List.of(adminFlow, appFlow)).hasErrors()).isFalse();

        // 2. PlatformBootstrap aborts startup when DslValidator returns errors
        DslValidator failingValidator = mock(DslValidator.class);
        ValidationResult errorResult = new ValidationResult();
        errorResult.addError("Duplicate flow typeName");
        when(failingValidator.validate(any())).thenReturn(errorResult);

        PlatformBootstrap bootstrap = new PlatformBootstrap(
                mock(SecurityPlatform.class), PlatformConfig.builder().build(),
                mock(AdapterRegistry.class), failingValidator);
        assertThatThrownBy(bootstrap::afterPropertiesSet)
                .isInstanceOf(DslConfigurationException.class)
                .hasMessageContaining("Duplicate flow typeName");
    }

    @Test
    @DisplayName("B-12: SerializablePasskeyCreationOptionsRepository falls back to shared StepUpOptionsStore for stateless Bearer OAuth2 requests")
    void passkeyCreationOptionsWorkAcrossStatelessBearerNodes() {
        PasskeyCreationOptionsCodec codec = mock(PasskeyCreationOptionsCodec.class);
        PublicKeyCredentialCreationOptions options = mock(PublicKeyCredentialCreationOptions.class);
        PasskeyCreationOptionsState state = mock(PasskeyCreationOptionsState.class);
        when(codec.encode(options)).thenReturn(state);
        when(codec.decode(state)).thenReturn(options);

        InMemoryStepUpOptionsStore sharedStore = new InMemoryStepUpOptionsStore();
        SerializablePasskeyCreationOptionsRepository repo =
                new SerializablePasskeyCreationOptionsRepository(codec, sharedStore);

        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("alice", null, "ROLE_USER"));

        // Save on node A with Bearer header (stateless - no session created)
        MockHttpServletRequest nodeAReq = new MockHttpServletRequest("POST", "/webauthn/register/options");
        nodeAReq.addHeader("Authorization", "Bearer jwt-tok");
        repo.save(nodeAReq, new MockHttpServletResponse(), options);
        assertThat(nodeAReq.getSession(false)).isNull();

        // Load on node B (different request, no HttpSession)
        MockHttpServletRequest nodeBReq = new MockHttpServletRequest("POST", "/webauthn/register");
        nodeBReq.addHeader("Authorization", "Bearer jwt-tok");
        assertThat(repo.load(nodeBReq)).isSameAs(options);
    }

    @Test
    @DisplayName("B-13: AIAdaptiveMfaPolicyProvider sets required=true when overriding decision to CHALLENGED")
    void aiAdaptiveSetsRequiredTrueOnChallengedOverride() {
        FactorContext ctx = new FactorContext("mfa-2",
                new TestingAuthenticationToken("alice", null, "ROLE_USER"), MfaState.NONE, "mfa");
        ctx.setAttribute(FactorContextAttributes.StateControl.MFA_DECISION_TYPE, "CHALLENGED");

        CompositeMfaPolicyEvaluator composite = mock(CompositeMfaPolicyEvaluator.class);
        when(composite.evaluatePolicy(ctx)).thenReturn(MfaDecision.noMfaRequired());

        AIAdaptiveMfaPolicyProvider provider = new AIAdaptiveMfaPolicyProvider(
                mock(UserRepository.class), mock(ApplicationContext.class), new AuthContextProperties(),
                composite, PlatformConfig.builder().build(), mock(AICoreOperations.class));
        MfaDecision adapted = provider.evaluateInitialMfaRequirement(ctx);

        assertThat(adapted.getType()).isEqualTo(MfaDecision.DecisionType.CHALLENGED);
        assertThat(adapted.isRequired()).isTrue();
        assertThat(adapted.getFactorCount()).isGreaterThanOrEqualTo(1);
    }
}
