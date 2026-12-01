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
package io.contexa.contexaidentity.security.filter;

import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.dsl.option.AuthenticationProcessingOptions;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.core.mfa.options.PrimaryAuthenticationOptions;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.DefaultCsrfToken;

import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The sign-in pages of an MFA flow say what went wrong in words that fit it: a failure of the MFA flow after a correct
 * password ({@code error=mfa_global_failure}, as UnifiedAuthenticationFailureHandler sends it) is not told as a wrong
 * user name or password, and a wrong password still is.
 */
class MfaSignInPageFailureWordingTest {

    private static final String MFA_FAILURE_EN = "An error occurred during MFA processing. Please sign in again.";
    private static final String MFA_FAILURE_KO = "다중 인증(MFA) 처리 중 문제가 생겼습니다. 다시 로그인해 주세요.";
    private static final String WRONG_PASSWORD_EN = "Login failed: Please check your username or password.";
    private static final String WRONG_PASSWORD_KO = "로그인 실패: 사용자명 또는 비밀번호를 확인해주세요.";

    private final AuthContextProperties properties = new AuthContextProperties();
    private final AuthUrlProvider urls = new AuthUrlProvider(properties);

    @Test
    @DisplayName("the form sign-in page answers a failure of the MFA flow with the MFA sentence, in English and Korean")
    void theFormPageAnswersAnMfaFailureWithTheMfaSentence() throws Exception {
        DefaultMfaPageGeneratingFilter pages = mfaPages(formPrimary());

        assertThat(errorBlock(render(pages, "mfa_global_failure", Locale.ENGLISH)))
                .contains(MFA_FAILURE_EN).doesNotContain(WRONG_PASSWORD_EN);
        assertThat(errorBlock(render(pages, "mfa_global_failure", Locale.KOREAN)))
                .contains(MFA_FAILURE_KO).doesNotContain(WRONG_PASSWORD_KO);
    }

    @Test
    @DisplayName("the REST sign-in page answers a failure of the MFA flow with the MFA sentence, in English and Korean")
    void theRestPageAnswersAnMfaFailureWithTheMfaSentence() throws Exception {
        DefaultMfaPageGeneratingFilter pages = mfaPages(restPrimary());

        assertThat(errorBlock(render(pages, "mfa_global_failure", Locale.ENGLISH)))
                .contains(MFA_FAILURE_EN).doesNotContain(WRONG_PASSWORD_EN);
        assertThat(errorBlock(render(pages, "mfa_global_failure", Locale.KOREAN)))
                .contains(MFA_FAILURE_KO).doesNotContain(WRONG_PASSWORD_KO);
    }

    @Test
    @DisplayName("a wrong user name or password is still told as one on both sign-in pages")
    void aWrongPasswordIsStillToldAsOne() throws Exception {
        for (DefaultMfaPageGeneratingFilter pages : List.of(mfaPages(formPrimary()), mfaPages(restPrimary()))) {
            assertThat(errorBlock(render(pages, "bad_credentials", Locale.ENGLISH)))
                    .contains(WRONG_PASSWORD_EN).doesNotContain(MFA_FAILURE_EN);
        }
    }

    @Test
    @DisplayName("the script of both sign-in pages holds the MFA sentence for a refusal it receives as MFA_GLOBAL_FAILURE")
    void theScriptHoldsTheMfaSentence() throws Exception {
        for (DefaultMfaPageGeneratingFilter pages : List.of(mfaPages(formPrimary()), mfaPages(restPrimary()))) {
            String page = render(pages, null, Locale.ENGLISH);

            assertThat(page).contains("data-msg-error-mfa=\"" + MFA_FAILURE_EN + "\"")
                    .contains("container.dataset.msgErrorMfa")
                    .contains("MFA_GLOBAL_FAILURE");
        }
    }

    /** The block the page shows its error in, or an empty string when the page shows none. */
    private static String errorBlock(String page) {
        int start = page.indexOf("<div class=\"message error\">");
        if (start < 0) {
            return "";
        }
        return page.substring(start, page.indexOf("</div>", start));
    }

    private PrimaryAuthenticationOptions formPrimary() {
        FormOptions form = FormOptions.builderForMfa(context()).build();
        PrimaryAuthenticationOptions primary = mock(PrimaryAuthenticationOptions.class);
        when(primary.isFormLogin()).thenReturn(true);
        when(primary.getFormOptions()).thenReturn(form);
        return primary;
    }

    private PrimaryAuthenticationOptions restPrimary() {
        RestOptions rest = RestOptions.builderForMfa(context()).build();
        PrimaryAuthenticationOptions primary = mock(PrimaryAuthenticationOptions.class);
        when(primary.isRestLogin()).thenReturn(true);
        when(primary.getRestOptions()).thenReturn(rest);
        return primary;
    }

    private DefaultMfaPageGeneratingFilter mfaPages(PrimaryAuthenticationOptions primary) {
        AuthenticationFlowConfig flow = AuthenticationFlowConfig.builder("mfa")
                .primaryAuthenticationOptions(primary)
                .stepConfigs(List.of(
                        new AuthenticationStepConfig("mfa", AuthType.MFA_FORM.name(), 0, true),
                        new AuthenticationStepConfig("mfa", AuthType.MFA_OTT.name(), 1, false)))
                .registeredFactorOptions(Map.of(AuthType.MFA_OTT, mock(AuthenticationProcessingOptions.class)))
                .build();
        DefaultMfaPageGeneratingFilter pages = new DefaultMfaPageGeneratingFilter(flow,
                mock(MfaStateMachineIntegrator.class), urls, properties.getMfa(), "sessionStorage", true);
        pages.setMessageSource(messageSource());
        return pages;
    }

    private ApplicationContext context() {
        ApplicationContext context = mock(ApplicationContext.class);
        when(context.getBean(AuthUrlProvider.class)).thenReturn(urls);
        return context;
    }

    private String render(DefaultMfaPageGeneratingFilter pages, String error, Locale locale) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", urls.getPrimaryLoginPage());
        request.setAttribute(CsrfToken.class.getName(), new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "csrf-token"));
        request.addPreferredLocale(locale);
        if (error != null) {
            request.setParameter("error", error);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        pages.doFilter(request, response, chain);

        assertThat(chain.getRequest()).as("the page is drawn, not passed on").isNull();
        return response.getContentAsString();
    }

    private static ResourceBundleMessageSource messageSource() {
        ResourceBundleMessageSource source = new ResourceBundleMessageSource();
        source.setBasenames("contexa/i18n/messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        return source;
    }
}
