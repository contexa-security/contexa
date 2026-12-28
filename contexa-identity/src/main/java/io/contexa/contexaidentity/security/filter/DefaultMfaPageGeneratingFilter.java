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

import io.contexa.contexacommon.json.ContexaJsonMappers;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.MfaPageConfig;
import io.contexa.contexacommon.properties.MfaSettings;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.options.PrimaryAuthenticationOptions;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPasskeyRegistrationIntent;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPendingSessionMarker;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.ServletException;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.context.MessageSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.HtmlUtils;


@Slf4j
public class DefaultMfaPageGeneratingFilter extends OncePerRequestFilter {

    private final AuthenticationFlowConfig mfaFlowConfig;
    private final MfaStateMachineIntegrator stateMachineIntegrator;
    private AuthUrlProvider authUrlProvider;
    private final MfaSettings mfaSettings;
    private final String tokenPersistence;
    private final boolean mailConfigured;
    private final boolean failOnEmailError;
    private MessageSource messageSource;
    private SignInPageLocale locale = new SignInPageLocale(null);
    private JdbcTemplate jdbcTemplate;

    public void setMessageSource(MessageSource messageSource) {
        this.messageSource = messageSource;
    }

    /** Where the application's locale resolver is found, so that these pages speak the language of the screens after them. */
    public void setLocaleSource(ApplicationContext context) {
        this.locale = new SignInPageLocale(context);
    }

    public void setJdbcTemplate(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    /** Development and tests: the code pages say the code is in the server's log as well (contexa.auth.ott.code-to-console). */
    private boolean codeToConsole;

    public void setCodeToConsole(boolean codeToConsole) {
        this.codeToConsole = codeToConsole;
    }

    private String devNotice(HttpServletRequest request) {
        if (!codeToConsole) {
            return "";
        }
        return "<p class=\"description\" style=\"color:#b45309; font-weight:600;\">"
                + HtmlUtils.htmlEscape(msg(request, "mfa.ott.dev.console.notice",
                "Development: the code is also written to the server's console log, on the line [OTT] Sign-in code."))
                + "</p>";
    }

    private Locale resolveLocale(HttpServletRequest request) {
        return locale.resolve(request);
    }

    private String htmlLang(HttpServletRequest request) {
        return SignInPageLocale.htmlLang(resolveLocale(request));
    }

    private String msg(HttpServletRequest request, String code, String defaultMsg) {
        if (messageSource == null) {
            return defaultMsg;
        }
        return messageSource.getMessage(code, null, defaultMsg, resolveLocale(request));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {

        String requestUri = normalizeUri(request);

        if (isPrimaryAuthPage(requestUri)) {
            if ("GET".equalsIgnoreCase(request.getMethod())) {
                if (hasCustomPrimaryLoginPage()) {
                    chain.doFilter(request, response);
                    return;
                }
                handlePrimaryAuthPage(request, response);
                return;
            }
        }

        if (isSelectFactorPage(requestUri)) {
            if (hasCustomSelectFactorPage()) {
                chain.doFilter(request, response);
                return;
            }
            handleSelectFactorPage(request, response);
            return;
        }

        if (isOttRequestPage(requestUri)) {
            if (hasCustomOttRequestPage()) {
                chain.doFilter(request, response);
                return;
            }
            handleOttRequestPage(request, response);
            return;
        }

        if (isOttChallengePage(requestUri)) {
            if (hasCustomOttVerifyPage()) {
                chain.doFilter(request, response);
                return;
            }
            handleOttChallengePage(request, response);
            return;
        }

        if (isPasskeyChallengePage(requestUri)) {

            if ("GET".equalsIgnoreCase(request.getMethod())) {
                if (hasCustomPasskeyPage()) {
                    chain.doFilter(request, response);
                    return;
                }
                handlePasskeyChallengePage(request, response);
                return;
            }
        }

        if (isConfigurePage(requestUri)) {
            if (hasCustomConfigurePage()) {
                chain.doFilter(request, response);
                return;
            }
            handleConfigurePage(request, response);
            return;
        }

        if (isFailurePage(requestUri)) {
            if (hasCustomFailurePage()) {
                chain.doFilter(request, response);
                return;
            }
            handleFailurePage(request, response);
            return;
        }

        chain.doFilter(request, response);
    }

    private static final String OTT_EMAIL_INPUT = """
            <div class="form-group">
                <label for="email">{{i18nEmailLabel}}</label>
                <input type="text" id="email" name="email"
                       value="{{email}}"
                       class="form-control"
                       placeholder="{{i18nEmailLabel}}"
                       required
                       autofocus>
            </div>
            <input type="hidden" name="username" value="{{username}}" />
            """;

    private static final String CSRF_HEADERS = """
            {"{{headerName}}" : "{{headerValue}}"}""";

    private static final String OTT_REQUEST_TEMPLATE = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta name="_csrf" content="{{csrfToken}}">
                <meta name="_csrf_header" content="{{csrfHeaderName}}">
                <meta name="_csrf_parameter" content="{{csrfParameterName}}">
                <title>{{i18nOttRequestTitle}}</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        padding: 20px;
                    }
                    .container {
                        background: white;
                        border-radius: 12px;
                        box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                        padding: 40px;
                        max-width: 480px;
                        width: 100%;
                    }
                    h1 {
                        color: #333;
                        font-size: 24px;
                        margin-bottom: 8px;
                        text-align: center;
                    }
                    .description {
                        color: #666;
                        font-size: 14px;
                        text-align: center;
                        margin-bottom: 30px;
                    }
                    .form-group {
                        margin-bottom: 20px;
                    }
                    label {
                        display: block;
                        color: #555;
                        font-size: 14px;
                        font-weight: 500;
                        margin-bottom: 8px;
                    }
                    .form-control {
                        width: 100%;
                        padding: 12px 16px;
                        font-size: 15px;
                        border: 1.5px solid #e0e0e0;
                        border-radius: 8px;
                        transition: all 0.2s;
                    }
                    .form-control:focus {
                        outline: none;
                        border-color: #667eea;
                        box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.15);
                    }
                    .form-control:read-only {
                        background-color: #f5f5f5;
                        color: #666;
                        cursor: not-allowed;
                    }
                    .primary-button {
                        width: 100%;
                        padding: 14px;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        color: white;
                        border: none;
                        border-radius: 8px;
                        font-size: 16px;
                        font-weight: 600;
                        cursor: pointer;
                        transition: transform 0.2s, box-shadow 0.2s;
                    }
                    .primary-button:hover:not(:disabled) {
                        transform: translateY(-2px);
                        box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
                    }
                    .primary-button:active:not(:disabled) {
                        transform: translateY(0);
                    }
                    .primary-button:disabled {
                        opacity: 0.6;
                        cursor: not-allowed;
                    }
                    .error-message {
                        background: #fff0f0;
                        color: #d32f2f;
                        padding: 12px 16px;
                        border-radius: 8px;
                        border: 1px solid #ffcdd2;
                        font-size: 14px;
                        margin-bottom: 20px;
                        text-align: center;
                    }
                    .warning-message {
                        background: #fff9db;
                        color: #f08c00;
                        padding: 12px 16px;
                        border-radius: 8px;
                        border: 1px solid #ffe3e3;
                        font-size: 14px;
                        margin-bottom: 20px;
                        text-align: center;
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <h1>{{i18nOttRequestTitle}}</h1>
                    <p class="description">{{i18nOttRequestDescription}}</p>
                    {{devNotice}}
                    {{errorMessage}}
                    <form id="ott-request-form" method="post" action="{{ottRequestUrl}}">
                        {{usernameInput}}
                        {{hiddenInputs}}

                        <button type="submit" class="primary-button" {{submitButtonDisabled}}>
                            {{i18nOttRequestButton}}
                        </button>
                    </form>
            
                    <!-- Form submit only (SDK Progressive Enhancement not required) -->

                    {{selectFactorLink}}
                </div>
                <script>
                    // The page that takes the code tells, from this time, how long a new code has to wait.
                    document.getElementById('ott-request-form').addEventListener('submit', function () {
                        try { sessionStorage.setItem('contexa.ott.requestedAt', String(Date.now())); } catch (e) { /* the wait is not shown */ }
                    });
                </script>
            </body>
            </html>
            """;

    private static final String OTT_VERIFY_TEMPLATE = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta name="_csrf" content="{{csrfToken}}">
                <meta name="_csrf_header" content="{{csrfHeaderName}}">
                <meta name="_csrf_parameter" content="{{csrfParameterName}}">
                <title>{{i18nOttVerifyTitle}}</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        padding: 20px;
                    }
                    .container {
                        background: white;
                        border-radius: 12px;
                        box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                        padding: 40px;
                        max-width: 480px;
                        width: 100%;
                    }
                    h1 {
                        color: #333;
                        font-size: 24px;
                        margin-bottom: 8px;
                        text-align: center;
                    }
                    .description {
                        color: #666;
                        font-size: 14px;
                        text-align: center;
                        margin-bottom: 24px;
                    }
                    .user-info {
                        background: #f6f8fa;
                        padding: 12px 16px;
                        border-radius: 8px;
                        margin-bottom: 24px;
                        text-align: center;
                    }
                    .user-info .label {
                        font-size: 12px;
                        color: #666;
                        margin-bottom: 4px;
                    }
                    .user-info .username {
                        font-size: 16px;
                        font-weight: 600;
                        color: #333;
                    }
                    .form-group {
                        margin-bottom: 20px;
                    }
                    label {
                        display: block;
                        color: #555;
                        font-size: 14px;
                        font-weight: 500;
                        margin-bottom: 8px;
                    }
                    .form-control {
                        width: 100%;
                        padding: 16px;
                        font-size: 24px;
                        text-align: center;
                        letter-spacing: 0.5em;
                        border: 1.5px solid #e0e0e0;
                        border-radius: 8px;
                        transition: all 0.2s;
                    }
                    .form-control:focus {
                        outline: none;
                        border-color: #667eea;
                        box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
                    }
                    .primary-button {
                        width: 100%;
                        padding: 14px;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        color: white;
                        border: none;
                        border-radius: 8px;
                        font-size: 16px;
                        font-weight: 600;
                        cursor: pointer;
                        transition: transform 0.2s, box-shadow 0.2s;
                        margin-bottom: 12px;
                    }
                    .primary-button:hover:not(:disabled) {
                        transform: translateY(-2px);
                        box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
                    }
                    .primary-button:active:not(:disabled) {
                        transform: translateY(0);
                    }
                    .primary-button:disabled {
                        opacity: 0.6;
                        cursor: not-allowed;
                    }
                    .secondary-button {
                        width: 100%;
                        padding: 14px;
                        background: #6c757d;
                        color: white;
                        border: none;
                        border-radius: 8px;
                        font-size: 16px;
                        font-weight: 600;
                        cursor: pointer;
                        transition: background 0.2s;
                    }
                    .secondary-button:hover:not(:disabled) {
                        background: #5a6268;
                    }
                    .secondary-button:disabled {
                        opacity: 0.6;
                        cursor: not-allowed;
                    }
                    .error-message {
                        display: none;
                        background: #f8d7da;
                        color: #721c24;
                        padding: 12px 16px;
                        border-radius: 8px;
                        margin-bottom: 16px;
                        font-size: 14px;
                        text-align: center;
                        line-height: 1.5;
                    }
                </style>
            </head>
            <body>
                <div class="container"
                     data-msg-max-attempts="{{i18nOttVerifyMaxAttempts}}"
                     data-msg-remaining="{{i18nOttVerifyRemaining}}"
                     data-msg-verifying="{{i18nOttVerifyVerifying}}"
                     data-msg-verify="{{i18nOttVerifyButton}}"
                     data-msg-ended="{{i18nOttVerifyEnded}}"
                     data-msg-busy="{{i18nOttVerifyBusy}}"
                     data-msg-resend-wait="{{i18nOttResendWait}}"
                     data-resend-seconds="{{resendSeconds}}"
                     data-sign-in-url="{{signInPageUrl}}">
                    <h1>{{i18nOttVerifyTitle}}</h1>
                    <p class="description">{{i18nOttVerifyDescription}}</p>
                    {{devNotice}}

                    <div class="user-info">
                        <div class="label">{{i18nOttVerifyAccountLabel}}</div>
                        <div class="username">{{username}}</div>
                    </div>

                    <div id="error-message" class="error-message"></div>

                    <form id="ott-verify-form" method="post" action="{{ottVerifyUrl}}">
                        <div class="form-group">
                            <label for="token">{{i18nOttVerifyCodeLabel}}</label>
                            <input type="text" id="token" name="token"
                                   class="form-control"
                                   inputmode="numeric"
                                   autocomplete="one-time-code"
                                   required
                                   autofocus>
                        </div>

                        {{hiddenInputs}}

                        <button type="submit" class="primary-button">
                            {{i18nOttVerifyButton}}
                        </button>
                    </form>

                    <form id="resend-form" method="post" action="{{ottResendUrl}}">
                        {{resendHiddenInputs}}
                        <button type="submit" class="secondary-button">
                            {{i18nOttResendButton}}
                        </button>
                    </form>
                    <div id="resend-notice" class="description" style="display:none; margin-top: 12px;"></div>
            
                    <!-- Progressive Enhancement: JavaScript SDK support -->
                    <script src="{{contextPath}}/js/contexa-mfa-sdk.js"></script>
                    <script>
                        if (typeof ContexaMFA !== 'undefined') {
                            var currentAttempts = parseInt('{{attemptsMade}}', 10) || 0;
                            var maxAttempts = parseInt('{{maxAttempts}}', 10) || 5;

                            const containerEl = document.querySelector('.container');
                            const msgMaxAttempts = containerEl.dataset.msgMaxAttempts;
                            const msgRemaining = containerEl.dataset.msgRemaining;
                            const msgVerifying = containerEl.dataset.msgVerifying;
                            const msgVerify = containerEl.dataset.msgVerify;
                            const msgEnded = containerEl.dataset.msgEnded;
                            const msgBusy = containerEl.dataset.msgBusy;
                            const signInUrl = containerEl.dataset.signInUrl;

                            const verifyForm = document.getElementById('ott-verify-form');
                            const resendForm = document.getElementById('resend-form');
                            const verifyButton = verifyForm.querySelector('button[type="submit"]');
                            const resendButton = resendForm.querySelector('button[type="submit"]');
                            const codeInput = document.getElementById('token');
                            const errorMsgEl = document.getElementById('error-message');

                            let resendLocked = false;

                            function disableVerificationForm() {
                                resendLocked = true;
                                codeInput.disabled = true;
                                verifyButton.disabled = true;
                                verifyButton.textContent = msgVerify;
                                resendButton.disabled = true;
                                errorMsgEl.textContent = msgMaxAttempts;
                                errorMsgEl.style.display = 'block';
                            }

                            // A code goes to one address once in the resend interval; asked again sooner, nothing is
                            // mailed. The button waits for the interval and says so, instead of seeming to work.
                            const REQUESTED_AT = 'contexa.ott.requestedAt';
                            const resendSeconds = parseInt(containerEl.dataset.resendSeconds || '0', 10);
                            const resendNotice = document.getElementById('resend-notice');
                            function waitForResend() {
                                let requestedAt = 0;
                                try { requestedAt = parseInt(sessionStorage.getItem(REQUESTED_AT) || '0', 10); } catch (e) { /* the wait is not shown */ }
                                const left = Math.ceil((requestedAt + resendSeconds * 1000 - Date.now()) / 1000);
                                if (resendSeconds > 0 && requestedAt > 0 && left > 0) {
                                    resendButton.disabled = true;
                                    resendNotice.textContent = containerEl.dataset.msgResendWait
                                            .replace('{0}', String(resendSeconds)).replace('{1}', String(left));
                                    resendNotice.style.display = 'block';
                                    setTimeout(waitForResend, 1000);
                                } else {
                                    resendButton.disabled = resendLocked;
                                    resendNotice.style.display = 'none';
                                }
                            }
                            resendForm.addEventListener('submit', () => {
                                try { sessionStorage.setItem(REQUESTED_AT, String(Date.now())); } catch (e) { /* the wait is not shown */ }
                            });
                            waitForResend();

                            if (currentAttempts > 0) {
                                var remaining = maxAttempts - currentAttempts;
                                if (remaining <= 0) {
                                    disableVerificationForm();
                                } else {
                                    errorMsgEl.textContent = remaining + msgRemaining + maxAttempts + '.';
                                    errorMsgEl.style.display = 'block';
                                }
                            }

                            const mfa = new ContexaMFA.Client({ autoRedirect: false, tokenPersistence: '{{tokenPersistence}}' });
                            mfa.init().catch(console.error);

                            verifyForm.addEventListener('submit', async (e) => {
                                e.preventDefault();

                                const code = codeInput.value;
                                verifyButton.disabled = true;
                                verifyButton.textContent = msgVerifying;

                                try {
                                    const result = await mfa.verifyOtt(code);

                                    if (result.status === 'MFA_COMPLETED' && result.redirectUrl) {
                                        window.location.href = result.redirectUrl;
                                    } else if (result.status === 'MFA_CONTINUE' && result.nextStepUrl) {
                                        window.location.href = result.nextStepUrl;
                                    } else if (result.nextStepUrl) {
                                        window.location.href = result.nextStepUrl;
                                    } else if (result.redirectUrl) {
                                        window.location.href = result.redirectUrl;
                                    }
                                } catch (error) {
                                    const answer = error.response || {};
                                    const reason = answer.error || answer.errorCode;

                                    if (answer.blockMfaFailed) {
                                        window.location.href = answer.redirectUrl || '{{contextPath}}/contexa/zero-trust/blocked';
                                        return;
                                    }
                                    if (reason === 'MFA_RETRY_LIMIT_EXCEEDED') {
                                        disableVerificationForm();
                                        return;
                                    }
                                    if (reason === 'MFA_BUSY_RETRY' || error.status === 429) {
                                        errorMsgEl.textContent = msgBusy;
                                        errorMsgEl.style.display = 'block';
                                        verifyButton.disabled = false;
                                        verifyButton.textContent = msgVerify;
                                        return;
                                    }
                                    // Only a wrong code is an attempt. Anything else (the time ran out, the sign-in
                                    // ended or belongs elsewhere) says so and goes on where the server says.
                                    if (reason !== 'MFA_FACTOR_VERIFICATION_FAILED' && !(error.status === 401 && !reason)) {
                                        errorMsgEl.textContent = answer.message || msgEnded;
                                        errorMsgEl.style.display = 'block';
                                        codeInput.disabled = true;
                                        verifyButton.disabled = true;
                                        resendButton.disabled = true;
                                        setTimeout(() => {
                                            window.location.href = answer.redirectUrl || signInUrl;
                                        }, 1500);
                                        return;
                                    }

                                    if (answer.attemptsMade != null) {
                                        currentAttempts = answer.attemptsMade;
                                    } else {
                                        currentAttempts++;
                                    }
                                    var remaining = maxAttempts - currentAttempts;
                                    if (remaining <= 0) {
                                        disableVerificationForm();
                                    } else {
                                        errorMsgEl.textContent = remaining + msgRemaining + maxAttempts + '.';
                                        errorMsgEl.style.display = 'block';
                                        verifyButton.disabled = false;
                                        verifyButton.textContent = msgVerify;
                                        codeInput.value = '';
                                        codeInput.focus();
                                    }
                                }
                            });

                        }
                    </script>

                    {{selectFactorLink}}
                </div>
            </body>
            </html>
            """;

    private static final String PASSKEY_CHALLENGE_TEMPLATE = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta name="_csrf" content="{{csrfToken}}">
                <meta name="_csrf_header" content="{{csrfHeaderName}}">
                <meta name="_csrf_parameter" content="{{csrfParameterName}}">
                <title>{{i18nPasskeyPageTitle}}</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        padding: 20px;
                    }
                    .container {
                        background: white;
                        border-radius: 12px;
                        box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                        padding: 40px;
                        max-width: 480px;
                        width: 100%;
                        text-align: center;
                    }
                    h1 {
                        color: #333;
                        font-size: 24px;
                        margin-bottom: 8px;
                    }
                    .description {
                        color: #666;
                        font-size: 14px;
                        margin-bottom: 24px;
                    }
                    .user-info {
                        background: #f6f8fa;
                        padding: 12px 16px;
                        border-radius: 8px;
                        margin-bottom: 24px;
                    }
                    .user-info .label {
                        font-size: 12px;
                        color: #666;
                        margin-bottom: 4px;
                    }
                    .user-info .username {
                        font-size: 16px;
                        font-weight: 600;
                        color: #333;
                    }
                    .icon {
                        font-size: 64px;
                        margin-bottom: 24px;
                    }
                    .primary-button {
                        width: 100%;
                        padding: 14px;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        color: white;
                        border: none;
                        border-radius: 8px;
                        font-size: 16px;
                        font-weight: 600;
                        cursor: pointer;
                        transition: transform 0.2s, box-shadow 0.2s;
                    }
                    .primary-button:hover:not(:disabled) {
                        transform: translateY(-2px);
                        box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
                    }
                    .primary-button:active:not(:disabled) {
                        transform: translateY(0);
                    }
                    .primary-button:disabled {
                        opacity: 0.6;
                        cursor: not-allowed;
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="icon">
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#667eea" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                            <path d="M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z"/><circle cx="16.5" cy="7.5" r=".5" fill="#667eea"/>
                        </svg>
                    </div>
                    <h1>{{i18nPasskeyTitle}}</h1>
                    <p class="description">{{i18nPasskeyDescription}}</p>

                    <div class="user-info">
                        <div class="label">{{i18nPasskeyAccountLabel}}</div>
                        <div class="username">{{username}}</div>
                    </div>

                    <button id="auth-button" class="primary-button">
                        {{i18nPasskeyStartButton}}
                    </button>

                    {{passkeyRegistrationSection}}

                    <!-- i18n data for JavaScript -->
                    <div id="i18n-passkey" style="display:none"
                         data-initializing="{{i18nPasskeyJsInitializing}}"
                         data-authenticate="{{i18nPasskeyJsAuthenticate}}"
                         data-authenticating="{{i18nPasskeyJsAuthenticating}}"></div>

                    {{selectFactorLink}}

                    <!-- Contexa MFA SDK (MFA flow management wrapper) -->
                    <script src="{{contextPath}}/js/contexa-mfa-sdk.js"></script>
                    <script>
                        if (typeof ContexaMFA !== 'undefined') {
                            const authButton = document.getElementById('auth-button');
                            const i18nEl = document.getElementById('i18n-passkey');
                            const msgInitializing = i18nEl.dataset.initializing;
                            const msgAuthenticate = i18nEl.dataset.authenticate;
                            const msgAuthenticating = i18nEl.dataset.authenticating;
                            const mfa = new ContexaMFA.Client({ autoRedirect: false, tokenPersistence: '{{tokenPersistence}}' });

                            authButton.disabled = true;
                            authButton.textContent = msgInitializing;

                            (async () => {
                                try {
                                    await mfa.init();

                                    authButton.disabled = false;
                                    authButton.textContent = msgAuthenticate;
                                    console.log('Passkey challenge ready (auto-initiated by backend)');
                                } catch (error) {
                                    console.error('Failed to initialize SDK:', error);
                                    authButton.disabled = false;
                                    authButton.textContent = msgAuthenticate;
                                }
                            })();

                            authButton.addEventListener('click', async () => {
                                authButton.disabled = true;
                                authButton.textContent = msgAuthenticating;

                                try {
                                    const result = await mfa.verifyPasskey();

                                    if (result.status === 'MFA_COMPLETED' && result.redirectUrl) {
                                        window.location.href = result.redirectUrl;
                                    } else if (result.status === 'MFA_CONTINUE' && result.nextStepUrl) {
                                        window.location.href = result.nextStepUrl;
                                    } else if (result.redirectUrl) {
                                        window.location.href = result.redirectUrl;
                                    } else if (result.nextStepUrl) {
                                        window.location.href = result.nextStepUrl;
                                    }
                                } catch (error) {
                                    console.error('Passkey authentication failed:', error);
                                    // The browser's own sentence is no message for the person and does not belong in the address.
                                    window.location.href = '{{contextPath}}{{failureUrl}}?error=passkey_failed';
                                }
                            });

                            const registrationForm = document.getElementById('passkey-registration-form');
                            if (registrationForm) {
                                registrationForm.addEventListener('submit', async (e) => {
                                    e.preventDefault();
                                    const registrationButton = registrationForm.querySelector('button[type="submit"]');
                                    const originalText = registrationButton.textContent;
                                    registrationButton.disabled = true;
                                    registrationButton.textContent = registrationForm.dataset.processing;
                                    try {
                                        const result = await mfa.selectFactor(registrationForm.dataset.factorType,
                                                { registerPasskeyAfterMfa: true });
                                        if (result.nextStepUrl) { window.location.href = result.nextStepUrl; }
                                        else if (result.redirectUrl) { window.location.href = result.redirectUrl; }
                                    } catch (error) {
                                        console.error('Factor selection failed:', error);
                                        alert(registrationForm.dataset.error + (error.message || 'Unknown error'));
                                        registrationButton.disabled = false;
                                        registrationButton.textContent = originalText;
                                    }
                                });
                            }
                        }
                    </script>
                </div>
            </body>
            </html>
            """;

    private static final String PASSKEY_REGISTRATION_LINK_TEMPLATE = """
            <!-- Passkey registration link -->
                    <div style="text-align: center; margin-top: 24px; padding-top: 24px; border-top: 1px solid #e0e0e0;">
                        <p style="color: #666; font-size: 14px; margin-bottom: 8px;">
                            {{i18nPasskeyNoPasskey}}
                        </p>
                        <a href="{{passkeyRegistrationUrl}}"
                           style="color: #667eea; text-decoration: none; font-weight: 600; font-size: 14px;">
                            {{i18nPasskeyRegisterLink}}
                        </a>
                    </div>
            """;

    private static final String PASSKEY_REGISTRATION_VIA_OTT_TEMPLATE = """
            <!-- Passkey registration after identity verification with the email OTT factor -->
                    <div id="passkey-registration-notice" style="margin-top: 24px; padding: 16px; background: #f6f8fa; border: 1px solid #e0e0e0; border-radius: 8px; text-align: left;">
                        <p style="color: #555; font-size: 14px; line-height: 1.6; margin-bottom: 12px;">
                            {{i18nPasskeyRegistrationNotice}}
                        </p>
                        <form id="passkey-registration-form" method="post" action="{{selectFactorUrl}}"
                              data-factor-type="{{factorType}}"
                              data-processing="{{i18nProcessing}}"
                              data-error="{{i18nError}}">
                            {{hiddenInputs}}
                            <input type="hidden" name="factorType" value="{{factorType}}">
                            <input type="hidden" name="{{intentParameter}}" value="true">
                            <button type="submit"
                                    style="width: 100%; padding: 12px; background: white; color: #667eea; border: 1.5px solid #667eea; border-radius: 8px; font-size: 14px; font-weight: 600; cursor: pointer;">
                                {{i18nPasskeyRegistrationButton}}
                            </button>
                        </form>
                    </div>
            """;

    private static final String PASSKEY_REGISTRATION_UNAVAILABLE_TEMPLATE = """
            <!-- Passkey registration is not available before the MFA flow completes -->
                    <div id="passkey-registration-notice" style="margin-top: 24px; padding: 16px; background: #f6f8fa; border: 1px solid #e0e0e0; border-radius: 8px; text-align: left;">
                        <p style="color: #555; font-size: 14px; line-height: 1.6;">
                            {{i18nPasskeyRegistrationUnavailable}}
                        </p>
                    </div>
            """;

    private static final String SELECT_FACTOR_TEMPLATE = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <meta name="_csrf" content="{{csrfToken}}">
                <meta name="_csrf_header" content="{{csrfHeaderName}}">
                <meta name="_csrf_parameter" content="{{csrfParameterName}}">
                <title>{{i18nSelectPageTitle}}</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        padding: 20px;
                    }
                    .container {
                        background: white;
                        border-radius: 12px;
                        box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                        padding: 40px;
                        max-width: 520px;
                        width: 100%;
                        text-align: center;
                    }
                    .icon { font-size: 64px; margin-bottom: 16px; }
                    h1 {
                        color: #333;
                        font-size: 24px;
                        margin-bottom: 8px;
                    }
                    .description {
                        color: #666;
                        font-size: 14px;
                        margin-bottom: 24px;
                    }
                    .user-info {
                        background: #f6f8fa;
                        padding: 12px 16px;
                        border-radius: 8px;
                        margin-bottom: 28px;
                    }
                    .user-info .label {
                        font-size: 12px;
                        color: #666;
                        margin-bottom: 4px;
                    }
                    .user-info .username {
                        font-size: 16px;
                        font-weight: 600;
                        color: #333;
                    }
                    .factor-list { list-style: none; }
                    .factor-item { margin-bottom: 14px; }
                    .factor-form button {
                        width: 100%;
                        display: flex;
                        align-items: center;
                        gap: 16px;
                        padding: 18px 20px;
                        background: white;
                        border: 1.5px solid #e0e0e0;
                        border-radius: 12px;
                        font-size: 15px;
                        cursor: pointer;
                        transition: all 0.25s ease;
                        text-align: left;
                    }
                    .factor-form button:hover:not(:disabled) {
                        border-color: #667eea;
                        background: linear-gradient(135deg, #f8f9ff 0%, #f0f2ff 100%);
                        box-shadow: 0 4px 16px rgba(102, 126, 234, 0.15);
                        transform: translateY(-2px);
                    }
                    .factor-form button:active:not(:disabled) {
                        transform: translateY(0);
                    }
                    .factor-form button:disabled {
                        opacity: 0.6;
                        cursor: not-allowed;
                    }
                    .factor-icon {
                        width: 44px;
                        height: 44px;
                        border-radius: 10px;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        flex-shrink: 0;
                    }
                    .factor-icon svg {
                        width: 24px;
                        height: 24px;
                    }
                    .factor-icon.passkey {
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        color: white;
                    }
                    .factor-icon.ott {
                        background: linear-gradient(135deg, #10b981 0%, #059669 100%);
                        color: white;
                    }
                    .factor-icon.default {
                        background: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
                        color: white;
                    }
                    .factor-text { flex: 1; }
                    .factor-name {
                        font-weight: 600;
                        color: #333;
                        margin-bottom: 2px;
                    }
                    .factor-desc {
                        font-size: 12px;
                        color: #888;
                        font-weight: 400;
                    }
                    .factor-arrow {
                        color: #ccc;
                        flex-shrink: 0;
                        transition: color 0.2s;
                    }
                    .factor-form button:hover:not(:disabled) .factor-arrow {
                        color: #667eea;
                    }
                    .message {
                        padding: 12px;
                        margin-bottom: 16px;
                        border-radius: 8px;
                    }
                    .message.error {
                        background: #f8d7da;
                        color: #721c24;
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="icon">
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#667eea" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/>
                        </svg>
                    </div>
                    <h1>{{i18nSelectTitle}}</h1>
                    <p class="description">{{i18nSelectDescription}}</p>

                    <div class="user-info">
                        <div class="label">{{i18nSelectAccountLabel}}</div>
                        <div class="username">{{username}}</div>
                    </div>

                    {{factorButtons}}

                    <!-- i18n data for JavaScript -->
                    <div id="i18n-select" style="display:none"
                         data-processing="{{i18nSelectJsProcessing}}"
                         data-error="{{i18nSelectJsError}}"></div>

                    <!-- Progressive Enhancement: JavaScript SDK support -->
                    <script src="{{contextPath}}/js/contexa-mfa-sdk.js"></script>
                    <script>
                        if (typeof ContexaMFA !== 'undefined') {
                            const i18nEl = document.getElementById('i18n-select');
                            const msgProcessing = i18nEl.dataset.processing;
                            const msgError = i18nEl.dataset.error;
                            const forms = document.querySelectorAll('.factor-form');
                            const mfa = new ContexaMFA.Client({ autoRedirect: false, tokenPersistence: '{{tokenPersistence}}' });
                            mfa.init().catch(console.error);
                            forms.forEach(form => {
                                form.addEventListener('submit', async (e) => {
                                    e.preventDefault();
                                    const factorType = form.dataset.factorType;
                                    const button = form.querySelector('button[type="submit"]');
                                    const nameEl = button.querySelector('.factor-name');
                                    const originalText = nameEl ? nameEl.textContent : button.textContent;
                                    button.disabled = true;
                                    if (nameEl) { nameEl.textContent = msgProcessing; } else { button.textContent = msgProcessing; }
                                    try {
                                        const result = await mfa.selectFactor(factorType);
                                        if (result.nextStepUrl) { window.location.href = result.nextStepUrl; }
                                        else if (result.redirectUrl) { window.location.href = result.redirectUrl; }
                                    } catch (error) {
                                        console.error('Factor selection failed:', error);
                                        alert(msgError + (error.message || 'Unknown error'));
                                        button.disabled = false;
                                        if (nameEl) { nameEl.textContent = originalText; } else { button.textContent = originalText; }
                                    }
                                });
                            });
                        }
                    </script>
                </div>
            </body>
            </html>
            """;

    private static final String FACTOR_BUTTON_TEMPLATE = """
            <li class="factor-item">
                <form class="factor-form" method="post" action="{{selectFactorUrl}}" data-factor-type="{{factorType}}">
                    {{hiddenInputs}}
                    <input type="hidden" name="factorType" value="{{factorType}}">
                    <button type="submit">
                        <div class="factor-icon {{factorIconClass}}">{{factorIconSvg}}</div>
                        <div class="factor-text">
                            <div class="factor-name">{{factorDisplayName}}</div>
                            <div class="factor-desc">{{factorDescription}}</div>
                        </div>
                        <svg class="factor-arrow" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>
                    </button>
                </form>
            </li>
            """;

    private static final String FAILURE_PAGE_TEMPLATE = """
            <!DOCTYPE html>
            <html lang="en">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>{{i18nFailurePageTitle}}</title>
                <style>
                    * { margin: 0; padding: 0; box-sizing: border-box; }
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        padding: 20px;
                    }
                    .container {
                        background: white;
                        border-radius: 12px;
                        box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                        padding: 40px;
                        max-width: 480px;
                        width: 100%;
                        text-align: center;
                    }
                    .icon {
                        font-size: 64px;
                        margin-bottom: 16px;
                    }
                    h1 {
                        color: #dc3545;
                        font-size: 24px;
                        margin-bottom: 16px;
                    }
                    .error-message {
                        color: #666;
                        font-size: 16px;
                        margin-bottom: 32px;
                        line-height: 1.5;
                    }
                    .primary-button {
                        width: 100%;
                        padding: 14px;
                        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                        color: white;
                        border: none;
                        border-radius: 8px;
                        font-size: 16px;
                        font-weight: 600;
                        cursor: pointer;
                        transition: transform 0.2s, box-shadow 0.2s;
                    }
                    .primary-button:hover:not(:disabled) {
                        transform: translateY(-2px);
                        box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4);
                    }
                    .primary-button:active:not(:disabled) {
                        transform: translateY(0);
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="icon">
                        <svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="#e53e3e" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                            <circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6"/><path d="M9 9l6 6"/>
                        </svg>
                    </div>
                    <h1>{{i18nFailureTitle}}</h1>
                    <p class="error-message">{{errorMessage}}</p>

                    <form method="get" action="{{retryUrl}}">
                        <button type="submit" class="primary-button">
                            {{i18nFailureRetry}}
                        </button>
                    </form>
                </div>
            </body>
            </html>
            """;

    public DefaultMfaPageGeneratingFilter(
            AuthenticationFlowConfig mfaFlowConfig,
            MfaStateMachineIntegrator stateMachineIntegrator,
            AuthUrlProvider authUrlProvider,
            MfaSettings mfaSettings,
            String tokenPersistence,
            boolean mailConfigured) {
        this(mfaFlowConfig, stateMachineIntegrator, authUrlProvider, mfaSettings, tokenPersistence, mailConfigured, true);
    }

    public DefaultMfaPageGeneratingFilter(
            AuthenticationFlowConfig mfaFlowConfig,
            MfaStateMachineIntegrator stateMachineIntegrator,
            AuthUrlProvider authUrlProvider,
            MfaSettings mfaSettings,
            String tokenPersistence,
            boolean mailConfigured,
            boolean failOnEmailError) {
        Assert.notNull(mfaFlowConfig, "AuthenticationFlowConfig cannot be null");
        Assert.isTrue(MfaFlowTypeUtils.isMfaFlow(mfaFlowConfig.getTypeName()),
                "This filter only works with MFA flow config. Provided flow type: " + mfaFlowConfig.getTypeName());
        Assert.notNull(stateMachineIntegrator, "MfaStateMachineIntegrator cannot be null");
        Assert.notNull(authUrlProvider, "AuthUrlProvider cannot be null");
        Assert.notNull(mfaSettings, "MfaSettings cannot be null");

        this.mfaFlowConfig = mfaFlowConfig;
        this.stateMachineIntegrator = stateMachineIntegrator;
        this.authUrlProvider = authUrlProvider;
        this.mfaSettings = mfaSettings;
        this.tokenPersistence = tokenPersistence != null ? tokenPersistence : "sessionStorage";
        this.mailConfigured = mailConfigured;
        this.failOnEmailError = failOnEmailError;
    }

    public void setAuthUrlProvider(AuthUrlProvider authUrlProvider) {
        Assert.notNull(authUrlProvider, "AuthUrlProvider cannot be null");
        this.authUrlProvider = authUrlProvider;
    }

    private boolean isPrimaryAuthPage(String requestUri) {
        String primaryLoginPage = extractPrimaryLoginPage();
        return requestUri.equals(primaryLoginPage);
    }

    private void handlePrimaryAuthPage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        PrimaryAuthenticationOptions primaryOpts = mfaFlowConfig.getPrimaryAuthenticationOptions();
        if (primaryOpts == null) {
            log.warn("Primary authentication options not configured for MFA flow. Skipping primary auth page generation.");
            return;
        }

        if (primaryOpts.isFormLogin()) {
            FormOptions formOpts = primaryOpts.getFormOptions();

            if (isCustomLoginPage(formOpts.getLoginPage())) {
                return;
            }

            generatePrimaryFormLoginPage(request, response, formOpts);

        } else if (primaryOpts.isRestLogin()) {

            RestOptions restOpts = primaryOpts.getRestOptions();
            String loginPage = primaryOpts.getLoginPage();

            if (isCustomLoginPage(loginPage)) {
                return;
            }

            generatePrimaryRestLoginPage(request, response, restOpts);
        }
    }

    private String extractPrimaryLoginPage() {
        return authUrlProvider.getPrimaryLoginPage();
    }

    private boolean isCustomLoginPage(String loginPage) {
        PrimaryAuthenticationOptions primaryOpts = mfaFlowConfig.getPrimaryAuthenticationOptions();
        if (primaryOpts != null && primaryOpts.isFormLogin()) {
            FormOptions formOpts = primaryOpts.getFormOptions();
            if (formOpts != null) {
                return formOpts.hasExplicitCustomLoginPage();
            }
        }
        if (primaryOpts != null && primaryOpts.isRestLogin()) {
            // restLogin has no option that names a page of the application: Contexa's page is always the one.
            // Compared with the prefixed default, the unprefixed address read as such a page and no page was made.
            return false;
        }
        String defaultLoginPage = authUrlProvider.getDefaultPrimaryLoginPage();
        return StringUtils.hasText(loginPage) && !loginPage.equals(defaultLoginPage);
    }

    private boolean hasCustomPrimaryLoginPage() {
        PrimaryAuthenticationOptions primaryOpts = mfaFlowConfig.getPrimaryAuthenticationOptions();
        if (primaryOpts == null) {
            return false;
        }

        if (primaryOpts.isFormLogin()) {
            FormOptions formOpts = primaryOpts.getFormOptions();
            return formOpts != null && isCustomLoginPage(formOpts.getLoginPage());
        }

        if (primaryOpts.isRestLogin()) {
            return isCustomLoginPage(primaryOpts.getLoginPage());
        }

        return false;
    }

    private boolean hasCustomSelectFactorPage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomSelectFactorPage();
    }

    private boolean hasCustomOttRequestPage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomOttRequestPage();
    }

    private boolean hasCustomOttVerifyPage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomOttVerifyPage();
    }

    private boolean hasCustomPasskeyPage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomPasskeyPage();
    }

    private boolean hasCustomConfigurePage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomConfigurePage();
    }

    private boolean hasCustomFailurePage() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        return pageConfig != null && pageConfig.hasCustomFailurePage();
    }

    private boolean isSelectFactorPage(String requestUri) {
        String selectFactorUrl = extractSelectFactorUrl();
        return requestUri.equals(selectFactorUrl);
    }

    private void handleSelectFactorPage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();

        if (pageConfig != null && pageConfig.hasCustomSelectFactorPage()) {
            return;
        }

        generateSelectFactorPage(request, response);
    }

    private String extractSelectFactorUrl() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getSelectFactorPageUrl())) {
            return pageConfig.getSelectFactorPageUrl();
        }
        return authUrlProvider.getMfaSelectFactor();
    }

    private boolean isOttRequestPage(String requestUri) {
        String ottRequestUrl = extractOttRequestUrl();
        return requestUri.equals(ottRequestUrl);
    }

    private void handleOttRequestPage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();

        if (pageConfig != null && pageConfig.hasCustomOttRequestPage()) {
            return;
        }

        generateOttRequestCodePage(request, response);
    }

    private boolean isOttChallengePage(String requestUri) {
        String ottChallengeUrl = extractOttChallengeUrl();
        return requestUri.equals(ottChallengeUrl);
    }

    private void handleOttChallengePage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();

        if (pageConfig != null && pageConfig.hasCustomOttVerifyPage()) {
            return;
        }

        generateOttVerifyPage(request, response);
    }

    private String extractOttRequestUrl() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getOttRequestPageUrl())) {
            return pageConfig.getOttRequestPageUrl();
        }
        return authUrlProvider.getOttRequestCodeUi();
    }

    private String extractOttChallengeUrl() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getOttVerifyPageUrl())) {
            return pageConfig.getOttVerifyPageUrl();
        }
        return authUrlProvider.getOttChallengeUi();
    }

    private String extractOttCodeGenerationUrl() {
        return authUrlProvider.getOttCodeGeneration();
    }

    private String extractOttLoginProcessingUrl() {
        return authUrlProvider.getOttLoginProcessing();
    }

    private boolean isPasskeyChallengePage(String requestUri) {
        String passkeyUrl = extractPasskeyChallengeUrl();
        return requestUri.equals(passkeyUrl);
    }

    private void handlePasskeyChallengePage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();

        if (pageConfig != null && pageConfig.hasCustomPasskeyPage()) {
            return;
        }

        generatePasskeyChallengePage(request, response);
    }

    private String extractPasskeyChallengeUrl() {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getPasskeyChallengePageUrl())) {
            return pageConfig.getPasskeyChallengePageUrl();
        }
        return authUrlProvider.getPasskeyChallengeUi();
    }

    private boolean isConfigurePage(String requestUri) {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getConfigurePageUrl())) {
            return requestUri.equals(pageConfig.getConfigurePageUrl());
        }
        return false;
    }

    private void handleConfigurePage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        log.warn("MFA Configure page is no longer supported. User factor registration has been removed.");
        response.sendError(HttpServletResponse.SC_NOT_FOUND, "MFA Configure page is not available");
    }

    private boolean isFailurePage(String requestUri) {
        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();
        if (pageConfig != null && StringUtils.hasText(pageConfig.getFailurePageUrl())) {
            return requestUri.equals(pageConfig.getFailurePageUrl());
        }
        return requestUri.equals(authUrlProvider.getMfaFailure());
    }

    private void handleFailurePage(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {

        MfaPageConfig pageConfig = mfaFlowConfig.getMfaPageConfig();

        if (pageConfig != null && pageConfig.hasCustomFailurePage()) {
            return;
        }

        generateFailurePage(request, response);
    }

    private String normalizeUri(HttpServletRequest request) {
        String requestUri = request.getRequestURI();
        String contextPath = request.getContextPath();

        if (StringUtils.hasText(contextPath)) {
            requestUri = requestUri.substring(contextPath.length());
        }

        return requestUri;
    }

    private void generateSelectFactorPage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");

        FactorContext ctx = stateMachineIntegrator.loadFactorContextFromRequest(request);

        String contextPath = request.getContextPath();

        String username = getUsername(request);
        if (username == null) {
            log.warn("Select Factor Page: Unauthenticated user access attempt");
            username = "(Unknown)";
        }

        List<AuthType> availableFactors = ctx != null && ctx.getRemainingFactors() != null
                ? new ArrayList<>(ctx.getRemainingFactors()) : new ArrayList<>();

        if (availableFactors.isEmpty() && mfaFlowConfig.getRegisteredFactorOptions() != null) {
            availableFactors = new ArrayList<>(mfaFlowConfig.getRegisteredFactorOptions().keySet());
        }

        if (availableFactors.isEmpty()) {
            log.error("Select Factor Page: No available factors. Session: {}",
                    ctx != null ? ctx.getMfaSessionId() : "unknown");
        }

        String selectFactorUrl = extractSelectFactorUrl();
        String fullSelectFactorUrl = contextPath + selectFactorUrl;

        StringBuilder factorButtonsHtml = new StringBuilder("<ul class=\"factor-list\">\n");

        for (AuthType factorType : availableFactors) {
            String hiddenInputs = resolveHiddenInputs(request);
            String factorDisplayName = getFactorDisplayName(request, factorType);
            String factorDescription = getFactorDescription(request, factorType);
            String factorIconClass = getFactorIconClass(factorType);
            String factorIconSvg = getFactorIconSvg(factorType);

            String buttonHtml = MfaHtmlTemplates.fromTemplate(FACTOR_BUTTON_TEMPLATE)
                    .withValue("selectFactorUrl", fullSelectFactorUrl)
                    .withValue("factorType", factorType.name())
                    .withValue("factorDisplayName", factorDisplayName)
                    .withValue("factorDescription", factorDescription)
                    .withValue("factorIconClass", factorIconClass)
                    .withRawHtml("factorIconSvg", factorIconSvg)
                    .withRawHtml("hiddenInputs", hiddenInputs)
                    .render();

            factorButtonsHtml.append(buttonHtml);
        }

        factorButtonsHtml.append("</ul>");

        String html = MfaHtmlTemplates.fromTemplate(SELECT_FACTOR_TEMPLATE)
                .withValue("contextPath", contextPath)
                .withValue("username", username)
                .withValue("csrfToken", getCsrfToken(request))
                .withValue("csrfHeaderName", getCsrfHeaderName(request))
                .withValue("csrfParameterName", getCsrfParameterName(request))
                .withValue("tokenPersistence", tokenPersistence)
                .withValue("i18nSelectPageTitle", msg(request, "mfa.select.page.title", "MFA - Select Authentication Method"))
                .withValue("i18nSelectTitle", msg(request, "mfa.select.title", "Select Authentication Method"))
                .withValue("i18nSelectDescription", msg(request, "mfa.select.description", "Choose a second-factor to verify your identity."))
                .withValue("i18nSelectAccountLabel", msg(request, "mfa.select.account.label", "Account being authenticated"))
                .withValue("i18nSelectJsProcessing", msg(request, "mfa.select.js.processing", "Processing..."))
                .withValue("i18nSelectJsError", msg(request, "mfa.select.js.error", "Authentication method selection failed: "))
                .withRawHtml("factorButtons", factorButtonsHtml.toString())
                .render();

        PrintWriter writer = response.getWriter();
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generatePrimaryFormLoginPage(HttpServletRequest request, HttpServletResponse response, FormOptions formOpts)
            throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        PrintWriter writer = response.getWriter();

        String loginProcessingUrl = formOpts.getLoginProcessingUrl();

        String errorMessage = request.getParameter("error");
        String logoutMessage = request.getParameter("logout");
        // The console sends a person here after a password change, the old sign-in ended.
        boolean passwordChanged = request.getParameter("passwordChanged") != null;

        String csrfToken = getCsrfToken(request);
        String csrfHeaderName = getCsrfHeaderName(request);
        String csrfParameterName = getCsrfParameterName(request);

        String pageTitle = msg(request, "mfa.login.page.title", "Login - MFA Authentication");
        String loginTitle = msg(request, "mfa.login.title", "Login");
        String loginDesc = msg(request, "mfa.login.description", "Enter your credentials to continue.");
        String usernamePh = msg(request, "mfa.login.username.placeholder", "Username or Email");
        String passwordPh = msg(request, "mfa.login.password.placeholder", "Password");
        String submitText = msg(request, "mfa.login.submit", "Login");
        String authenticatingText = msg(request, "mfa.login.authenticating", "Authenticating...");
        String footerText = msg(request, "mfa.login.footer", "Multi-factor authentication (MFA) will proceed after login.");
        String errorInputText = msg(request, "mfa.login.error.input", "Please enter username and password.");
        String errorFailedText = msg(request, "mfa.login.error.failed", "Login failed: Please check your username or password.");
        String errorMfaText = msg(request, "mfa.login.error.mfa", "An error occurred during MFA processing. Please sign in again.");
        String errorBlockedText = msg(request, "mfa.login.error.blocked",
                "Authentication has been blocked by security policy. Please contact the administrator.");
        String contactText = msg(request, "mfa.login.contact", "Contact");
        String contactDefaultText = msg(request, "mfa.login.contact.default", "Administrator");
        String expiredText = msg(request, "password.change.subtitle", "Your password has expired. Please set a new password.");
        String successText = msg(request, "mfa.login.success", "Login successful!");
        String successRedirectText = msg(request, "mfa.login.success.redirect", "Login successful! Redirecting to home...");
        String successMfaText = msg(request, "mfa.login.success.mfa", "Login successful! Proceeding with multi-factor authentication...");
        String logoutMsgText = msg(request, "mfa.login.logout.message", "You have been logged out.");
        String passwordChangedText = msg(request, "msg.password.change.success",
                "Your password has been changed. Sign in with the new password.");

        String html = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <meta name="_csrf" content="%s">
                    <meta name="_csrf_header" content="%s">
                    <meta name="_csrf_parameter" content="%s">
                    <title>%s</title>
                    <style>
                        * { margin: 0; padding: 0; box-sizing: border-box; }
                        body {
                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
                            min-height: 100vh;
                            display: flex;
                            align-items: center;
                            justify-content: center;
                            padding: 20px;
                        }
                        .container {
                            background: white;
                            border-radius: 12px;
                            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                            padding: 40px;
                            max-width: 480px;
                            width: 100%%;
                            text-align: center;
                        }
                        .icon { font-size: 64px; margin-bottom: 24px; }
                        h1 { color: #333; font-size: 24px; margin-bottom: 8px; }
                        .description { color: #666; font-size: 14px; margin-bottom: 24px; }
                        .message { padding: 12px; margin-bottom: 16px; border-radius: 8px; font-size: 14px; }
                        .message.error { background: #fff0f0; color: #c0392b; border: 1px solid #f5c6cb; }
                        .message.success { background: #f0fff4; color: #27ae60; border: 1px solid #c3e6cb; }
                        .message.info { background: #f0f8ff; color: #2980b9; border: 1px solid #bee5eb; }
                        input {
                            width: 100%%; padding: 14px 16px; margin-bottom: 16px;
                            border: 1px solid #e0e0e0; border-radius: 8px;
                            box-sizing: border-box; font-size: 15px;
                            transition: border-color 0.2s, box-shadow 0.2s;
                        }
                        input:focus { outline: none; border-color: #667eea; box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.15); }
                        .primary-button {
                            width: 100%%; padding: 14px;
                            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
                            color: white; border: none; border-radius: 8px;
                            font-size: 16px; font-weight: 600; cursor: pointer;
                            transition: transform 0.2s, box-shadow 0.2s;
                        }
                        .primary-button:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4); }
                        .primary-button:active:not(:disabled) { transform: translateY(0); }
                        .primary-button:disabled { opacity: 0.6; cursor: not-allowed; }
                        .form-footer { margin-top: 24px; padding-top: 24px; border-top: 1px solid #e0e0e0; text-align: center; font-size: 14px; color: #666; }
                        .spinner { display: none; text-align: center; margin-top: 12px; color: #667eea; font-size: 14px; }
                        .spinner.active { display: block; }
                    </style>
                </head>
                <body>
                    <div class="container"
                         data-msg-error-input="%s"
                         data-msg-error-failed="%s"
                         data-msg-error-mfa="%s"
                         data-msg-error-blocked="%s"
                         data-msg-contact="%s"
                         data-msg-contact-default="%s"
                         data-msg-expired="%s"
                         data-msg-success-redirect="%s"
                         data-msg-success-mfa="%s"
                         data-msg-success="%s">
                        <div class="icon"></div>
                        <h1>%s</h1>
                        <p class="description">%s</p>
                        <div id="message-area">
                            %s
                            %s
                        </div>
                        <div id="loginContainer" class="form">
                            <input type="text" id="username" placeholder="%s" required autofocus>
                            <input type="password" id="password" placeholder="%s" required>
                            <button type="button" id="loginButton" class="primary-button">%s</button>
                            <div class="spinner" id="spinner">%s</div>
                        </div>
                        <div class="form-footer" id="form-footer">
                            %s
                        </div>
                    </div>

                    <script src="{{contextPath}}/js/contexa-mfa-sdk.js"></script>
                    <script>
                        document.addEventListener('DOMContentLoaded', function() {
                            const container = document.querySelector('.container');
                            const messageArea = document.getElementById('message-area');
                            const loginButton = document.getElementById('loginButton');
                            const spinner = document.getElementById('spinner');
                            const formFooter = document.getElementById('form-footer');
                            const msgErrorInput = container.dataset.msgErrorInput;
                            const msgErrorFailed = container.dataset.msgErrorFailed;
                            const msgErrorMfa = container.dataset.msgErrorMfa;
                            const msgErrorBlocked = container.dataset.msgErrorBlocked;
                            const msgContact = container.dataset.msgContact;
                            const msgContactDefault = container.dataset.msgContactDefault;
                            const msgExpired = container.dataset.msgExpired;
                            const msgSuccessRedirect = container.dataset.msgSuccessRedirect;
                            const msgSuccessMfa = container.dataset.msgSuccessMfa;
                            const msgSuccess = container.dataset.msgSuccess;

                            const mfa = new ContexaMFA.Client({ autoRedirect: true, tokenPersistence: '%s' });

                            // What the server or the network answers is written as text, line by line.
                            function showMessage(kind, ...lines) {
                                const box = document.createElement('div');
                                box.className = 'message ' + kind;
                                lines.forEach((line, index) => {
                                    if (index > 0) {
                                        box.appendChild(document.createElement('br'));
                                    }
                                    box.appendChild(document.createTextNode(line));
                                });
                                messageArea.replaceChildren(box);
                            }

                            loginButton.addEventListener('click', async () => {
                                const username = document.getElementById('username').value;
                                const password = document.getElementById('password').value;

                                if (!username || !password) {
                                    showMessage('error', msgErrorInput);
                                    return;
                                }

                                loginButton.disabled = true;
                                spinner.classList.add('active');
                                messageArea.replaceChildren();

                                try {
                                    const result = await mfa.apiClient.loginForm(username, password);

                                    if (result.status === 'MFA_COMPLETED') {
                                        showMessage('success', msgSuccessRedirect);
                                        const redirectUrl = result.redirectUrl || '{{contextPath}}/';
                                        setTimeout(() => {
                                            window.location.href = redirectUrl;
                                        }, 500);
                                    } else if (result.status === 'MFA_REQUIRED_SELECT_FACTOR' ||
                                               result.status === 'MFA_REQUIRED') {
                                        showMessage('success', msgSuccessMfa);
                                        const nextStepUrl = result.nextStepUrl || '/mfa/select-factor';
                                        setTimeout(() => {
                                            window.location.href = nextStepUrl;
                                        }, 500);
                                    } else {
                                        showMessage('success', result.message || msgSuccess);
                                    }
                                } catch (error) {
                                    const refused = error.response || {};
                                    // the page says it in its own language: the answer carries its code, and its text is the server's
                                    const said = (refused.error === 'PRIMARY_AUTH_FAILED' || refused.errorCode === 'PRIMARY_AUTH_FAILED')
                                            ? msgErrorFailed
                                            : (refused.error === 'MFA_GLOBAL_FAILURE' || refused.errorCode === 'MFA_GLOBAL_FAILURE')
                                                    ? msgErrorMfa
                                                    : (refused.error === 'AUTHENTICATION_BLOCKED' || refused.errorCode === 'AUTHENTICATION_BLOCKED')
                                                            ? msgErrorBlocked : error.message;
                                    if ((refused.error === 'CREDENTIALS_EXPIRED' || refused.errorCode === 'CREDENTIALS_EXPIRED')
                                            && refused.nextStepUrl) {
                                        // The password is right and has expired: on to the page that changes it.
                                        showMessage('error', msgExpired);
                                        setTimeout(() => {
                                            window.location.href = refused.nextStepUrl;
                                        }, 800);
                                        return;
                                    }
                                    spinner.classList.remove('active');
                                    if (error.response && error.response.blocked === true) {
                                        const supportContact = error.response.supportContact || msgContactDefault;
                                        showMessage('error', said, msgContact + ': ' + supportContact);
                                        formFooter.style.display = 'none';
                                        loginButton.disabled = true;
                                    } else {
                                        showMessage('error', said);
                                        loginButton.disabled = false;
                                    }
                                }
                            });

                            document.getElementById('password').addEventListener('keypress', (e) => {
                                if (e.key === 'Enter') {
                                    loginButton.click();
                                }
                            });
                        });
                    </script>
                </body>
                </html>
                """.formatted(
                csrfToken,
                csrfHeaderName,
                csrfParameterName,
                pageTitle,
                errorInputText,
                errorFailedText,
                errorMfaText,
                errorBlockedText,
                contactText,
                contactDefaultText,
                expiredText,
                successRedirectText,
                successMfaText,
                successText,
                loginTitle,
                loginDesc,
                errorMessage != null ? "<div class=\"message error\">"
                        + ("mfa_global_failure".equals(errorMessage) ? errorMfaText : errorFailedText) + "</div>" : "",
                logoutMessage != null ? "<div class=\"message success\">" + logoutMsgText + "</div>"
                        : passwordChanged ? "<div class=\"message success\">" + passwordChangedText + "</div>" : "",
                usernamePh,
                passwordPh,
                submitText,
                authenticatingText,
                footerText,
                tokenPersistence
        );

        html = html.replace("/mfa/select-factor", request.getContextPath() + authUrlProvider.getMfaSelectFactor())
                .replace("{{contextPath}}", request.getContextPath());
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generatePrimaryRestLoginPage(HttpServletRequest request, HttpServletResponse response, RestOptions restOpts)
            throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        PrintWriter writer = response.getWriter();

        String loginProcessingUrl = restOpts.getLoginProcessingUrl();

        String errorMessage = request.getParameter("error");
        String logoutMessage = request.getParameter("logout");
        // The console sends a person here after a password change, the old sign-in ended.
        boolean passwordChanged = request.getParameter("passwordChanged") != null;

        String csrfToken = getCsrfToken(request);
        String csrfHeaderName = getCsrfHeaderName(request);
        String csrfParameterName = getCsrfParameterName(request);

        String pageTitle = msg(request, "mfa.login.rest.page.title", "Login - MFA Authentication (REST)");
        String loginTitle = msg(request, "mfa.login.title", "Login");
        String loginDesc = msg(request, "mfa.login.description", "Enter your credentials to continue.");
        String usernamePh = msg(request, "mfa.login.username.placeholder", "Username or Email");
        String passwordPh = msg(request, "mfa.login.password.placeholder", "Password");
        String submitText = msg(request, "mfa.login.submit", "Login");
        String authenticatingText = msg(request, "mfa.login.authenticating", "Authenticating...");
        String footerText = msg(request, "mfa.login.footer", "Multi-factor authentication (MFA) will proceed after login.");
        String errorInputText = msg(request, "mfa.login.error.input", "Please enter username and password.");
        String errorFailedText = msg(request, "mfa.login.error.failed", "Login failed: Please check your username or password.");
        String errorMfaText = msg(request, "mfa.login.error.mfa", "An error occurred during MFA processing. Please sign in again.");
        String errorBlockedText = msg(request, "mfa.login.error.blocked",
                "Authentication has been blocked by security policy. Please contact the administrator.");
        String contactText = msg(request, "mfa.login.contact", "Contact");
        String contactDefaultText = msg(request, "mfa.login.contact.default", "Administrator");
        String expiredText = msg(request, "password.change.subtitle", "Your password has expired. Please set a new password.");
        String successText = msg(request, "mfa.login.success", "Login successful!");
        String successRedirectText = msg(request, "mfa.login.success.redirect", "Login successful! Redirecting to home...");
        String successMfaText = msg(request, "mfa.login.success.mfa", "Login successful! Proceeding with multi-factor authentication...");
        String logoutMsgText = msg(request, "mfa.login.logout.message", "You have been logged out.");
        String passwordChangedText = msg(request, "msg.password.change.success",
                "Your password has been changed. Sign in with the new password.");

        String html = """
                <!DOCTYPE html>
                <html lang="en">
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <meta name="_csrf" content="%s">
                    <meta name="_csrf_header" content="%s">
                    <meta name="_csrf_parameter" content="%s">
                    <title>%s</title>
                    <style>
                        * { margin: 0; padding: 0; box-sizing: border-box; }
                        body {
                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
                            min-height: 100vh;
                            display: flex;
                            align-items: center;
                            justify-content: center;
                            padding: 20px;
                        }
                        .container {
                            background: white;
                            border-radius: 12px;
                            box-shadow: 0 10px 40px rgba(0, 0, 0, 0.1);
                            padding: 40px;
                            max-width: 480px;
                            width: 100%%;
                            text-align: center;
                        }
                        .icon { font-size: 64px; margin-bottom: 24px; }
                        h1 { color: #333; font-size: 24px; margin-bottom: 8px; }
                        .description { color: #666; font-size: 14px; margin-bottom: 24px; }
                        .message { padding: 12px; margin-bottom: 16px; border-radius: 8px; font-size: 14px; }
                        .message.error { background: #fff0f0; color: #c0392b; border: 1px solid #f5c6cb; }
                        .message.success { background: #f0fff4; color: #27ae60; border: 1px solid #c3e6cb; }
                        .message.info { background: #f0f8ff; color: #2980b9; border: 1px solid #bee5eb; }
                        input {
                            width: 100%%; padding: 14px 16px; margin-bottom: 16px;
                            border: 1px solid #e0e0e0; border-radius: 8px;
                            box-sizing: border-box; font-size: 15px;
                            transition: border-color 0.2s, box-shadow 0.2s;
                        }
                        input:focus { outline: none; border-color: #667eea; box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.15); }
                        .primary-button {
                            width: 100%%; padding: 14px;
                            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
                            color: white; border: none; border-radius: 8px;
                            font-size: 16px; font-weight: 600; cursor: pointer;
                            transition: transform 0.2s, box-shadow 0.2s;
                        }
                        .primary-button:hover:not(:disabled) { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(102, 126, 234, 0.4); }
                        .primary-button:active:not(:disabled) { transform: translateY(0); }
                        .primary-button:disabled { opacity: 0.6; cursor: not-allowed; }
                        .form-footer { margin-top: 24px; padding-top: 24px; border-top: 1px solid #e0e0e0; text-align: center; font-size: 14px; color: #666; }
                        .spinner { display: none; text-align: center; margin-top: 12px; color: #667eea; font-size: 14px; }
                        .spinner.active { display: block; }
                    </style>
                </head>
                <body>
                    <div class="container"
                         data-msg-error-input="%s"
                         data-msg-error-failed="%s"
                         data-msg-error-mfa="%s"
                         data-msg-error-blocked="%s"
                         data-msg-contact="%s"
                         data-msg-contact-default="%s"
                         data-msg-expired="%s"
                         data-msg-success-redirect="%s"
                         data-msg-success-mfa="%s"
                         data-msg-success="%s">
                        <div class="icon"></div>
                        <h1>%s</h1>
                        <p class="description">%s</p>
                        <div id="message-area">
                            %s
                            %s
                        </div>
                        <div id="loginContainer" class="form">
                            <input type="text" id="username" placeholder="%s" required autofocus>
                            <input type="password" id="password" placeholder="%s" required>
                            <button type="button" id="loginButton" class="primary-button">%s</button>
                            <div class="spinner" id="spinner">%s</div>
                        </div>
                        <div class="form-footer" id="form-footer">
                            %s
                        </div>
                    </div>

                    <script src="{{contextPath}}/js/contexa-mfa-sdk.js"></script>
                    <script>
                        document.addEventListener('DOMContentLoaded', function() {
                            const container = document.querySelector('.container');
                            const messageArea = document.getElementById('message-area');
                            const loginButton = document.getElementById('loginButton');
                            const spinner = document.getElementById('spinner');
                            const formFooter = document.getElementById('form-footer');
                            const msgErrorInput = container.dataset.msgErrorInput;
                            const msgErrorFailed = container.dataset.msgErrorFailed;
                            const msgErrorMfa = container.dataset.msgErrorMfa;
                            const msgErrorBlocked = container.dataset.msgErrorBlocked;
                            const msgContact = container.dataset.msgContact;
                            const msgContactDefault = container.dataset.msgContactDefault;
                            const msgExpired = container.dataset.msgExpired;
                            const msgSuccessRedirect = container.dataset.msgSuccessRedirect;
                            const msgSuccessMfa = container.dataset.msgSuccessMfa;
                            const msgSuccess = container.dataset.msgSuccess;

                            const mfa = new ContexaMFA.Client({ autoRedirect: true, tokenPersistence: '%s' });

                            // What the server or the network answers is written as text, line by line.
                            function showMessage(kind, ...lines) {
                                const box = document.createElement('div');
                                box.className = 'message ' + kind;
                                lines.forEach((line, index) => {
                                    if (index > 0) {
                                        box.appendChild(document.createElement('br'));
                                    }
                                    box.appendChild(document.createTextNode(line));
                                });
                                messageArea.replaceChildren(box);
                            }

                            loginButton.addEventListener('click', async () => {
                                const username = document.getElementById('username').value;
                                const password = document.getElementById('password').value;

                                if (!username || !password) {
                                    showMessage('error', msgErrorInput);
                                    return;
                                }

                                loginButton.disabled = true;
                                spinner.classList.add('active');
                                messageArea.replaceChildren();

                                try {
                                    const result = await mfa.apiClient.login(username, password);

                                    if (result.status === 'MFA_COMPLETED') {
                                        showMessage('success', msgSuccessRedirect);
                                        const redirectUrl = result.redirectUrl || '{{contextPath}}/';
                                        setTimeout(() => {
                                            window.location.href = redirectUrl;
                                        }, 500);
                                    } else if (result.status === 'MFA_REQUIRED_SELECT_FACTOR' ||
                                               result.status === 'MFA_REQUIRED') {
                                        showMessage('success', msgSuccessMfa);
                                        const nextStepUrl = result.nextStepUrl || '/mfa/select-factor';
                                        setTimeout(() => {
                                            window.location.href = nextStepUrl;
                                        }, 500);
                                    } else {
                                        showMessage('success', result.message || msgSuccess);
                                    }
                                } catch (error) {
                                    const refused = error.response || {};
                                    // the page says it in its own language: the answer carries its code, and its text is the server's
                                    const said = (refused.error === 'PRIMARY_AUTH_FAILED' || refused.errorCode === 'PRIMARY_AUTH_FAILED')
                                            ? msgErrorFailed
                                            : (refused.error === 'MFA_GLOBAL_FAILURE' || refused.errorCode === 'MFA_GLOBAL_FAILURE')
                                                    ? msgErrorMfa
                                                    : (refused.error === 'AUTHENTICATION_BLOCKED' || refused.errorCode === 'AUTHENTICATION_BLOCKED')
                                                            ? msgErrorBlocked : error.message;
                                    if ((refused.error === 'CREDENTIALS_EXPIRED' || refused.errorCode === 'CREDENTIALS_EXPIRED')
                                            && refused.nextStepUrl) {
                                        // The password is right and has expired: on to the page that changes it.
                                        showMessage('error', msgExpired);
                                        setTimeout(() => {
                                            window.location.href = refused.nextStepUrl;
                                        }, 800);
                                        return;
                                    }
                                    spinner.classList.remove('active');
                                    if (error.response && error.response.blocked === true) {
                                        const supportContact = error.response.supportContact || msgContactDefault;
                                        showMessage('error', said, msgContact + ': ' + supportContact);
                                        formFooter.style.display = 'none';
                                        loginButton.disabled = true;
                                    } else {
                                        showMessage('error', said);
                                        loginButton.disabled = false;
                                    }
                                }
                            });

                            document.getElementById('password').addEventListener('keypress', (e) => {
                                if (e.key === 'Enter') {
                                    loginButton.click();
                                }
                            });
                        });
                    </script>
                </body>
                </html>
                """.formatted(
                csrfToken,
                csrfHeaderName,
                csrfParameterName,
                pageTitle,
                errorInputText,
                errorFailedText,
                errorMfaText,
                errorBlockedText,
                contactText,
                contactDefaultText,
                expiredText,
                successRedirectText,
                successMfaText,
                successText,
                loginTitle,
                loginDesc,
                errorMessage != null ? "<div class=\"message error\">"
                        + ("mfa_global_failure".equals(errorMessage) ? errorMfaText : errorFailedText) + "</div>" : "",
                logoutMessage != null ? "<div class=\"message success\">" + logoutMsgText + "</div>"
                        : passwordChanged ? "<div class=\"message success\">" + passwordChangedText + "</div>" : "",
                usernamePh,
                passwordPh,
                submitText,
                authenticatingText,
                footerText,
                tokenPersistence
        );

        html = html.replace("/mfa/select-factor", request.getContextPath() + authUrlProvider.getMfaSelectFactor())
                .replace("{{contextPath}}", request.getContextPath());
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generateOttRequestCodePage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");

        String contextPath = request.getContextPath();

        String username = getUsername(request);

        String emailLabel = msg(request, "mfa.email.label", "Email");
        String email = null;
        if (username != null && jdbcTemplate != null) {
            try {
                email = jdbcTemplate.queryForObject("SELECT email FROM ctxa_users WHERE username = ?", String.class, username);
            } catch (Exception e) {
                log.warn("Failed to find user email for username: {} in generating filter", username, e);
            }
        }
        if (email == null) {
            email = "";
        }

        String usernameInput = MfaHtmlTemplates.fromTemplate(OTT_EMAIL_INPUT)
                .withValue("username", username != null ? username : "")
                .withValue("email", email)
                .withValue("i18nEmailLabel", emailLabel)
                .render();

        String hiddenInputs = resolveHiddenInputs(request);

        String ottRequestUrl = extractOttCodeGenerationUrl();
        String fullOttRequestUrl = contextPath + ottRequestUrl;

        String errorMessage = "";
        String submitButtonDisabled = "";
        // Without a mail server the code service writes the code to the log when it may, and the sign-in goes on with it:
        // the button is closed only where asking for a code would fail.
        if (!this.mailConfigured && !this.codeToConsole) {
            errorMessage = "<div class=\"warning-message\">"
                    + msg(request, "mfa.ott.error.mail.not.configured", "Email sending is not configured. Please contact the administrator or check the server properties.")
                    + "</div>";
            if (this.failOnEmailError) {
                submitButtonDisabled = "disabled";
            }
        } else {
            String errorParam = request.getParameter("error");
            if ("user_not_found".equals(errorParam)) {
                errorMessage = "<div class=\"error-message\">"
                        + msg(request, "mfa.ott.error.user.not.found", "User not found. Please enter a valid username.")
                        + "</div>";
            } else if (OneTimeTokenAddressRefusalFilter.ERROR_PARAMETER.equals(errorParam)) {
                errorMessage = "<div class=\"error-message\">"
                        + msg(request, "mfa.ott.error.address.mismatch", "The address does not match the one registered for this account.")
                        + "</div>";
            }
        }

        String html = MfaHtmlTemplates.fromTemplate(OTT_REQUEST_TEMPLATE)
                .withRawHtml("devNotice", devNotice(request))
                .withValue("contextPath", contextPath)
                .withValue("ottRequestUrl", fullOttRequestUrl)
                .withValue("csrfToken", getCsrfToken(request))
                .withValue("csrfHeaderName", getCsrfHeaderName(request))
                .withValue("csrfParameterName", getCsrfParameterName(request))
                .withValue("i18nOttRequestTitle", msg(request, "mfa.ott.request.title", "Request Authentication Code"))
                .withValue("i18nOttRequestDescription", msg(request, "mfa.ott.request.description", "An authentication code will be sent to your registered email address."))
                .withValue("i18nOttRequestButton", msg(request, "mfa.ott.request.button", "Send Authentication Code"))
                .withRawHtml("usernameInput", usernameInput)
                .withRawHtml("hiddenInputs", hiddenInputs)
                .withRawHtml("errorMessage", errorMessage)
                .withRawHtml("submitButtonDisabled", submitButtonDisabled)
                .withRawHtml("selectFactorLink", buildSelectFactorLink(request, contextPath, stateMachineIntegrator.loadFactorContextFromRequest(request)))
                .render();

        PrintWriter writer = response.getWriter();
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generateOttVerifyPage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");

        String contextPath = request.getContextPath();

        String username = getUsername(request);
        if (username == null) {

            log.warn("OTT Verify Page: Unauthenticated user access attempt");
            username = "(Unknown)";
        }

        String hiddenInputs = resolveHiddenInputs(request);

        String ottVerifyUrl = extractOttLoginProcessingUrl();
        String fullOttVerifyUrl = contextPath + ottVerifyUrl;

        String ottResendUrl = extractOttCodeGenerationUrl();
        String fullOttResendUrl = contextPath + ottResendUrl;

        String resendHiddenInputs = resolveResendHiddenInputs(request, username);

        int attemptsMade = 0;
        int maxAttempts = mfaSettings.getMaxRetryAttempts();
        FactorContext factorContext = stateMachineIntegrator.loadFactorContextFromRequest(request);
        if (factorContext != null) {
            attemptsMade = factorContext.getRetryCount();
        }

        String html = MfaHtmlTemplates.fromTemplate(OTT_VERIFY_TEMPLATE)
                .withRawHtml("devNotice", devNotice(request))
                .withValue("contextPath", contextPath)
                .withValue("username", username)
                .withValue("ottVerifyUrl", fullOttVerifyUrl)
                .withValue("ottResendUrl", fullOttResendUrl)
                .withValue("csrfToken", getCsrfToken(request))
                .withValue("csrfHeaderName", getCsrfHeaderName(request))
                .withValue("csrfParameterName", getCsrfParameterName(request))
                .withValue("attemptsMade", String.valueOf(attemptsMade))
                .withValue("maxAttempts", String.valueOf(maxAttempts))
                .withValue("tokenPersistence", tokenPersistence)
                .withValue("i18nOttVerifyTitle", msg(request, "mfa.ott.verify.title", "Enter Authentication Code"))
                .withValue("i18nOttVerifyDescription", msg(request, "mfa.ott.verify.description", "Enter the 6-digit code sent to your email."))
                .withValue("i18nOttVerifyAccountLabel", msg(request, "mfa.ott.verify.account.label", "Account being authenticated"))
                .withValue("i18nOttVerifyCodeLabel", msg(request, "mfa.ott.verify.code.label", "Authentication Code"))
                .withValue("i18nOttVerifyButton", msg(request, "mfa.ott.verify.button", "Verify"))
                .withValue("i18nOttResendButton", msg(request, "mfa.ott.resend.button", "Resend Code"))
                .withValue("i18nOttResendWait", msg(request, "mfa.ott.resend.wait",
                        "A code is mailed to the same address once in {0} seconds. You can ask again in {1} seconds."))
                .withValue("resendSeconds", String.valueOf(mfaSettings.getEmailResendIntervalSeconds()))
                .withValue("i18nOttVerifyMaxAttempts", msg(request, "mfa.ott.verify.max.attempts", "Maximum verification attempts exceeded. Please contact your administrator."))
                .withValue("i18nOttVerifyRemaining", msg(request, "mfa.ott.verify.remaining", " attempt(s) remaining out of "))
                .withValue("i18nOttVerifyVerifying", msg(request, "mfa.ott.verify.verifying", "Verifying..."))
                .withValue("i18nOttVerifyEnded", msg(request, "mfa.ott.verify.ended", "This sign-in has ended. You will be taken to sign in again."))
                .withValue("i18nOttVerifyBusy", msg(request, "mfa.ott.verify.busy", "The code is still being checked. Try again in a moment."))
                .withValue("signInPageUrl", contextPath + authUrlProvider.getPrimaryLoginPage())
                .withRawHtml("hiddenInputs", hiddenInputs)
                .withRawHtml("resendHiddenInputs", resendHiddenInputs)
                .withRawHtml("selectFactorLink", buildSelectFactorLink(request, contextPath, stateMachineIntegrator.loadFactorContextFromRequest(request)))
                .render();

        PrintWriter writer = response.getWriter();
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generatePasskeyChallengePage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");

        String contextPath = request.getContextPath();

        String username = getUsername(request);
        if (username == null) {

            log.warn("Passkey Challenge Page: Unauthenticated user access attempt");
            username = "(Unknown)";
        }

        String csrfHeaderName = getCsrfHeaderName(request);
        String csrfToken = getCsrfToken(request);
        String csrfHeaders = CSRF_HEADERS
                .replace("{{headerName}}", csrfHeaderName)
                .replace("{{headerValue}}", csrfToken);

        String failureUrl = authUrlProvider.getMfaFailure();
        FactorContext factorContext = stateMachineIntegrator.loadFactorContextFromRequest(request);

        String html = MfaHtmlTemplates.fromTemplate(PASSKEY_CHALLENGE_TEMPLATE)
                .withValue("contextPath", contextPath)
                .withValue("username", username)
                .withValue("csrfToken", csrfToken)
                .withValue("csrfHeaderName", csrfHeaderName)
                .withValue("csrfParameterName", getCsrfParameterName(request))
                .withValue("csrfHeaders", csrfHeaders)
                .withValue("failureUrl", failureUrl)
                .withValue("tokenPersistence", tokenPersistence)
                .withValue("i18nPasskeyPageTitle", msg(request, "mfa.passkey.page.title", "MFA - Passkey Authentication"))
                .withValue("i18nPasskeyTitle", msg(request, "mfa.passkey.title", "Passkey Authentication"))
                .withValue("i18nPasskeyDescription", msg(request, "mfa.passkey.description", "Authenticate using biometrics or a security key."))
                .withValue("i18nPasskeyAccountLabel", msg(request, "mfa.passkey.account.label", "Account being authenticated"))
                .withValue("i18nPasskeyStartButton", msg(request, "mfa.passkey.start.button", "Start Passkey Authentication"))
                .withValue("i18nPasskeyJsInitializing", msg(request, "mfa.passkey.js.initializing", "Initializing..."))
                .withValue("i18nPasskeyJsAuthenticate", msg(request, "mfa.passkey.js.authenticate", "Authenticate with Passkey"))
                .withValue("i18nPasskeyJsAuthenticating", msg(request, "mfa.passkey.js.authenticating", "Authenticating..."))
                .withRawHtml("passkeyRegistrationSection", buildPasskeyRegistrationSection(request, contextPath, factorContext))
                .withRawHtml("selectFactorLink", buildSelectFactorLink(request, contextPath, factorContext))
                .render();

        PrintWriter writer = response.getWriter();
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private void generateFailurePage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");

        String contextPath = request.getContextPath();

        String errorMessage = request.getParameter("error");
        String displayMessage;
        if ("passkey_failed".equals(errorMessage)) {
            displayMessage = msg(request, "mfa.failure.passkey.message",
                    "The passkey could not be used. Try again, or choose another way to sign in.");
        } else {
            displayMessage = StringUtils.hasText(errorMessage)
                    ? errorMessage : msg(request, "mfa.failure.default.message", "Authentication failed.");
        }

        String selectFactorUrl = extractSelectFactorUrl();
        String fullRetryUrl = contextPath + selectFactorUrl;

        String html = MfaHtmlTemplates.fromTemplate(FAILURE_PAGE_TEMPLATE)
                .withValue("errorMessage", displayMessage)
                .withValue("retryUrl", fullRetryUrl)
                .withValue("i18nFailurePageTitle", msg(request, "mfa.failure.page.title", "MFA - Authentication Failed"))
                .withValue("i18nFailureTitle", msg(request, "mfa.failure.title", "Authentication Failed"))
                .withValue("i18nFailureRetry", msg(request, "mfa.failure.retry", "Try Again"))
                .render();

        PrintWriter writer = response.getWriter();
        writer.write(injectMfaConfig(html, request));
        writer.flush();

    }

    private String getCsrfToken(HttpServletRequest request) {
        CsrfToken csrfToken =
                (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        return csrfToken != null ? csrfToken.getToken() : "";
    }

    private String getCsrfHeaderName(HttpServletRequest request) {
        CsrfToken csrfToken =
                (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        return csrfToken != null ? csrfToken.getHeaderName() : "X-CSRF-TOKEN";
    }

    private String getCsrfParameterName(HttpServletRequest request) {
        CsrfToken csrfToken =
                (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        return csrfToken != null ? csrfToken.getParameterName() : "_csrf";
    }

    private static final ObjectMapper OBJECT_MAPPER = ContexaJsonMappers.mapper();

    private String injectMfaConfig(String page, HttpServletRequest request) {
        // the pages are written with lang="en": they say the language they are written in
        String html = page.replace("<html lang=\"en\">", "<html lang=\"" + htmlLang(request) + "\">");
        try {
            // The SDK sends its requests to these addresses as they are: with the application's context path.
            Map<String, Object> config = authUrlProvider.getAllUiPageUrls(request.getContextPath());
            String json = OBJECT_MAPPER.writeValueAsString(config);
            String script = "<script>window.__MFA_CONFIG__=" + json + ";</script>";
            return html.replace("</head>", script + "\n</head>");
        } catch (Exception e) {
            log.error("Failed to inject MFA config into page HTML", e);
            return html;
        }
    }

    @Nullable
    private String getUsername(HttpServletRequest request) {
        Authentication authentication = SecurityContextHolder.getContextHolderStrategy().getContext().getAuthentication();
        if (authentication != null
                && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)) {
            return authentication.getName();
        }

        try {
            var factorContext = stateMachineIntegrator.loadFactorContextFromRequest(request);
            if (factorContext != null && factorContext.getUsername() != null) {
                return factorContext.getUsername();
            }
        } catch (Exception e) {
            log.error("Failed to load username from FactorContext", e);
        }

        return null;
    }

    private String resolveResendHiddenInputs(HttpServletRequest request, String username) {
        Map<String, String> hiddenInputs = new LinkedHashMap<>();

        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrfToken != null) {
            hiddenInputs.put(csrfToken.getParameterName(), csrfToken.getToken());
        }

        String mfaSessionId = (String) request.getAttribute("mfaSessionId");
        if (StringUtils.hasText(mfaSessionId)) {
            hiddenInputs.put("mfaSessionId", mfaSessionId);
        }

        if (StringUtils.hasText(username)) {
            hiddenInputs.put("username", username);
        }

        return hiddenInputs.entrySet()
                .stream()
                .map(entry -> renderHiddenInput(entry.getKey(), entry.getValue()))
                .collect(Collectors.joining("\n"));
    }

    private String resolveHiddenInputs(HttpServletRequest request) {
        Map<String, String> hiddenInputs = new LinkedHashMap<>();

        CsrfToken csrfToken = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (csrfToken != null) {
            hiddenInputs.put(csrfToken.getParameterName(), csrfToken.getToken());
        }

        String mfaSessionId = (String) request.getAttribute("mfaSessionId");
        if (StringUtils.hasText(mfaSessionId)) {
            hiddenInputs.put("mfaSessionId", mfaSessionId);
        }

        return hiddenInputs.entrySet()
                .stream()
                .map(entry -> renderHiddenInput(entry.getKey(), entry.getValue()))
                .collect(Collectors.joining("\n"));
    }

    private String renderHiddenInput(String name, String value) {
        return String.format(
                "<input type=\"hidden\" name=\"%s\" value=\"%s\" />",
                escapeHtml(name),
                escapeHtml(value)
        );
    }

    private String escapeHtml(String input) {
        if (input == null) {
            return "";
        }
        return input.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#x27;")
                .replace("/", "&#x2F;");
    }

    private String getFactorDisplayName(HttpServletRequest request, AuthType factorType) {
        return switch (factorType) {
            case MFA_OTT -> msg(request, "mfa.factor.ott.name", "Email Verification Code");
            case MFA_PASSKEY -> msg(request, "mfa.factor.passkey.name", "Passkey Authentication");
            default -> factorType.name();
        };
    }

    private String getFactorDescription(HttpServletRequest request, AuthType factorType) {
        return switch (factorType) {
            case MFA_OTT -> msg(request, "mfa.factor.ott.description", "Receive a one-time code via email");
            case MFA_PASSKEY -> msg(request, "mfa.factor.passkey.description", "Use biometrics or a security key");
            default -> msg(request, "mfa.factor.default.description", "Verify with ") + factorType.name();
        };
    }

    private String getFactorIconClass(AuthType factorType) {
        return switch (factorType) {
            case MFA_OTT -> "ott";
            case MFA_PASSKEY -> "passkey";
            default -> "default";
        };
    }

    private String getFactorIconSvg(AuthType factorType) {
        return switch (factorType) {
            case MFA_OTT -> "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"2\" y=\"4\" width=\"20\" height=\"16\" rx=\"2\"/><path d=\"m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7\"/></svg>";
            case MFA_PASSKEY -> "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z\"/><circle cx=\"16.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/></svg>";
            default -> "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10\"/></svg>";
        };
    }

    private String buildSelectFactorLink(HttpServletRequest request, String contextPath, @Nullable FactorContext ctx) {
        int factorTypeCount = mfaFlowConfig.getRegisteredFactorOptions() != null
                ? mfaFlowConfig.getRegisteredFactorOptions().size() : 0;
        if (factorTypeCount <= 1) {
            return "";
        }

        String selectFactorUrl = contextPath + authUrlProvider.getMfaSelectFactor();
        String linkText = msg(request, "mfa.select.try.another", "Try another method");
        return "<div style=\"text-align: center; margin-top: 20px; padding-top: 20px; border-top: 1px solid #e0e0e0;\">"
                + "<a href=\"" + selectFactorUrl + "\" style=\"color: #667eea; text-decoration: none; font-weight: 600; font-size: 14px;\">"
                + linkText + "</a></div>";
    }

    /**
     * Renders the passkey registration section of the MFA passkey page.
     *
     * <p>A session whose MFA is still pending must not register a passkey, because the first factor
     * alone would then be enough to enroll a new credential. Instead of the registration link, such a
     * session gets an explanation: when the email OTT factor is available, it offers to continue with
     * that factor through the regular factor selection and to register a passkey once the MFA flow
     * completes; otherwise it states that the sign-in configuration has to be changed by an operator.
     * A session without pending MFA, for example a fully authenticated user challenged by Zero Trust,
     * may register a passkey and keeps the registration link.</p>
     */
    private String buildPasskeyRegistrationSection(HttpServletRequest request, String contextPath,
                                                   @Nullable FactorContext ctx) {
        if (MfaPendingSessionMarker.getPendingFlowTypeName(request) == null) {
            return MfaHtmlTemplates.fromTemplate(PASSKEY_REGISTRATION_LINK_TEMPLATE)
                    .withValue("passkeyRegistrationUrl", contextPath + authUrlProvider.getPasskeyRegistrationPage())
                    .withValue("i18nPasskeyNoPasskey", msg(request, "mfa.passkey.no.passkey", "Don't have a registered Passkey?"))
                    .withValue("i18nPasskeyRegisterLink", msg(request, "mfa.passkey.register.link", "Register Passkey"))
                    .render();
        }

        if (!isOttFactorAvailable(ctx)) {
            return MfaHtmlTemplates.fromTemplate(PASSKEY_REGISTRATION_UNAVAILABLE_TEMPLATE)
                    .withValue("i18nPasskeyRegistrationUnavailable", msg(request, "mfa.passkey.registration.unavailable",
                            "A passkey cannot be registered for the first time with the current sign-in configuration. "
                                    + "Ask your system administrator to add email verification as an authentication method."))
                    .render();
        }

        return MfaHtmlTemplates.fromTemplate(PASSKEY_REGISTRATION_VIA_OTT_TEMPLATE)
                .withValue("selectFactorUrl", contextPath + authUrlProvider.getMfaSelectFactor())
                .withValue("factorType", AuthType.MFA_OTT.name())
                .withValue("intentParameter", MfaPasskeyRegistrationIntent.REQUEST_PARAMETER)
                .withValue("i18nPasskeyRegistrationNotice", msg(request, "mfa.passkey.registration.notice",
                        "Don't have a registered passkey yet? For your security, a passkey can be registered only after "
                                + "your identity is verified. Complete sign-in with an email verification code and you will "
                                + "be taken straight to passkey registration."))
                .withValue("i18nPasskeyRegistrationButton", msg(request, "mfa.passkey.registration.button",
                        "Continue with email verification and register a passkey"))
                .withValue("i18nProcessing", msg(request, "mfa.select.js.processing", "Processing..."))
                .withValue("i18nError", msg(request, "mfa.select.js.error", "Authentication method selection failed: "))
                .withRawHtml("hiddenInputs", resolveHiddenInputs(request))
                .render();
    }

    /**
     * Returns whether the email OTT factor can still be selected in the current MFA flow: it must be
     * available to the user and not completed yet. Without an initialized factor context, the factors
     * registered for the flow decide.
     */
    private boolean isOttFactorAvailable(@Nullable FactorContext ctx) {
        if (ctx != null && !ctx.getAvailableFactors().isEmpty()) {
            return ctx.getRemainingFactors().contains(AuthType.MFA_OTT);
        }
        return mfaFlowConfig.getRegisteredFactorOptions() != null
                && mfaFlowConfig.getRegisteredFactorOptions().containsKey(AuthType.MFA_OTT);
    }
}
