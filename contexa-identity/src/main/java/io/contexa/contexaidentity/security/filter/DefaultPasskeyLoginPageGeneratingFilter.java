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

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.ApplicationContext;
import org.springframework.context.MessageSource;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.HtmlUtils;
import org.springframework.web.util.JavaScriptUtils;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.Locale;

/**
 * Generates a minimal, standalone Passkey (WebAuthn) sign-in page for single-factor passkey flows.
 * A {@code GET} to {@code loginPageUrl} serves the page; clicking the sign-in button fetches assertion
 * options from {@code assertionOptionsUrl} and submits the signed assertion to {@code loginProcessingUrl}.
 */
public class DefaultPasskeyLoginPageGeneratingFilter extends OncePerRequestFilter {

    private String loginPageUrl;
    private String assertionOptionsUrl;
    private String loginProcessingUrl;
    private MessageSource messageSource;
    private SignInPageLocale locale = new SignInPageLocale(null);

    public DefaultPasskeyLoginPageGeneratingFilter(String loginPageUrl,
                                                   String assertionOptionsUrl,
                                                   String loginProcessingUrl) {
        this.loginPageUrl = loginPageUrl;
        this.assertionOptionsUrl = assertionOptionsUrl;
        this.loginProcessingUrl = loginProcessingUrl;
    }

    public void setMessageSource(MessageSource messageSource) {
        this.messageSource = messageSource;
    }

    public void setLocaleSource(ApplicationContext context) {
        this.locale = new SignInPageLocale(context);
    }

    public String getLoginPageUrl() {
        return loginPageUrl;
    }

    public void setLoginPageUrl(String loginPageUrl) {
        this.loginPageUrl = loginPageUrl;
    }

    public String getAssertionOptionsUrl() {
        return assertionOptionsUrl;
    }

    public void setAssertionOptionsUrl(String assertionOptionsUrl) {
        this.assertionOptionsUrl = assertionOptionsUrl;
    }

    public String getLoginProcessingUrl() {
        return loginProcessingUrl;
    }

    public void setLoginProcessingUrl(String loginProcessingUrl) {
        this.loginProcessingUrl = loginProcessingUrl;
    }

    private Locale resolveLocale(HttpServletRequest request) {
        return locale.resolve(request);
    }

    private String msg(HttpServletRequest request, String code, String defaultMsg) {
        if (messageSource == null) {
            return defaultMsg;
        }
        return messageSource.getMessage(code, null, defaultMsg, resolveLocale(request));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if ("GET".equalsIgnoreCase(request.getMethod()) && matches(request, loginPageUrl)) {
            generateLoginPage(request, response);
            return;
        }
        filterChain.doFilter(request, response);
    }

    private boolean matches(HttpServletRequest request, String url) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        String uri = request.getRequestURI();
        int pathParamIndex = uri.indexOf(';');
        if (pathParamIndex > 0) {
            uri = uri.substring(0, pathParamIndex);
        }
        return uri.equals(request.getContextPath() + url);
    }

    private void generateLoginPage(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        PrintWriter writer = response.getWriter();

        boolean hasError = request.getParameter("error") != null;
        boolean hasLogout = request.getParameter("logout") != null;

        String csrfToken = HtmlUtils.htmlEscape(getCsrfToken(request));
        String csrfHeaderName = HtmlUtils.htmlEscape(getCsrfHeaderName(request));
        String csrfParameterName = HtmlUtils.htmlEscape(getCsrfParameterName(request));

        String lang = HtmlUtils.htmlEscape(SignInPageLocale.htmlLang(resolveLocale(request)));
        String titleText = HtmlUtils.htmlEscape(msg(request, "passkey.login.title", "Sign in with a Passkey"));
        String buttonText = HtmlUtils.htmlEscape(msg(request, "passkey.login.submit", "Sign in with Passkey"));
        String authenticatingText = HtmlUtils.htmlEscape(msg(request, "passkey.login.authenticating", "Waiting for authenticator..."));
        String footerText = HtmlUtils.htmlEscape(msg(request, "passkey.login.footer", "WebAuthn Passkey authentication"));
        String errorFailedText = HtmlUtils.htmlEscape(msg(request, "passkey.login.error.failed", "Passkey authentication failed."));
        String errorUnsupportedText = HtmlUtils.htmlEscape(msg(request, "passkey.login.error.unsupported", "Passkeys are not supported in this browser."));
        String successText = HtmlUtils.htmlEscape(msg(request, "passkey.login.success", "Sign-in successful!"));
        String logoutMsgText = HtmlUtils.htmlEscape(msg(request, "login.logout.message", "You have been logged out."));

        String contextPath = request.getContextPath();
        String optionsEndpointJs = JavaScriptUtils.javaScriptEscape(contextPath + assertionOptionsUrl);
        String loginEndpointJs = JavaScriptUtils.javaScriptEscape(contextPath + loginProcessingUrl);
        String defaultRedirectJs = JavaScriptUtils.javaScriptEscape(contextPath + "/");

        String html = """
                <!DOCTYPE html>
                <html lang="%s">
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <meta name="_csrf" content="%s">
                    <meta name="_csrf_header" content="%s">
                    <meta name="_csrf_parameter" content="%s">
                    <title>%s</title>
                    <style>
                        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
                        .container { max-width: 400px; margin: 50px auto; background: white; padding: 32px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
                        h1 { margin: 0 0 24px; font-size: 24px; color: #333; text-align: center; }
                        .message { padding: 12px; margin-bottom: 16px; border-radius: 6px; }
                        .message.error { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
                        .message.success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
                        button { width: 100%%; padding: 12px; background: #007bff; color: white; border: none; border-radius: 6px; font-size: 16px; cursor: pointer; }
                        button:hover { background: #0056b3; }
                        button:disabled { background: #6c757d; cursor: not-allowed; }
                        .form-footer { margin-top: 16px; text-align: center; font-size: 14px; color: #666; }
                        .spinner { display: none; text-align: center; margin-top: 8px; color: #555; font-size: 14px; }
                        .spinner.active { display: block; }
                    </style>
                </head>
                <body>
                    <div class="container"
                         data-msg-error-failed="%s"
                         data-msg-error-unsupported="%s"
                         data-msg-success="%s">
                        <h1>%s</h1>
                        <div id="message-area">%s%s</div>
                        <div id="passkeyContainer">
                            <button type="button" id="passkey-signin" class="primary-button">%s</button>
                            <div class="spinner" id="spinner">%s</div>
                        </div>
                        <div class="form-footer">%s</div>
                    </div>
                    <script>
                        document.addEventListener('DOMContentLoaded', function() {
                            const container = document.querySelector('.container');
                            const messageArea = document.getElementById('message-area');
                            const signInButton = document.getElementById('passkey-signin');
                            const spinner = document.getElementById('spinner');
                            const msgErrorFailed = container.dataset.msgErrorFailed;
                            const msgErrorUnsupported = container.dataset.msgErrorUnsupported;
                            const msgSuccess = container.dataset.msgSuccess;
                            const assertionOptionsUrl = '%s';
                            const loginProcessingUrl = '%s';
                            const defaultRedirectUrl = '%s';

                            function showMessage(kind, text) {
                                const box = document.createElement('div');
                                box.className = 'message ' + kind;
                                box.textContent = text;
                                messageArea.replaceChildren(box);
                            }

                            function base64UrlEncode(buffer) {
                                const bytes = new Uint8Array(buffer);
                                let binary = '';
                                for (let i = 0; i < bytes.length; i++) {
                                    binary += String.fromCharCode(bytes[i]);
                                }
                                return window.btoa(binary).replace(/=/g, '').replace(/\\+/g, '-').replace(/\\//g, '_');
                            }

                            function base64UrlDecode(base64url) {
                                const padded = base64url.replace(/-/g, '+').replace(/_/g, '/');
                                const binStr = window.atob(padded);
                                const bytes = new Uint8Array(binStr.length);
                                for (let i = 0; i < binStr.length; i++) {
                                    bytes[i] = binStr.charCodeAt(i);
                                }
                                return bytes.buffer;
                            }

                            function buildHeaders() {
                                const headers = {
                                    'Content-Type': 'application/json',
                                    'Accept': 'application/json'
                                };
                                const tokenMeta = document.querySelector('meta[name="_csrf"]');
                                const headerMeta = document.querySelector('meta[name="_csrf_header"]');
                                const token = tokenMeta ? tokenMeta.getAttribute('content') : '';
                                const headerName = headerMeta ? headerMeta.getAttribute('content') : 'X-CSRF-TOKEN';
                                if (token && headerName) {
                                    headers[headerName] = token;
                                }
                                return headers;
                            }

                            signInButton.addEventListener('click', async function() {
                                if (!window.PublicKeyCredential || !navigator.credentials) {
                                    showMessage('error', msgErrorUnsupported);
                                    return;
                                }
                                signInButton.disabled = true;
                                spinner.classList.add('active');
                                messageArea.replaceChildren();
                                try {
                                    const headers = buildHeaders();
                                    const optionsResp = await fetch(assertionOptionsUrl, {
                                        method: 'POST',
                                        credentials: 'same-origin',
                                        headers: headers
                                    });
                                    if (!optionsResp.ok) {
                                        throw new Error(msgErrorFailed + ' (HTTP ' + optionsResp.status + ')');
                                    }
                                    const options = await optionsResp.json();
                                    const allowCredentials = Array.isArray(options.allowCredentials)
                                        ? options.allowCredentials.map(function(cred) {
                                            return Object.assign({}, cred, { id: base64UrlDecode(cred.id) });
                                        })
                                        : [];
                                    const publicKey = Object.assign({}, options, {
                                        challenge: base64UrlDecode(options.challenge),
                                        allowCredentials: allowCredentials
                                    });
                                    const credential = await navigator.credentials.get({ publicKey: publicKey });
                                    if (!credential) {
                                        throw new Error(msgErrorFailed);
                                    }
                                    const resp = credential.response;
                                    const payload = {
                                        id: credential.id,
                                        rawId: base64UrlEncode(credential.rawId),
                                        response: {
                                            authenticatorData: base64UrlEncode(resp.authenticatorData),
                                            clientDataJSON: base64UrlEncode(resp.clientDataJSON),
                                            signature: base64UrlEncode(resp.signature),
                                            userHandle: resp.userHandle ? base64UrlEncode(resp.userHandle) : undefined
                                        },
                                        credType: credential.type,
                                        clientExtensionResults: credential.getClientExtensionResults(),
                                        authenticatorAttachment: credential.authenticatorAttachment
                                    };
                                    const authResp = await fetch(loginProcessingUrl, {
                                        method: 'POST',
                                        credentials: 'same-origin',
                                        headers: headers,
                                        body: JSON.stringify(payload)
                                    });
                                    if (!authResp.ok) {
                                        const errBody = await authResp.json().catch(function() { return {}; });
                                        throw new Error(errBody.message || (msgErrorFailed + ' (HTTP ' + authResp.status + ')'));
                                    }
                                    const result = await authResp.json().catch(function() { return {}; });
                                    showMessage('success', msgSuccess);
                                    const target = result.redirectUrl || defaultRedirectUrl;
                                    setTimeout(function() {
                                        window.location.href = target;
                                    }, 500);
                                } catch (error) {
                                    showMessage('error', (error && error.message) ? error.message : msgErrorFailed);
                                    signInButton.disabled = false;
                                    spinner.classList.remove('active');
                                }
                            });
                        });
                    </script>
                </body>
                </html>
                """.formatted(
                lang,
                csrfToken,
                csrfHeaderName,
                csrfParameterName,
                titleText,
                errorFailedText,
                errorUnsupportedText,
                successText,
                titleText,
                hasError ? "<div class=\"message error\">" + errorFailedText + "</div>" : "",
                hasLogout ? "<div class=\"message success\">" + logoutMsgText + "</div>" : "",
                buttonText,
                authenticatingText,
                footerText,
                optionsEndpointJs,
                loginEndpointJs,
                defaultRedirectJs
        );

        writer.write(html);
        writer.flush();
    }

    private String getCsrfToken(HttpServletRequest request) {
        CsrfToken token = resolveCsrf(request);
        return token != null ? token.getToken() : "";
    }

    private String getCsrfHeaderName(HttpServletRequest request) {
        CsrfToken token = resolveCsrf(request);
        return token != null ? token.getHeaderName() : "X-CSRF-TOKEN";
    }

    private String getCsrfParameterName(HttpServletRequest request) {
        CsrfToken token = resolveCsrf(request);
        return token != null ? token.getParameterName() : "_csrf";
    }

    private CsrfToken resolveCsrf(HttpServletRequest request) {
        CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        return token != null ? token : (CsrfToken) request.getAttribute("_csrf");
    }
}
