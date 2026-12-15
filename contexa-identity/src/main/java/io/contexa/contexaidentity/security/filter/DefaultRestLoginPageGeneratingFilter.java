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
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.context.MessageSource;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.io.PrintWriter;
import java.util.Locale;

@Slf4j
public class DefaultRestLoginPageGeneratingFilter extends OncePerRequestFilter {

    private String loginPageUrl = "/api/login";
    private MessageSource messageSource;
    private SignInPageLocale locale = new SignInPageLocale(null);

    public DefaultRestLoginPageGeneratingFilter(String loginPageUrl) {
        this.loginPageUrl = loginPageUrl;
    }

    public void setMessageSource(MessageSource messageSource) {
        this.messageSource = messageSource;
    }

    /** Where the application's locale resolver is found, so that this page speaks the language of the screens after it. */
    public void setLocaleSource(ApplicationContext context) {
        this.locale = new SignInPageLocale(context);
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

        boolean isLoginRequest = isLoginPageRequest(request);
        boolean isErrorRequest = isErrorRequest(request);

        if (isLoginRequest || isErrorRequest) {
            generateLoginPage(request, response);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean isLoginPageRequest(HttpServletRequest request) {
        if(!"GET".equalsIgnoreCase(request.getMethod())) return false;
        return matches(request, loginPageUrl);
    }

    private boolean isErrorRequest(HttpServletRequest request) {
        if (!"GET".equalsIgnoreCase(request.getMethod())) return false;
        return matches(request, loginPageUrl) && request.getParameter("error") != null;
    }

    private boolean matches(HttpServletRequest request, String url) {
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

        String errorMessage = request.getParameter("error");
        String logoutMessage = request.getParameter("logout");

        String csrfToken = getCsrfToken(request);
        String csrfHeaderName = getCsrfHeaderName(request);
        String csrfParameterName = getCsrfParameterName(request);

        String titleText = msg(request, "login.title", "Login");
        String usernamePlaceholder = msg(request, "login.username.placeholder", "Username or Email");
        String passwordPlaceholder = msg(request, "login.password.placeholder", "Password");
        String submitText = msg(request, "login.submit", "Login");
        String authenticatingText = msg(request, "login.authenticating", "Authenticating...");
        String footerText = msg(request, "login.footer", "REST API based authentication system");
        String errorInputText = msg(request, "login.error.input", "Please enter username and password.");
        String errorFailedText = msg(request, "login.error.failed", "Login failed: Please check your username or password.");
        String errorGenericText = msg(request, "login.error.generic", "Login failed.");
        String successText = msg(request, "login.success", "Login successful!");
        String logoutMsgText = msg(request, "login.logout.message", "You have been logged out.");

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
                        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; }
                        .container { max-width: 400px; margin: 50px auto; background: white; padding: 32px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
                        h1 { margin: 0 0 24px; font-size: 24px; color: #333; text-align: center; }
                        .message { padding: 12px; margin-bottom: 16px; border-radius: 6px; }
                        .message.error { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
                        .message.success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
                        .message.info { background: #d1ecf1; color: #0c5460; border: 1px solid #bee5eb; }
                        input { width: 100%%; padding: 12px; margin-bottom: 16px; border: 1px solid #ddd; border-radius: 6px; box-sizing: border-box; font-size: 14px; }
                        input:focus { outline: none; border-color: #007bff; }
                        button { width: 100%%; padding: 12px; background: #007bff; color: white; border: none; border-radius: 6px; font-size: 16px; cursor: pointer; }
                        button:hover { background: #0056b3; }
                        button:disabled { background: #6c757d; cursor: not-allowed; }
                        .form-footer { margin-top: 16px; text-align: center; font-size: 14px; color: #666; }
                        .spinner { display: none; text-align: center; margin-top: 8px; }
                        .spinner.active { display: block; }
                    </style>
                </head>
                <body>
                    <div class="container"
                         data-msg-error-input="%s"
                         data-msg-error-failed="%s"
                         data-msg-error-generic="%s"
                         data-msg-success="%s">
                        <h1>%s</h1>
                        <div id="message-area">
                            %s
                            %s
                        </div>
                        <div id="loginContainer" class="form">
                            <input type="text" id="username" placeholder="%s" required autofocus>
                            <input type="password" id="password" placeholder="%s" required>
                            <button type="button" id="loginButton">%s</button>
                            <div class="spinner" id="spinner">%s</div>
                        </div>
                        <div class="form-footer" id="form-footer">
                            %s
                        </div>
                    </div>

                    <script>
                        document.addEventListener('DOMContentLoaded', function() {
                            const container = document.querySelector('.container');
                            const messageArea = document.getElementById('message-area');
                            const loginButton = document.getElementById('loginButton');
                            const spinner = document.getElementById('spinner');
                            const formFooter = document.getElementById('form-footer');
                            const msgErrorInput = container.dataset.msgErrorInput;
                            const msgErrorFailed = container.dataset.msgErrorFailed;
                            const msgErrorGeneric = container.dataset.msgErrorGeneric;
                            const msgSuccess = container.dataset.msgSuccess;

                            // What the server or the network answers is written as text.
                            function showMessage(kind, text) {
                                const box = document.createElement('div');
                                box.className = 'message ' + kind;
                                box.textContent = text;
                                messageArea.replaceChildren(box);
                            }

                            function getCsrfToken() {
                                const meta = document.querySelector('meta[name="_csrf"]');
                                return meta ? meta.getAttribute('content') : null;
                            }

                            function getCsrfHeader() {
                                const meta = document.querySelector('meta[name="_csrf_header"]');
                                return meta ? meta.getAttribute('content') : 'X-CSRF-TOKEN';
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
                                    const csrfToken = getCsrfToken();
                                    const csrfHeaderName = getCsrfHeader();

                                    const headers = {
                                        'Content-Type': 'application/json'
                                    };

                                    if (csrfToken && csrfHeaderName) {
                                        headers[csrfHeaderName] = csrfToken;
                                    }

                                    const response = await fetch('%s', {
                                        method: 'POST',
                                        headers: headers,
                                        body: JSON.stringify({
                                            username: username,
                                            password: password
                                        })
                                    });

                                    if (!response.ok) {
                                        const errorData = await response.json().catch(() => ({ message: msgErrorFailed }));
                                        if ((errorData.error === 'CREDENTIALS_EXPIRED' || errorData.errorCode === 'CREDENTIALS_EXPIRED')
                                                && errorData.nextStepUrl) {
                                            // The password is right and has expired: on to the page that changes it.
                                            showMessage('error', errorData.message || msgErrorGeneric);
                                            setTimeout(() => {
                                                window.location.href = errorData.nextStepUrl;
                                            }, 800);
                                            return;
                                        }
                                        // the page says it in its own language: the answer carries its code, and its text is the server's
                                        const refusedHere = errorData.error === 'PRIMARY_AUTH_FAILED'
                                                || errorData.errorCode === 'PRIMARY_AUTH_FAILED'
                                                || errorData.error === 'AUTHENTICATION_FAILED'
                                                || errorData.errorCode === 'AUTHENTICATION_FAILED';
                                        showMessage('error', refusedHere ? msgErrorFailed : (errorData.message || msgErrorGeneric));
                                        loginButton.disabled = false;
                                        spinner.classList.remove('active');
                                        return;
                                    }

                                    const result = await response.json();

                                    showMessage('success', msgSuccess);
                                    const redirectUrl = result.redirectUrl || '%s/';
                                    setTimeout(() => {
                                        window.location.href = redirectUrl;
                                    }, 500);

                                } catch (error) {
                                    console.error('Login error:', error);

                                    showMessage('error', error.message);
                                    loginButton.disabled = false;
                                    spinner.classList.remove('active');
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
                titleText,
                errorInputText,
                errorFailedText,
                errorGenericText,
                successText,
                titleText,
                errorMessage != null ? "<div class=\"message error\">" + errorFailedText + "</div>" : "",
                logoutMessage != null ? "<div class=\"message success\">" + logoutMsgText + "</div>" : "",
                usernamePlaceholder,
                passwordPlaceholder,
                submitText,
                authenticatingText,
                footerText,
                // The page posts where the sign-in is taken: under the context path, as requests are matched.
                request.getContextPath() + loginPageUrl,
                request.getContextPath()
        );

        writer.write(html.replace("<html lang=\"en\">", "<html lang=\"" + SignInPageLocale.htmlLang(resolveLocale(request)) + "\">"));
        writer.flush();

    }

    private String getCsrfToken(HttpServletRequest request) {
        CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (token == null) {
            token = (CsrfToken) request.getAttribute("_csrf");
        }
        return (token != null) ? token.getToken() : "";
    }

    private String getCsrfHeaderName(HttpServletRequest request) {
        CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (token == null) {
            token = (CsrfToken) request.getAttribute("_csrf");
        }
        return (token != null) ? token.getHeaderName() : "X-CSRF-TOKEN";
    }

    private String getCsrfParameterName(HttpServletRequest request) {
        CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
        if (token == null) {
            token = (CsrfToken) request.getAttribute("_csrf");
        }
        return (token != null) ? token.getParameterName() : "_csrf";
    }

    public void setLoginPageUrl(String loginPageUrl) {
        this.loginPageUrl = loginPageUrl;
    }
}
