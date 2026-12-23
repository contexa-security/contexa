/**
 * Contexa MFA SDK - Unified JavaScript SDK for Multi-Factor Authentication
 *
 * Version: 2.1.0 (Zero Trust Global Interceptor)
 * License: Apache 2.0
 *
 * This SDK consolidates 8 legacy JavaScript files (1,871 lines) into a clean,
 * production-ready implementation that includes ONLY the features necessary
 * for MFA server integration.
 *
 * Key Changes from v1.0:
 * - Fixed OTT verification Content-Type (application/x-www-form-urlencoded)
 * - Added X-MFA-Step-Id header support
 * - Expanded terminal states from 3 to 8 (matching server)
 * - Added session restoration (restoreFromSession)
 * - Added user action state helpers (isWaitingForUserAction, isProcessing)
 * - Complete state transition rules matching server State Machine
 *
 * Usage:
 *   const mfa = new ContexaMFA.Client();
 *   await mfa.init();
 *   await mfa.selectFactor('MFA_OTT');
 *   await mfa.verifyOtt('123456');
 *   await mfa.verifyPasskey();
 *
 * @module ContexaMFA
 */

(function(window) {
    'use strict';

    // Authentication results are stored here. It has to exist before the first result arrives, otherwise
    // the memory token persistence silently drops the issued tokens.
    window.TokenMemory = window.TokenMemory || { accessToken: null, refreshToken: null };

    const SDK_VERSION = '2.2.0';

    /**
     * Bundled i18n strings for user-facing texts the SDK renders directly
     * (the response-blocked page). Auto-selected by navigator.language.
     */
    const __ContexaMfaI18n = (function() {
        const messages = {
            en: {
                blockedTitle: 'Contexa - Access Blocked',
                blockedHeading: 'Access blocked by security policy',
                blockedDescLine1: 'Your session response was forcibly terminated by AI security analysis.',
                blockedDescLine2: 'If this is legitimate access, please contact your administrator.',
                blockedHomeButton: 'Go to Home',
                loginFailed: 'Login failed: please check username or password.',
                ottVerifyFailed: 'OTT verification failed',
                passkeyOptionsFailed: 'Failed to get passkey options',
                passkeyVerifyFailed: 'Passkey verification failed'
            },
            ko: {
                blockedTitle: 'Contexa - 접근 차단',
                blockedHeading: '보안 정책에 의해 접근이 차단되었습니다',
                blockedDescLine1: 'AI 보안 분석에 의해 현재 세션의 응답이 강제 종료되었습니다.',
                blockedDescLine2: '정상적인 접근이라면 관리자에게 문의해 주세요.',
                blockedHomeButton: '홈으로 이동',
                loginFailed: '로그인 실패: 아이디 또는 비밀번호를 확인하세요.',
                ottVerifyFailed: 'OTT 인증에 실패했습니다',
                passkeyOptionsFailed: 'Passkey 옵션을 가져오지 못했습니다',
                passkeyVerifyFailed: 'Passkey 인증에 실패했습니다'
            }
        };
        const lang = ((typeof navigator !== 'undefined' && navigator.language) || 'en')
                .slice(0, 2).toLowerCase();
        return messages[lang] || messages.en;
    })();


    /**
     * Custom error class containing the full server response
     */
    class MFAError extends Error {
        constructor(message, response = null, status = null) {
            super(message);
            this.name = 'MFAError';
            this.response = response;
            this.status = status;
        }
    }


    const ContexaMFAUtils = {
        /**
         * Retrieve CSRF token
         */
        getCsrfToken() {
            const meta = document.querySelector('meta[name="_csrf"]');
            return meta ? meta.getAttribute('content') : null;
        },

        /**
         * Retrieve CSRF header name
         */
        getCsrfHeader() {
            const meta = document.querySelector('meta[name="_csrf_header"]');
            return meta ? meta.getAttribute('content') : 'X-CSRF-TOKEN';
        },

        /**
         * Create or retrieve Device ID
         */
        getDeviceId() {
            const storageKey = 'deviceId';
            let deviceId = localStorage.getItem(storageKey);

            if (!deviceId) {
                deviceId = crypto.randomUUID();
                localStorage.setItem(storageKey, deviceId);
            }

            return deviceId;
        },

        /**
         * Convert Base64URL to ArrayBuffer (required by WebAuthn)
         */
        base64UrlToArrayBuffer(base64Url) {
            if (!base64Url) return new ArrayBuffer(0);

            const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
            const padding = '='.repeat((4 - (base64.length % 4)) % 4);
            const base64Padded = base64 + padding;

            const binaryString = atob(base64Padded);
            const bytes = new Uint8Array(binaryString.length);

            for (let i = 0; i < binaryString.length; i++) {
                bytes[i] = binaryString.charCodeAt(i);
            }

            return bytes.buffer;
        },

        /**
         * Convert ArrayBuffer to Base64URL (required by WebAuthn)
         */
        arrayBufferToBase64Url(buffer) {
            if (!buffer) return '';

            const bytes = new Uint8Array(buffer);
            let binaryString = '';

            for (let i = 0; i < bytes.length; i++) {
                binaryString += String.fromCharCode(bytes[i]);
            }

            const base64 = btoa(binaryString);
            return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
        },

        /**
         * Build common fetch headers, X-MFA-Step-Id included
         */
        createHeaders(options = {}) {
            const contentType = options.contentType || 'application/json';
            const mfaSessionId = options.mfaSessionId || sessionStorage.getItem('mfaSessionId');
            const stepId = options.stepId || sessionStorage.getItem('currentMfaStepId');

            const headers = {
                'Accept': 'application/json',
                'Content-Type': contentType,
                'X-Device-Id': this.getDeviceId(),
                ...options.additionalHeaders
            };

            if (stepId) {
                headers['X-MFA-Step-Id'] = stepId;
            }

            if (mfaSessionId) {
                headers['X-MFA-Session-Id'] = mfaSessionId;
            }

            const csrfToken = this.getCsrfToken();
            const csrfHeader = this.getCsrfHeader();
            if (csrfToken && csrfHeader) {
                headers[csrfHeader] = csrfToken;
            }

            return headers;
        },

        /**
         * Logging utility
         */
        /** A copy of a server answer without its tokens, for the console. */
        redact(data) {
            if (!data || typeof data !== 'object' || data instanceof Error) {
                return data;
            }
            const copy = Array.isArray(data) ? data.slice() : Object.assign({}, data);
            ['accessToken', 'refreshToken', 'idToken', 'csrfToken'].forEach(function(key) {
                if (copy[key]) {
                    copy[key] = '<redacted>';
                }
            });
            return copy;
        },

        /**
         * Takes the CSRF token a completed sign-in answers with. Signing in replaced the token the page was given, so a
         * page that stays open after a script sign-in sent its next POST (sign-out, refresh) with the old one.
         */
        adoptCsrfToken(result) {
            if (!result || !result.csrfToken) {
                return;
            }
            const setMeta = function(name, value) {
                if (!value) {
                    return;
                }
                let meta = document.querySelector('meta[name="' + name + '"]');
                if (!meta) {
                    meta = document.createElement('meta');
                    meta.setAttribute('name', name);
                    document.head.appendChild(meta);
                }
                meta.setAttribute('content', value);
            };
            setMeta('_csrf', result.csrfToken);
            setMeta('_csrf_header', result.csrfHeader);
            setMeta('_csrf_parameter', result.csrfParameter);
            const parameter = result.csrfParameter || '_csrf';
            document.querySelectorAll('input[type="hidden"][name="' + parameter + '"]').forEach(function(input) {
                input.value = result.csrfToken;
            });
        },

        log(message, type = 'info', data = null) {
            const prefix = `[Contexa MFA SDK v${SDK_VERSION}]`;
            if (data) {
                console[type](prefix, message, ContexaMFAUtils.redact(data));
            } else {
                console[type](prefix, message);
            }
        },

        renderResponseBlockedPage() {
            document.documentElement.innerHTML = `
                <head>
                    <meta charset="UTF-8">
                    <meta name="viewport" content="width=device-width, initial-scale=1.0">
                    <title>${__ContexaMfaI18n.blockedTitle}</title>
                    <style>
                        * { margin: 0; padding: 0; box-sizing: border-box; }
                        body {
                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
                            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                            min-height: 100vh;
                            display: flex;
                            align-items: center;
                            justify-content: center;
                            padding: 20px;
                        }
                        .card {
                            background: white;
                            border-radius: 16px;
                            box-shadow: 0 20px 60px rgba(0,0,0,0.15);
                            padding: 48px 40px;
                            max-width: 480px;
                            width: 100%;
                            text-align: center;
                        }
                        .icon { font-size: 64px; margin-bottom: 24px; }
                        h1 { color: #1a1a2e; font-size: 22px; font-weight: 800; margin-bottom: 12px; }
                        .desc { color: #555; font-size: 15px; line-height: 1.7; margin-bottom: 32px; }
                        .btn {
                            display: inline-block;
                            padding: 14px 40px;
                            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                            color: white;
                            border: none;
                            border-radius: 10px;
                            font-size: 16px;
                            font-weight: 700;
                            text-decoration: none;
                            cursor: pointer;
                            transition: transform 0.2s, box-shadow 0.2s;
                        }
                        .btn:hover { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(102,126,234,0.4); }
                        .footer { margin-top: 24px; font-size: 12px; color: #999; }
                    </style>
                </head>
                <body>
                    <div class="card">
                        <div class="icon">&#128721;</div>
                        <h1>${__ContexaMfaI18n.blockedHeading}</h1>
                        <p class="desc">
                            ${__ContexaMfaI18n.blockedDescLine1}<br>
                            ${__ContexaMfaI18n.blockedDescLine2}
                        </p>
                        <a class="btn" href="/">${__ContexaMfaI18n.blockedHomeButton}</a>
                        <div class="footer">Contexa AI Native Zero Trust Security Platform</div>
                    </div>
                </body>
            `;
        }
    };


    class MfaStateTracker {
        constructor() {
            this.currentState = null;
            this.sessionId = null;
            this.stateMetadata = {};
            this.lastUpdate = null;

            this.validTransitions = {
                'NONE': ['PRIMARY_AUTHENTICATION_COMPLETED'],
                'PRIMARY_AUTHENTICATION_COMPLETED': [
                    'MFA_NOT_REQUIRED',
                    'AWAITING_FACTOR_SELECTION',
                    'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION',  // INITIATE_CHALLENGE_AUTO
                    'MFA_SYSTEM_ERROR'
                ],
                'AWAITING_FACTOR_SELECTION': [
                    'AWAITING_FACTOR_CHALLENGE_INITIATION',
                    'MFA_CANCELLED',
                    'MFA_SESSION_EXPIRED',
                    'MFA_SYSTEM_ERROR'
                ],
                'AWAITING_FACTOR_CHALLENGE_INITIATION': [
                    'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION',
                    'MFA_CANCELLED',
                    'MFA_SESSION_EXPIRED',
                    'MFA_SYSTEM_ERROR'
                ],
                'FACTOR_CHALLENGE_INITIATED': [
                    'MFA_SYSTEM_ERROR'
                ],
                'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION': [
                    'FACTOR_VERIFICATION_PENDING',
                    'AWAITING_FACTOR_SELECTION',  // CHALLENGE_TIMEOUT
                    'MFA_CANCELLED',
                    'MFA_SESSION_EXPIRED'
                ],
                'FACTOR_VERIFICATION_PENDING': [
                    'FACTOR_VERIFICATION_COMPLETED',
                    'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION',
                    'MFA_RETRY_LIMIT_EXCEEDED',
                    'MFA_SYSTEM_ERROR'
                ],
                'FACTOR_VERIFICATION_COMPLETED': [
                    'ALL_FACTORS_COMPLETED',
                    'AWAITING_FACTOR_SELECTION',
                    'AWAITING_FACTOR_CHALLENGE_INITIATION',
                    'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION'  // INITIATE_CHALLENGE_AUTO
                ],
                'ALL_FACTORS_COMPLETED': ['MFA_SUCCESSFUL'],
                'MFA_RETRY_LIMIT_EXCEEDED': ['MFA_FAILED_TERMINAL']
            };
        }

        /**
         * Update state machine state from server response
         */
        updateFromServerResponse(response) {
            if (!response) return;

            const previousState = this.currentState;

            if (response.stateMachine) {
                const sm = response.stateMachine;
                this.currentState = sm.currentState;
                this.sessionId = sm.sessionId || this.sessionId;
                this.stateMetadata = sm.stateMetadata || {};
            }

            if (response.currentState) {
                this.currentState = response.currentState;
            }

            if (response.mfaSessionId) {
                this.sessionId = response.mfaSessionId;
            }

            this.lastUpdate = new Date();

            this.saveToSession();

            if (previousState && previousState !== this.currentState) {
                ContexaMFAUtils.log(`State updated: ${previousState} → ${this.currentState}`, 'debug');
            }
        }

        /**
         * Validate whether transition to a given state is allowed
         */
        canTransitionTo(targetState) {
            if (!this.currentState) return true;

            const validTargets = this.validTransitions[this.currentState];
            if (!validTargets) return false;

            return validTargets.includes(targetState);
        }

        /**
         * Verify terminal state (all eight terminal states)
         * Aligned exactly with server-side MfaState.isTerminal()
         */
        isTerminalState(state = this.currentState) {
            const terminalStates = [
                'MFA_SUCCESSFUL',
                'MFA_NOT_REQUIRED',
                'MFA_FAILED_TERMINAL',
                'MFA_CANCELLED',
                'MFA_SESSION_EXPIRED',
                'MFA_SESSION_INVALIDATED',
                'MFA_RETRY_LIMIT_EXCEEDED',
                'MFA_SYSTEM_ERROR'
            ];
            return terminalStates.includes(state);
        }

        /**
         * Check waiting-for-user-action state
         * Aligned with server-side MfaState.isWaitingForUserAction()
         */
        isWaitingForUserAction() {
            return this.currentState === 'AWAITING_FACTOR_SELECTION' ||
                this.currentState === 'FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION';
        }

        /**
         * Check in-progress state
         * Synchronized with server MfaState.isProcessing()
         */
        isProcessing() {
            return this.currentState === 'AWAITING_FACTOR_CHALLENGE_INITIATION' ||
                this.currentState === 'FACTOR_CHALLENGE_INITIATED' ||
                this.currentState === 'FACTOR_VERIFICATION_PENDING';
        }

        /**
         * Persist to session
         */
        saveToSession() {
            try {
                const data = {
                    currentState: this.currentState,
                    sessionId: this.sessionId,
                    stateMetadata: this.stateMetadata,
                    lastUpdate: this.lastUpdate ? this.lastUpdate.toISOString() : null
                };
                sessionStorage.setItem('mfaStateTracker', JSON.stringify(data));

                if (this.sessionId) {
                    sessionStorage.setItem('mfaSessionId', this.sessionId);
                }
                if (this.currentState) {
                    sessionStorage.setItem('currentMfaState', this.currentState);
                }
            } catch (error) {
                ContexaMFAUtils.log('Failed to save state to session storage', 'error', error);
            }
        }

        /**
         * Restore from session
         */
        restoreFromSession() {
            try {
                const stored = sessionStorage.getItem('mfaStateTracker');
                if (stored) {
                    const data = JSON.parse(stored);
                    this.currentState = data.currentState;
                    this.sessionId = data.sessionId;
                    this.stateMetadata = data.stateMetadata || {};
                    this.lastUpdate = data.lastUpdate ? new Date(data.lastUpdate) : null;

                    ContexaMFAUtils.log(`State restored from session: ${this.currentState}`, 'debug');
                    return true;
                }
            } catch (error) {
                ContexaMFAUtils.log('Failed to restore state from session storage', 'error', error);
            }
            return false;
        }

        /**
         * Reset state
         */
        reset() {
            this.currentState = null;
            this.sessionId = null;
            this.stateMetadata = {};
            this.lastUpdate = null;
            sessionStorage.removeItem('mfaStateTracker');
            sessionStorage.removeItem('mfaSessionId');
            sessionStorage.removeItem('currentMfaState');
            sessionStorage.removeItem('currentMfaFactor');
            sessionStorage.removeItem('currentMfaStepId');
            sessionStorage.removeItem('mfaUsername');
        }
    }


    const ContexaMFAApiClient = {
        endpoints: {},
        initialized: false,
        configUrl: '/contexa/api/mfa/config',

        /**
         * Initialize SDK - load endpoint configuration from the server
         *
         * Multi-MFA support: /contexa/api/mfa/config returns URL settings matching the current MFA session Flow.
         * The Flow is identified by the MFA_SID cookie.
         *
         * @param {Object} [options] - Initialization options
         * @param {string} [options.configUrl] - Config endpoint URL (default: /contexa/api/mfa/config)
         */
        async init(options) {
            if (this.initialized) return;

            if (options && options.configUrl) {
                this.configUrl = options.configUrl;
            }

            if (window.__MFA_CONFIG__) {
                this.endpoints = window.__MFA_CONFIG__;
                this.initialized = true;
                return;
            }

            try {
                const response = await fetch(this.configUrl, {
                    method: 'GET',
                    headers: ContexaMFAUtils.createHeaders()
                });

                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({}));
                    throw new MFAError(
                        errorData.message || `Failed to load MFA configuration: ${response.status}`,
                        errorData,
                        response.status
                    );
                }

                this.endpoints = await response.json();
                this.initialized = true;
            } catch (error) {
                this.endpoints = this._getDefaultEndpoints();
                this.initialized = true;
            }
        },

        /**
         * Default endpoint configuration (fallback - used only when the server is unreachable)
         *
         * During normal operation, /contexa/api/mfa/config supplies dynamic per-Flow URLs.
         * This fallback is only used in extreme situations when the server does not respond,
         * server-supplied configuration always takes precedence in Multi-MFA environments.
         */
        _getDefaultEndpoints() {
            var cfg = window.__MFA_CONFIG__;
            var prefix = (cfg && cfg.urlPrefix) ? cfg.urlPrefix : '';
            return {
                primary: {
                    restLoginProcessing: prefix + '/api/login',
                    formLoginProcessing: prefix + '/mfa/login'
                },
                ott: {
                    loginProcessing: prefix + '/login/mfa-ott'
                },
                passkey: {
                    loginProcessing: prefix + '/login/mfa-webauthn'
                },
                api: {
                    selectFactor: prefix + '/mfa/select-factor',
                    requestOttCode: prefix + '/mfa/request-ott-code',
                    config: '/contexa/api/mfa/config',
                    logout: prefix + '/logout'
                },
                webauthn: {
                    assertionOptions: prefix + '/webauthn/authenticate/options',
                    assertionVerify: prefix + '/login/webauthn'
                }
            };
        },

        /**
         * Primary authentication: username/password login
         * Method intended for REST-API-based SPA clients
         *
         * @param {string} username - username
         * @param {string} password - password
         * @returns {Promise<Object>} Login result
         *   - mfaRequired: Whether MFA is required
         *   - nextStepUrl: Next-step URL (when MFA is required)
         *   - success: Login success flag (when MFA is not required)
         *
         * @example
         * const mfa = new ContexaMFA.Client();
         * try {
         *     const result = await mfa.login('username', 'password');
         *     if (result.mfaRequired) {
         *         // MFA required: navigate to the next step
         *         window.location.href = result.nextStepUrl;
         *     } else {
         *         // Login succeeded: navigate to home
         *         window.location.href = '/home';
         *     }
         * } catch (error) {
         *     console.error('Login failed:', error);
         * }
         */
        async login(username, password) {
            await this.init();

            const response = await fetch(this.endpoints.primary.restLoginProcessing, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders(),
                body: JSON.stringify({
                    username: username,
                    password: password
                })
            });

            if (!response.ok) {
                const errorData = await response.json();
                throw new MFAError(
                    errorData.message || `Login failed: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            const result = await response.json();

            if (result.status === 'MFA_REQUIRED_SELECT_FACTOR' ||
                result.status === 'MFA_REQUIRED') {
                sessionStorage.setItem('mfaUsername', username);
                sessionStorage.setItem('mfaSessionId', result.mfaSessionId);
                this.state = 'MFA_REQUIRED';
                const message = result.message || 'MFA required';
                ContexaMFAUtils.log(`Primary authentication successful: ${message}`, 'info', result);
            } else if (result.status === 'MFA_COMPLETED') {
                this.state = 'AUTHENTICATED';
                const message = result.message || 'Login successful';
                ContexaMFAUtils.log(`${message} (MFA completed, tokens issued)`, 'info', result);
            } else {
                this.state = 'AUTHENTICATED';
                const message = result.message || 'Login successful';
                ContexaMFAUtils.log(`${message}`, 'info', result);
            }

            ContexaMFAUtils.adoptCsrfToken(result);
            if (result.status === 'MFA_COMPLETED' && this.owner) {
                // Completed at the password step (no factor was needed): its tokens are kept as a completed factor's.
                this.owner.handleAuthenticationResult(result);
            }

            return result;
        },

        /**
         * Primary authentication: Form login (talks to MfaFormAuthenticationFilter)
         *
         * Method for Form-based MFA authentication.
         * Sends application/x-www-form-urlencoded payloads to MfaFormAuthenticationFilter.
         *
         * @param {string} username - username
         * @param {string} password - password
         * @returns {Promise<Object>} Login result
         *   - mfaRequired: Whether MFA is required
         *   - nextStepUrl: Next-step URL (when MFA is required)
         *   - success: Login success flag (when MFA is not required)
         *
         * @example
         * const mfa = new ContexaMFA.Client();
         * try {
         *     const result = await mfa.apiClient.loginForm('username', 'password');
         *     if (result.status === 'MFA_REQUIRED_SELECT_FACTOR') {
         *         window.location.href = result.nextStepUrl;
         *     } else {
         *         window.location.href = '/home';
         *     }
         * } catch (error) {
         *     console.error('Login failed:', error);
         * }
         */
        async loginForm(username, password) {
            await this.init();

            const formData = new URLSearchParams();
            formData.append('username', username);
            formData.append('password', password);

            const csrfToken = ContexaMFAUtils.getCsrfToken();
            if (csrfToken) {
                const csrfParamName = document.querySelector('meta[name="_csrf_parameter"]')?.content || '_csrf';
                formData.append(csrfParamName, csrfToken);
            }

            const response = await fetch(this.endpoints.primary.formLoginProcessing, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders({
                    contentType: 'application/x-www-form-urlencoded'
                }),
                body: formData.toString()
            });

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({ message: __ContexaMfaI18n.loginFailed }));
                throw new MFAError(
                    errorData.message || `Login failed: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            const result = await response.json();

            if (result.status === 'MFA_REQUIRED_SELECT_FACTOR' ||
                result.status === 'MFA_REQUIRED') {
                sessionStorage.setItem('mfaUsername', username);
                sessionStorage.setItem('mfaSessionId', result.mfaSessionId);
                this.state = 'MFA_REQUIRED';
                const message = result.message || 'MFA required';
                ContexaMFAUtils.log(`Primary authentication successful (Form): ${message}`, 'info', result);
            } else if (result.status === 'MFA_COMPLETED') {
                this.state = 'AUTHENTICATED';
                const message = result.message || 'Login successful';
                ContexaMFAUtils.log(`${message} (MFA completed, tokens issued)`, 'info', result);
            } else {
                this.state = 'AUTHENTICATED';
                const message = result.message || 'Login successful';
                ContexaMFAUtils.log(`${message}`, 'info', result);
            }

            ContexaMFAUtils.adoptCsrfToken(result);
            if (result.status === 'MFA_COMPLETED' && this.owner) {
                // Completed at the password step (no factor was needed): its tokens are kept as a completed factor's.
                this.owner.handleAuthenticationResult(result);
            }

            return result;
        },

        /**
         * Select factor
         * @param {string} factorType - Factor to select
         * @param {Object} [options] - Selection options
         * @param {boolean} [options.registerPasskeyAfterMfa] - Ask to be sent to passkey registration
         *        once the MFA flow completes (honored together with the email OTT factor only)
         */
        async selectFactor(factorType, options = {}) {
            await this.init();
            const normalizedFactorType = factorType === 'OTT' ? 'MFA_OTT' : factorType;
            const body = {
                factorType: normalizedFactorType,
                username: sessionStorage.getItem('mfaUsername')
            };
            if (options && options.registerPasskeyAfterMfa === true) {
                body.registerPasskeyAfterMfa = true;
            }

            const response = await fetch(this.endpoints.api.selectFactor, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders(),
                body: JSON.stringify(body)
            });

            if (!response.ok) {
                const errorData = await response.json();
                throw new MFAError(
                    errorData.message || `Failed to select factor: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            return await response.json();
        },

        /**
         * Request OTT code resend
         */
        async requestOttCode() {
            await this.init();
            const username = sessionStorage.getItem('mfaUsername');
            const generationEndpoint = (this.endpoints.ott && this.endpoints.ott.codeGeneration)
                || this.endpoints.api.requestOttCode;
            const usesGenerationFilter = generationEndpoint !== this.endpoints.api.requestOttCode
                || generationEndpoint.indexOf('/generate') >= 0;
            const headers = ContexaMFAUtils.createHeaders({
                contentType: usesGenerationFilter ? 'application/x-www-form-urlencoded' : 'application/json'
            });
            const body = usesGenerationFilter
                ? new URLSearchParams({ username: username || '' }).toString()
                : JSON.stringify({ username: username });

            const response = await fetch(generationEndpoint, {
                method: 'POST',
                headers: headers,
                body: body
            });

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({}));
                throw new MFAError(
                    errorData.message || `Failed to request OTT code: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            const contentType = response.headers.get('Content-Type') || '';
            if (contentType.indexOf('application/json') >= 0) {
                return await response.json();
            }

            return {
                status: 'CODE_REQUESTED',
                redirectUrl: response.url || null
            };
        },

        /**
         * OTT code verification (form-encoded Content-Type)
         *
         * CRITICAL: Spring Security oneTimeTokenLogin()
         * requires application/x-www-form-urlencoded format
         */
        async verifyOtt(code, username) {
            await this.init();

            const formData = new URLSearchParams();
            formData.append('username', username || sessionStorage.getItem('mfaUsername'));
            formData.append('token', code);

            const csrfToken = ContexaMFAUtils.getCsrfToken();
            if (csrfToken) {
                formData.append('_csrf', csrfToken);
            }

            const response = await fetch(this.endpoints.ott.loginProcessing, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders({
                    contentType: 'application/x-www-form-urlencoded'
                }),
                body: formData.toString()
            });

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({ message: __ContexaMfaI18n.ottVerifyFailed }));
                throw new MFAError(
                    errorData.message || `OTT verification failed: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            return await response.json();
        },

        /**
         * Retrieve Passkey assertion options
         * ⭐ Uses Spring Security 6.4+ standard endpoint
         */
        async getPasskeyOptions() {
            await this.init();

            const response = await fetch(this.endpoints.webauthn.assertionOptions, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders()
            });

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({ message: __ContexaMfaI18n.passkeyOptionsFailed }));
                throw new MFAError(
                    errorData.message || `Failed to get passkey options: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            return await response.json();
        },

        /**
         * Perform Passkey authentication
         * ⭐ Uses Spring Security 6.4+ standard endpoint
         */
        async verifyPasskey(publicKeyCredential) {
            await this.init();

            const response = await fetch(this.endpoints.webauthn.assertionVerify, {
                method: 'POST',
                headers: ContexaMFAUtils.createHeaders(),
                body: JSON.stringify(publicKeyCredential)
            });

            if (!response.ok) {
                const errorData = await response.json().catch(() => ({ message: __ContexaMfaI18n.passkeyVerifyFailed }));
                throw new MFAError(
                    errorData.message || `Passkey verification failed: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            return await response.json();
        },

        /**
         * Logout - Server-side token invalidation and session cleanup
         *
         * Sends POST to /logout with Authorization and X-Refresh-Token headers.
         * Server CompositeLogoutHandler processes:
         *   - SessionLogoutStrategy: session invalidation, CSRF cleanup
         *   - OAuth2LogoutStrategy: refresh/access token invalidation via OAuth2AuthorizationService
         *
         * @returns {Promise<Object>} Logout result with status field
         *
         * @example
         * const mfa = new ContexaMFA.Client();
         * try {
         *     const result = await mfa.logout();
         *     // result.status === 'LOGGED_OUT'
         *     window.location.href = '/loginForm';
         * } catch (error) {
         *     console.error('Logout failed:', error);
         * }
         */
        async logout() {
            await this.init();

            const authMode = localStorage.getItem('authMode') || 'header';
            const headers = ContexaMFAUtils.createHeaders();

            if (authMode === 'header' || authMode === 'header_cookie') {
                if (window.TokenMemory && window.TokenMemory.accessToken) {
                    headers['Authorization'] = `Bearer ${window.TokenMemory.accessToken}`;
                }
                if (window.TokenMemory && window.TokenMemory.refreshToken) {
                    headers['X-Refresh-Token'] = window.TokenMemory.refreshToken;
                }
            }

            const logoutUrl = this.endpoints.api?.logout || '/logout';

            const response = await fetch(logoutUrl, {
                method: 'POST',
                credentials: 'same-origin',
                headers: headers
            });

            if (!response.ok && response.status !== 204) {
                const errorData = await response.json().catch(() => ({}));
                throw new MFAError(
                    errorData.message || `Logout failed: ${response.status}`,
                    errorData,
                    response.status
                );
            }

            return await response.json().catch(() => ({ status: 'LOGGED_OUT' }));
        }
    };


    /**
     * Token persistence storage key constants
     */
    const TOKEN_STORAGE_KEYS = {
        ACCESS_TOKEN: 'contexa_access_token',
        REFRESH_TOKEN: 'contexa_refresh_token',
        EXPIRES_AT: 'contexa_expires_at',
        REFRESH_EXPIRES_AT: 'contexa_refresh_expires_at'
    };

    class ContexaMFAClient {
        /**
         * @param {Object} options
         * @param {boolean} [options.autoInit=true] - Auto-restore MFA session state
         * @param {boolean} [options.autoRedirect=true] - Auto-redirect on MFA challenge
         * @param {'memory'|'localStorage'|'sessionStorage'} [options.tokenPersistence='memory']
         *        Token storage strategy:
         *        - 'memory': window.TokenMemory only (default, most secure, lost on page refresh)
         *        - 'localStorage': persist tokens across sessions (opt-in, XSS risk - use with CSP)
         *        - 'sessionStorage': persist tokens within tab session (moderate security)
         */
        constructor(options = {}) {
            this.stateTracker = new MfaStateTracker();
            this.apiClient = ContexaMFAApiClient;
            // The client the page made: the API client hands it what a completed password step answers.
            ContexaMFAApiClient.owner = this;
            this.options = {
                autoInit: true,
                autoRedirect: true,
                tokenPersistence: 'memory',
                ...options
            };
            this.context = null;

            if (this.options.attachAuthorization) {
                window.__CONTEXA_ATTACH_AUTHORIZATION = true;
            }

            if (this.options.autoInit) {
                this.stateTracker.restoreFromSession();
                this._restoreTokensFromStorage();
            }
        }

        /**
         * Initialize SDK
         * @param {Object} [options] - Initialization options
         * @param {string} [options.configUrl] - Config endpoint URL (per-Flow configuration in Multi-MFA)
         */
        async init(options) {
            await this.apiClient.init(options);
            ContexaMFAUtils.log('MFA SDK initialized', 'info');
        }

        _restoreTokensFromStorage() {
            const persistence = (this.options.tokenPersistence || 'memory').toLowerCase();
            if (persistence === 'memory') return;

            const storage = persistence === 'localstorage' ? localStorage : sessionStorage;
            const accessToken = storage.getItem(TOKEN_STORAGE_KEYS.ACCESS_TOKEN);
            const refreshToken = storage.getItem(TOKEN_STORAGE_KEYS.REFRESH_TOKEN);

            if (accessToken) {
                if (!window.TokenMemory) {
                    window.TokenMemory = { accessToken: null, refreshToken: null };
                }
                window.TokenMemory.accessToken = accessToken;
                if (refreshToken) {
                    window.TokenMemory.refreshToken = refreshToken;
                }
                const expiresAt = Number(storage.getItem(TOKEN_STORAGE_KEYS.EXPIRES_AT));
                if (expiresAt) {
                    window.TokenMemory.expiresAt = expiresAt;
                }
            }
        }

        /**
         * Select factor (High-level API)
         *
         * Note: autoRedirect logic removed (prevents race condition)
         * Caller must inspect result and redirect explicitly
         */
        async selectFactor(factorType, options = {}) {
            try {
                const result = await this.apiClient.selectFactor(factorType, options);
                this.stateTracker.updateFromServerResponse(result);

                if (result.nextStepId) {
                    sessionStorage.setItem('currentMfaStepId', result.nextStepId);
                }

                if (result.nextFactorType) {
                    sessionStorage.setItem('currentMfaFactor', result.nextFactorType);
                }

                return result;
            } catch (error) {
                const errorMsg = error.response?.message || 'Factor selection failed';
                ContexaMFAUtils.log(`${errorMsg}`, 'error', error);
                throw error;
            }
        }

        /**
         * OTT verification (High-level API)
         *
         * Note: autoRedirect logic removed (prevents race condition)
         * Caller must inspect result and redirect explicitly
         */
        async verifyOtt(code, username = null) {
            try {
                const result = await this.apiClient.verifyOtt(code, username);
                this.stateTracker.updateFromServerResponse(result);

                this.handleAuthenticationResult(result);

                if (result.nextStepId) {
                    sessionStorage.setItem('currentMfaStepId', result.nextStepId);
                }

                if (result.nextFactorType) {
                    sessionStorage.setItem('currentMfaFactor', result.nextFactorType);
                }

                return result;
            } catch (error) {
                const errorMsg = error.response?.message || 'OTT verification failed';
                ContexaMFAUtils.log(`${errorMsg}`, 'error', error);
                throw error;
            }
        }

        /**
         * Passkey authentication (High-level API)
         *
         * Follows the standard Spring Security WebAuthn flow; MfaFactorProcessingSuccessHandler
         * handles state machine integration automatically.
         *
         * Flow:
         * 1. POST /webauthn/authenticate/options - request assertion options
         * 2. navigator.credentials.get() - browser biometric authentication
         * 3. POST /login/webauthn - WebAuthnAuthenticationFilter processing
         * 4. Invoke MfaFactorProcessingSuccessHandler:
         *    - Sends FACTOR_VERIFIED_SUCCESS event to the state machine
         *    - Runs DETERMINE_NEXT_FACTOR
         *    - Issues OAuth2 token (when needed)
         *    - Resolves redirectUrl (next factor or final success URL)
         * 5. SDK receives redirectUrl and navigates
         *
         * Note: Because MfaFactorProcessingSuccessHandler completes all state machine processing,
         *       the SDK does not need a separate notifyFactorComplete() call.
         */
        async verifyPasskey() {
            try {
                ContexaMFAUtils.log('Starting Spring Security WebAuthn authentication flow...', 'debug');

                const csrfToken = document.querySelector('meta[name="_csrf"]')?.content;
                const csrfHeaderName = document.querySelector('meta[name="_csrf_header"]')?.content;
                const headers = csrfToken && csrfHeaderName ? { [csrfHeaderName]: csrfToken } : {};

                const contextPath = this.apiClient.contextPath || '';
                const result = await this.performWebAuthnAuthentication(headers, contextPath);

                ContexaMFAUtils.log(`Spring Security authentication completed.`, 'debug');
                ContexaMFAUtils.log(`Status: ${result.status}, RedirectUrl: ${result.redirectUrl || result.nextStepUrl}`, 'debug');

                this.stateTracker.updateFromServerResponse(result);

                this.handleAuthenticationResult(result);

                return result;
            } catch (error) {
                const errorMsg = error.response?.message || error.message || 'Passkey verification failed';
                ContexaMFAUtils.log(`Passkey verification failed: ${errorMsg}`, 'error', error);
                throw error;
            }
        }

        /**
         * Execute the Spring Security WebAuthn authentication flow
         *
         * Follows the Spring Security webauthn.js logic but removes the automatic redirect
         * so the SDK retains control of the MFA flow.
         *
         * @param {Object} headers - CSRF headers
         * @param {string} contextPath - application context path
         * @returns {Promise<Object>} MfaFactorProcessingSuccessHandler response
         *
         * @see org.springframework.security.web.authentication.ui.DefaultLoginPageGeneratingFilter
         * @see webauthn.js authenticate() function
         */
        async performWebAuthnAuthentication(headers, contextPath) {
            ContexaMFAUtils.log('Requesting assertion options...', 'debug');

            await this.apiClient.init();

            const assertionOptionsUrl = this.apiClient.endpoints.webauthn?.assertionOptions || `${contextPath}/webauthn/authenticate/options`;
            const optionsResponse = await fetch(assertionOptionsUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    ...headers
                }
            });

            if (!optionsResponse.ok) {
                throw new Error(`Failed to fetch assertion options: HTTP ${optionsResponse.status}`);
            }

            const options = await optionsResponse.json();

            const decodedAllowCredentials = !options.allowCredentials ? [] :
                options.allowCredentials.map(cred => ({
                    ...cred,
                    id: ContexaMFAUtils.base64UrlToArrayBuffer(cred.id)
                }));

            const decodedOptions = {
                ...options,
                allowCredentials: decodedAllowCredentials,
                challenge: ContexaMFAUtils.base64UrlToArrayBuffer(options.challenge)
            };

            ContexaMFAUtils.log('Starting WebAuthn ceremony (user authentication)...', 'debug');
            const credential = await navigator.credentials.get({
                publicKey: decodedOptions
            });

            if (!credential) {
                throw new Error('WebAuthn authentication cancelled or failed');
            }

            ContexaMFAUtils.log('User authentication successful, preparing assertion...', 'debug');

            const { response, type: credType } = credential;
            let userHandle;
            if (response.userHandle) {
                userHandle = ContexaMFAUtils.arrayBufferToBase64Url(response.userHandle);
            }

            const body = {
                id: credential.id,
                rawId: ContexaMFAUtils.arrayBufferToBase64Url(credential.rawId),
                response: {
                    authenticatorData: ContexaMFAUtils.arrayBufferToBase64Url(response.authenticatorData),
                    clientDataJSON: ContexaMFAUtils.arrayBufferToBase64Url(response.clientDataJSON),
                    signature: ContexaMFAUtils.arrayBufferToBase64Url(response.signature),
                    userHandle
                },
                credType,
                clientExtensionResults: credential.getClientExtensionResults(),
                authenticatorAttachment: credential.authenticatorAttachment
            };

            ContexaMFAUtils.log('Sending assertion to Spring Security...', 'debug');

            const loginProcessingUrl = this.apiClient.endpoints.passkey?.loginProcessing || `${contextPath}/login/webauthn`;
            const authenticationResponse = await fetch(loginProcessingUrl, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    ...headers
                },
                body: JSON.stringify(body)
            });

            if (!authenticationResponse.ok) {
                throw new Error(`WebAuthn authentication failed: HTTP ${authenticationResponse.status}`);
            }

            const authenticationResult = await authenticationResponse.json();

            if (authenticationResult.status === "MFA_COMPLETED" && !authenticationResult.authenticated) {
                throw new Error('WebAuthn authentication failed: Server returned authenticated=false for MFA_COMPLETED');
            }

            if (authenticationResult.status === "MFA_COMPLETED") {
                if (!authenticationResult.redirectUrl) {
                    throw new Error('WebAuthn authentication failed: No redirectUrl for MFA_COMPLETED');
                }
            } else if (authenticationResult.status === "MFA_CONTINUE") {
                if (!authenticationResult.nextStepUrl) {
                    throw new Error('WebAuthn authentication failed: No nextStepUrl for MFA_CONTINUE');
                }
            }

            ContexaMFAUtils.log('Spring Security authentication successful', 'debug');
            return authenticationResult;
        }

        /**
         * Handle authentication result: store tokens to TokenMemory and persistent storage.
         *
         * authMode is derived from server response tokenTransportMethod field,
         * then persisted to localStorage for subsequent requests (logout, API calls).
         *
         * - header: accessToken + refreshToken in TokenMemory (sent via Authorization header)
         * - header_cookie: accessToken in TokenMemory, refreshToken managed by HttpOnly cookie
         * - cookie: all tokens managed by cookies, no TokenMemory storage needed
         */
        handleAuthenticationResult(result) {
            ContexaMFAUtils.adoptCsrfToken(result);
            if (result.expiresIn && window.TokenMemory) {
                window.TokenMemory.expiresAt = Date.now() + result.expiresIn;
            }
            const authMode = result.tokenTransportMethod
                ? result.tokenTransportMethod.toLowerCase()
                : localStorage.getItem('authMode') || 'header';

            if (result.tokenTransportMethod) {
                localStorage.setItem('authMode', authMode);
            }

            if (authMode === 'header' || authMode === 'header_cookie') {
                if (result.accessToken && window.TokenMemory) {
                    window.TokenMemory.accessToken = result.accessToken;
                }

                if (authMode === 'header' && result.refreshToken && window.TokenMemory) {
                    window.TokenMemory.refreshToken = result.refreshToken;
                }
            }

            this.persistTokensToStorage(result);

            if (result.status === 'MFA_COMPLETED') {
                this.stateTracker.reset();
            }
        }

        /**
         * Persist tokens to configured storage (localStorage or sessionStorage)
         * Only activates when tokenPersistence option is not 'memory' (default)
         */
        persistTokensToStorage(result) {
            const persistence = (this.options.tokenPersistence || 'memory').toLowerCase();
            if (persistence === 'memory' || !result.accessToken) {
                return;
            }

            const storage = persistence === 'localstorage' ? localStorage
                          : persistence === 'sessionstorage' ? sessionStorage
                          : null;

            if (!storage) {
                return;
            }

            storage.setItem(TOKEN_STORAGE_KEYS.ACCESS_TOKEN, result.accessToken);

            if (result.refreshToken) {
                storage.setItem(TOKEN_STORAGE_KEYS.REFRESH_TOKEN, result.refreshToken);
            }

            if (result.expiresIn) {
                const expiresAt = Date.now() + result.expiresIn;
                storage.setItem(TOKEN_STORAGE_KEYS.EXPIRES_AT, String(expiresAt));
            }

            if (result.refreshExpiresIn) {
                const refreshExpiresAt = Date.now() + result.refreshExpiresIn;
                storage.setItem(TOKEN_STORAGE_KEYS.REFRESH_EXPIRES_AT, String(refreshExpiresAt));
            }
        }

        /**
         * Logout (High-level API)
         *
         * Server-side session/token invalidation via CompositeLogoutHandler.
         * Clears client-side state (TokenMemory, sessionStorage) regardless of outcome.
         *
         * @returns {Promise<Object>} Logout result with status field
         */
        async logout() {
            try {
                const result = await this.apiClient.logout();
                this.clearClientState();
                return result;
            } catch (error) {
                this.clearClientState();
                throw error;
            }
        }

        /**
         * Clear all client-side authentication state
         */
        clearClientState() {
            this.stateTracker.reset();
            if (window.TokenMemory) {
                window.TokenMemory.accessToken = null;
                window.TokenMemory.refreshToken = null;
            }

            this.clearPersistedTokens();
        }

        /**
         * Clear tokens from configured persistent storage
         */
        clearPersistedTokens() {
            const persistence = (this.options.tokenPersistence || 'memory').toLowerCase();
            if (persistence === 'memory') {
                return;
            }

            const storage = persistence === 'localstorage' ? localStorage
                          : persistence === 'sessionstorage' ? sessionStorage
                          : null;

            if (!storage) {
                return;
            }

            Object.values(TOKEN_STORAGE_KEYS).forEach(key => storage.removeItem(key));
        }
    }


    /**
     * MFA Challenge automatic handling via global fetch wrapping
     *
     * When SDK is loaded, it automatically wraps window.fetch to detect
     * MFA_CHALLENGE_REQUIRED responses and redirect to MFA page.
     *
     * This allows users to use fetch() normally without additional code,
     * and MFA challenges are handled automatically.
     */
    /**
     * Token renewal through the server refresh entry point. One renewal is shared by all requests that
     * fail at the same time. With the cookie transports the refresh token is an HttpOnly cookie sent by the
     * browser; with the header transport it is sent from TokenMemory.
     */
    const ContexaTokenRefresh = (function() {
        let inFlight = null;
        let renewals = 0;
        const SKIPPED_PATH_PATTERN = /\/(logout|oauth2|mfa|login)(\/|$|\?)/;

        /**
         * Pages rendered for a cookie login declare their transport and refresh entry point, which takes
         * precedence over what was stored at login (the stored value may be missing or older).
         */
        function pageMeta(name) {
            const element = document.querySelector('meta[name="' + name + '"]');
            return element ? element.getAttribute('content') : null;
        }

        function refreshUrl() {
            const fromPage = pageMeta('contexa-refresh-url');
            if (fromPage) {
                return fromPage;
            }
            const cfg = window.__MFA_CONFIG__;
            return (cfg && cfg.api && cfg.api.refresh) || '/api/refresh';
        }

        function authMode() {
            return (pageMeta('contexa-token-transport') || localStorage.getItem('authMode') || 'header').toLowerCase();
        }

        function usesHeaderToken() {
            const mode = authMode();
            return mode === 'header' || mode === 'header_cookie';
        }

        function urlOf(input) {
            return input instanceof Request ? input.url : String(input);
        }

        function isSameOrigin(input) {
            try {
                return new URL(urlOf(input), window.location.href).origin === window.location.origin;
            } catch (e) {
                return false;
            }
        }

        function isEligible(input) {
            if (!isSameOrigin(input)) {
                return false;
            }
            const path = new URL(urlOf(input), window.location.href).pathname;
            if (path === refreshUrl() || SKIPPED_PATH_PATTERN.test(path)) {
                return false;
            }
            return authMode() !== 'header' || !!window.TokenMemory.refreshToken;
        }

        function updateStoredToken(key, value) {
            [localStorage, sessionStorage].forEach(function(storage) {
                try {
                    if (storage.getItem(key) !== null) {
                        storage.setItem(key, value);
                    }
                } catch (e) {
                }
            });
        }

        async function renew(fetchImpl) {
            const headers = {
                'Accept': 'application/json',
                'X-Requested-With': 'XMLHttpRequest',
                'X-Device-Id': ContexaMFAUtils.getDeviceId()
            };
            const csrfToken = ContexaMFAUtils.getCsrfToken();
            const csrfHeader = ContexaMFAUtils.getCsrfHeader();
            if (csrfToken && csrfHeader) {
                headers[csrfHeader] = csrfToken;
            }
            if (authMode() === 'header' && window.TokenMemory.refreshToken) {
                headers['X-Refresh-Token'] = window.TokenMemory.refreshToken;
            }
            const response = await fetchImpl(refreshUrl(), { method: 'POST', credentials: 'same-origin', headers: headers });
            if (!response.ok) {
                return false;
            }
            const data = await response.json().catch(function() { return {}; });
            if (data.accessToken) {
                window.TokenMemory.accessToken = data.accessToken;
                updateStoredToken(TOKEN_STORAGE_KEYS.ACCESS_TOKEN, data.accessToken);
            }
            if (data.expiresIn) {
                window.TokenMemory.expiresAt = Date.now() + data.expiresIn;
                updateStoredToken(TOKEN_STORAGE_KEYS.EXPIRES_AT, String(window.TokenMemory.expiresAt));
            }
            if (data.refreshToken) {
                window.TokenMemory.refreshToken = data.refreshToken;
                updateStoredToken(TOKEN_STORAGE_KEYS.REFRESH_TOKEN, data.refreshToken);
            }
            return true;
        }

        function refresh(fetchImpl) {
            if (!inFlight) {
                inFlight = renew(fetchImpl)
                    .then(function(renewed) {
                        if (renewed) {
                            renewals += 1;
                        }
                        return renewed;
                    })
                    .catch(function() { return false; })
                    .finally(function() { inFlight = null; });
            }
            return inFlight;
        }

        /**
         * Counts completed renewals. A request that was sent before a renewal completed failed with the old
         * credentials, so it only has to be sent again; renewing once more would rotate the tokens for nothing.
         */
        function renewalCount() {
            return renewals;
        }

        /**
         * Sets the Authorization header when it is missing or still carries the token that was replaced.
         */
        function withAuthorization(args, token, replacedToken) {
            const input = args[0];
            const init = args[1];
            const source = input instanceof Request ? input.headers : (init && init.headers) || {};
            const headers = new Headers(source);
            const current = headers.get('Authorization');
            if (!current || (replacedToken && current === 'Bearer ' + replacedToken)) {
                headers.set('Authorization', 'Bearer ' + token);
            }
            if (input instanceof Request) {
                return [new Request(input, { headers: headers })].concat(args.slice(1));
            }
            return [input, Object.assign({}, init || {}, { headers: headers })].concat(args.slice(2));
        }

        function shouldAttach(input) {
            return window.__CONTEXA_ATTACH_AUTHORIZATION === true && usesHeaderToken()
                && !!window.TokenMemory.accessToken && isSameOrigin(input);
        }

        /**
         * With a header transport a renewal only helps a request that presented a bearer token. A request sent
         * without Authorization stays as it is unless the page opted in to the attachment.
         */
        function presentedBearer(args) {
            const input = args[0];
            const init = args[1];
            const source = input instanceof Request ? input.headers : (init && init.headers) || {};
            const value = new Headers(source).get('Authorization');
            return !!value && /^Bearer\s+/i.test(value);
        }

        /** Whether the access token the page holds is known to have run out (or to run out within five seconds). */
        function accessTokenExpired() {
            const expiresAt = window.TokenMemory.expiresAt;
            return !!expiresAt && Date.now() >= expiresAt - 5000;
        }

        function isSafeRedirectTarget(target) {
            if (typeof target !== 'string') {
                return false;
            }
            const trimmed = target.trim();
            if (!trimmed || /^[\x00-\x1f]/.test(trimmed) || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
                return false;
            }
            try {
                const parsed = new URL(trimmed, window.location.href);
                return (parsed.protocol === 'http:' || parsed.protocol === 'https:')
                    && parsed.origin === window.location.origin;
            } catch (e) {
                return false;
            }
        }

        return { refresh: refresh, renewalCount: renewalCount, isEligible: isEligible, isSameOrigin: isSameOrigin,
            isSafeRedirectTarget: isSafeRedirectTarget, usesHeaderToken: usesHeaderToken,
            withAuthorization: withAuthorization, shouldAttach: shouldAttach, presentedBearer: presentedBearer,
            accessTokenExpired: accessTokenExpired };
    })();

    /**
     * The cut of a monitored response (BlockableServletOutputStream): the server writes the in-band marker and ends the
     * stream. Only the marker means a cut; a stream that fails without it is a network failure or the application's
     * own abort and reaches the application as it is. The marker is found in bytes, also when it is split across two
     * chunks, and what came before it reaches the application. After a cut the page moves to the application root
     * (__MFA_CONFIG__.urlPrefix + '/'), where the server filters send it to the right page.
     */
    const ContexaResponseCut = (function() {
        const MARKER = '\n__CONTEXA_RESPONSE_BLOCKED__:';
        const MARKER_BYTES = new TextEncoder().encode(MARKER);
        const PROBE_LIMIT = 65536;

        function target() {
            const cfg = window.__MFA_CONFIG__;
            return (cfg && cfg.urlPrefix ? cfg.urlPrefix : '') + '/';
        }

        function navigate() {
            if (!window.__CONTEXA_SKIP_STREAM_REDIRECT) {
                window.location.href = target();
            }
        }

        function concat(head, tail) {
            if (head.length === 0) {
                return tail;
            }
            const joined = new Uint8Array(head.length + tail.length);
            joined.set(head, 0);
            joined.set(tail, head.length);
            return joined;
        }

        function indexOf(bytes) {
            let at = bytes.indexOf(MARKER_BYTES[0]);
            while (at !== -1 && at <= bytes.length - MARKER_BYTES.length) {
                let matched = 1;
                while (matched < MARKER_BYTES.length && bytes[at + matched] === MARKER_BYTES[matched]) {
                    matched++;
                }
                if (matched === MARKER_BYTES.length) {
                    return at;
                }
                at = bytes.indexOf(MARKER_BYTES[0], at + 1);
            }
            return -1;
        }

        /** How many trailing bytes could be the start of a marker the next chunk completes. */
        function heldBack(bytes) {
            for (let length = Math.min(MARKER_BYTES.length - 1, bytes.length); length > 0; length--) {
                const start = bytes.length - length;
                let matched = 0;
                while (matched < length && bytes[start + matched] === MARKER_BYTES[matched]) {
                    matched++;
                }
                if (matched === length) {
                    return length;
                }
            }
            return 0;
        }

        function actionAfter(bytes, at) {
            const rest = new TextDecoder().decode(bytes.subarray(at + MARKER_BYTES.length));
            const match = rest.match(/^\w+/);
            return match ? match[0] : 'BLOCK';
        }

        /** The response with a body that stops at the marker; url, redirected and type stay those of the response. */
        function watch(response) {
            const reader = response.body.getReader();
            let pending = new Uint8Array(0);
            const body = new ReadableStream({
                async pull(controller) {
                    for (;;) {
                        let result;
                        try {
                            result = await reader.read();
                        } catch (error) {
                            if (pending.length > 0) {
                                controller.enqueue(pending);
                                pending = new Uint8Array(0);
                            }
                            controller.error(error);
                            return;
                        }
                        if (result.done) {
                            if (pending.length > 0) {
                                controller.enqueue(pending);
                                pending = new Uint8Array(0);
                            }
                            controller.close();
                            return;
                        }
                        const bytes = concat(pending, result.value);
                        const at = indexOf(bytes);
                        if (at !== -1) {
                            if (at > 0) {
                                controller.enqueue(bytes.slice(0, at));
                            }
                            pending = new Uint8Array(0);
                            reader.cancel().catch(function() {});
                            const action = actionAfter(bytes, at);
                            ContexaMFAUtils.log('Response blocked by AI security decision: ' + action, 'warn');
                            navigate();
                            controller.error(new Error('Response blocked: ' + action));
                            return;
                        }
                        const hold = heldBack(bytes);
                        pending = bytes.slice(bytes.length - hold);
                        if (bytes.length - hold > 0) {
                            controller.enqueue(bytes.slice(0, bytes.length - hold));
                            return;
                        }
                    }
                },
                cancel(reason) {
                    return reader.cancel(reason);
                }
            });
            const wrapped = new Response(body, {
                status: response.status,
                statusText: response.statusText,
                headers: response.headers
            });
            ['url', 'redirected', 'type'].forEach(function(name) {
                try {
                    Object.defineProperty(wrapped, name, { value: response[name] });
                } catch (e) {
                }
            });
            return wrapped;
        }

        /** Whether the body of a response cut before its commit (403) carries the marker; it may end abruptly. */
        async function carriesMarker(response) {
            if (!response.body) {
                return false;
            }
            const reader = response.clone().body.getReader();
            let seen = new Uint8Array(0);
            try {
                for (;;) {
                    const result = await reader.read();
                    if (result.done) {
                        break;
                    }
                    seen = concat(seen, result.value);
                    if (indexOf(seen) !== -1 || seen.length > PROBE_LIMIT) {
                        reader.cancel().catch(function() {});
                        break;
                    }
                }
            } catch (e) {
                // The cut ends the stream without its final chunk; what arrived is still read.
            }
            return indexOf(seen) !== -1;
        }

        return { MARKER: MARKER, navigate: navigate, watch: watch, carriesMarker: carriesMarker };
    })();

    (function installGlobalFetchInterceptor() {
        const originalFetch = window.fetch;
        window.__contexaOriginalFetch = originalFetch;

        window.fetch = async function(...args) {
            const retryArgs = args[0] instanceof Request ? [args[0].clone()].concat(args.slice(1)) : args;
            const sentAfterRenewals = ContexaTokenRefresh.renewalCount();
            const sentToken = window.TokenMemory.accessToken;
            if (ContexaTokenRefresh.shouldAttach(args[0])) {
                args = ContexaTokenRefresh.withAuthorization(args, window.TokenMemory.accessToken, null);
            }
            var response;
            try {
                response = await originalFetch.apply(this, args);
            } catch (networkError) {
                if (typeof ContexaMFAUtils !== 'undefined') {
                    ContexaMFAUtils.log('Network error during fetch - possible response blocking', 'warn');
                }
                throw networkError;
            }

            const isMonitored = response.headers.get('X-Contexa-Monitored') === 'true';
            if (isMonitored && response.status === 403 && await ContexaResponseCut.carriesMarker(response)) {
                // Cut before the commit: 403 and the marker only.
                ContexaMFAUtils.log('Response blocked by AI security decision', 'warn');
                ContexaResponseCut.navigate();
                return new Promise(() => {});
            }
            if (response.ok && response.body && isMonitored) {
                return ContexaResponseCut.watch(response);
            }

            const sameOriginRequest = ContexaTokenRefresh.isSameOrigin(retryArgs[0]);

            if (sameOriginRequest && response.status === 401) {
                var challengeError = false;
                try {
                    const clonedResponse = response.clone();
                    const data = await clonedResponse.json();
                    challengeError = data.error === 'MFA_CHALLENGE_REQUIRED' || data.error === 'BLOCK_MFA_REQUIRED';

                    if (challengeError && (data.challengeNoticeUrl || data.mfaUrl)) {
                        var redirectTarget = data.challengeNoticeUrl || data.mfaUrl;
                        if (ContexaTokenRefresh.isSafeRedirectTarget(redirectTarget)) {
                            ContexaMFAUtils.log(
                                `MFA Challenge detected, redirecting to: ${redirectTarget}`,
                                'info',
                                data
                            );
                            window.location.href = redirectTarget;
                            return new Promise(() => {});
                        }
                    }
                    if (data.error === 'ZERO_TRUST_CHALLENGE') {
                        challengeError = true;
                        var noStepUpTarget = data.challengeNoticeUrl || '/contexa/zero-trust/challenge-required?stepUp=none';
                        if (ContexaTokenRefresh.isSafeRedirectTarget(noStepUpTarget)) {
                            ContexaMFAUtils.log(
                                `Zero Trust challenge without MFA flow detected, redirecting to: ${noStepUpTarget}`,
                                'info',
                                data
                            );
                            window.location.href = noStepUpTarget;
                            return new Promise(() => {});
                        }
                    }
                } catch (e) {
                }

                // An expired access token is renewed once and the request is sent again.
                if (!challengeError && ContexaTokenRefresh.isEligible(retryArgs[0])
                    && (!ContexaTokenRefresh.usesHeaderToken() || ContexaTokenRefresh.presentedBearer(args))) {
                    const renewed = sentAfterRenewals !== ContexaTokenRefresh.renewalCount()
                        || await ContexaTokenRefresh.refresh(originalFetch);
                    if (renewed) {
                        var retry = retryArgs;
                        if (ContexaTokenRefresh.usesHeaderToken() && window.TokenMemory.accessToken) {
                            retry = ContexaTokenRefresh.withAuthorization(
                                retryArgs, window.TokenMemory.accessToken, sentToken);
                        }
                        return originalFetch.apply(this, retry);
                    }
                }
            }

            if (sameOriginRequest && response.status === 403) {
                try {
                    const clonedResponse = response.clone();
                    const data = await clonedResponse.json();

                    if (data.error === 'ACCOUNT_BLOCKED' && data.redirectUrl
                        && ContexaTokenRefresh.isSafeRedirectTarget(data.redirectUrl)) {
                        ContexaMFAUtils.log(
                            `Account blocked detected, redirecting to: ${data.redirectUrl}`,
                            'info',
                            data
                        );
                        window.location.href = data.redirectUrl;
                        return new Promise(() => {});
                    }

                    if (data.error === 'ZERO_TRUST_BLOCK') {
                        var blockTarget = data.redirectUrl || '/contexa/zero-trust/blocked';
                        if (ContexaTokenRefresh.isSafeRedirectTarget(blockTarget)) {
                            ContexaMFAUtils.log(
                                `Zero Trust block detected, redirecting to: ${blockTarget}`,
                                'info',
                                data
                            );
                            window.location.href = blockTarget;
                            return new Promise(() => {});
                        }
                    }

                    if (data.error === 'BLOCK_MFA_FAILED' && data.redirectUrl
                        && ContexaTokenRefresh.isSafeRedirectTarget(data.redirectUrl)) {
                        ContexaMFAUtils.log(
                            `Block MFA failed (${data.failCount}/${data.maxAttempts}), redirecting to: ${data.redirectUrl}`,
                            'info',
                            data
                        );
                        window.location.href = data.redirectUrl;
                        return new Promise(() => {});
                    }
                } catch (e) {
                }
            }

            if (sameOriginRequest && response.status === 423) {
                try {
                    const clonedResponse = response.clone();
                    const data = await clonedResponse.json();

                    if ((data.error === 'SECURITY_REVIEW_IN_PROGRESS' || data.error === 'ZERO_TRUST_ESCALATE')) {
                        var escalateTarget = data.redirectUrl || '/contexa/zero-trust/analysis-pending';
                        if (ContexaTokenRefresh.isSafeRedirectTarget(escalateTarget)) {
                            ContexaMFAUtils.log(
                                `Security review in progress, redirecting to: ${escalateTarget}`,
                                'info',
                                data
                            );
                            window.location.href = escalateTarget;
                            return new Promise(() => {});
                        }
                    }
                } catch (e) {
                }
            }

            return response;
        };

        ContexaMFAUtils.log(
            'Global fetch interceptor installed for MFA Challenge and Zero Trust handling', 'debug');
    })();


    /**
     * Intercepts XMLHttpRequest responses to detect security-related status codes
     * (401 MFA Challenge, 403 Account Blocked, 423 Security Review)
     * and automatically redirects to the appropriate page.
     *
     * A subclass of the browser's XMLHttpRequest, so its constants (XMLHttpRequest.DONE) and instanceof stay. A
     * monitored text response is read for the in-band marker from where the last read stopped; a failure without the
     * marker stays with the application.
     */
    (function installGlobalXhrInterceptor() {
        const OriginalXHR = window.XMLHttpRequest;

        class InterceptedXHR extends OriginalXHR {
            /**
             * An XHR gets the access token as a fetch does (attachAuthorization), and is sent after a renewal
             * when the token is known to have run out. An XHR already answered 401 cannot be sent again behind the
             * application's back: the token is renewed then, so that the next request is answered for the person.
             */
            open(method, url, async) {
                this.__contexaUrl = url;
                this.__contexaAsync = async !== false;
                this.__contexaAuthorization = false;
                return super.open.apply(this, arguments);
            }

            setRequestHeader(name, value) {
                if (String(name).toLowerCase() === 'authorization') {
                    this.__contexaAuthorization = true;
                }
                return super.setRequestHeader(name, value);
            }

            send(body) {
                const xhr = this;
                const url = this.__contexaUrl;
                if (url == null || this.__contexaAuthorization || !ContexaTokenRefresh.shouldAttach(url)) {
                    return super.send(body);
                }
                if (this.__contexaAsync && ContexaTokenRefresh.accessTokenExpired()) {
                    ContexaTokenRefresh.refresh(window.__contexaOriginalFetch || window.fetch).finally(function() {
                        if (window.TokenMemory.accessToken) {
                            OriginalXHR.prototype.setRequestHeader.call(xhr, 'Authorization',
                                'Bearer ' + window.TokenMemory.accessToken);
                        }
                        OriginalXHR.prototype.send.call(xhr, body);
                    });
                    return undefined;
                }
                OriginalXHR.prototype.setRequestHeader.call(this, 'Authorization', 'Bearer ' + window.TokenMemory.accessToken);
                return super.send(body);
            }

            constructor() {
                super();
                const xhr = this;
                let isMonitored = false;
                let blockHandled = false;
                let readUpTo = 0;

                xhr.addEventListener('readystatechange', function() {
                    if (xhr.readyState >= 2 && !isMonitored) {
                        try {
                            isMonitored = xhr.getResponseHeader('X-Contexa-Monitored') === 'true';
                        } catch (e) {
                        }
                    }
                    if (xhr.readyState < 3 || !isMonitored || blockHandled
                        || (xhr.responseType !== '' && xhr.responseType !== 'text')) {
                        return;
                    }
                    let text;
                    try {
                        text = xhr.responseText;
                    } catch (e) {
                        return;
                    }
                    if (!text) {
                        return;
                    }
                    const at = text.indexOf(ContexaResponseCut.MARKER,
                        Math.max(0, readUpTo - ContexaResponseCut.MARKER.length));
                    readUpTo = text.length;
                    if (at !== -1) {
                        blockHandled = true;
                        ContexaMFAUtils.log('XHR: In-band block signal detected', 'warn');
                        ContexaResponseCut.navigate();
                        xhr.abort();
                    }
                });

                xhr.addEventListener('load', function() {
                    try {
                        const status = xhr.status;
                        if (status !== 401 && status !== 403 && status !== 423) {
                            return;
                        }
                        if (status === 401 && xhr.__contexaUrl != null && ContexaTokenRefresh.isEligible(xhr.__contexaUrl)) {
                            const contentTypeOf401 = xhr.getResponseHeader('Content-Type') || '';
                            const challenged = contentTypeOf401.indexOf('application/json') !== -1
                                && /"error"\s*:\s*"(MFA_CHALLENGE_REQUIRED|BLOCK_MFA_REQUIRED)"/.test(xhr.responseText || '');
                            if (!challenged) {
                                ContexaTokenRefresh.refresh(window.__contexaOriginalFetch || window.fetch);
                            }
                        }

                        if (xhr.__contexaUrl == null || !ContexaTokenRefresh.isSameOrigin(xhr.__contexaUrl)) {
                            return;
                        }

                        const contentType = xhr.getResponseHeader('Content-Type');
                        if (!contentType || contentType.indexOf('application/json') === -1) {
                            return;
                        }

                        const data = JSON.parse(xhr.responseText);

                        if (status === 401 && (data.error === 'MFA_CHALLENGE_REQUIRED' || data.error === 'BLOCK_MFA_REQUIRED') && (data.challengeNoticeUrl || data.mfaUrl)) {
                            const xhrRedirectTarget = data.challengeNoticeUrl || data.mfaUrl;
                            if (ContexaTokenRefresh.isSafeRedirectTarget(xhrRedirectTarget)) {
                                ContexaMFAUtils.log(
                                    'XHR: MFA Challenge detected, redirecting to: ' + xhrRedirectTarget,
                                    'info', data);
                                window.location.href = xhrRedirectTarget;
                            }
                            return;
                        }

                        if (status === 403 && data.error === 'ACCOUNT_BLOCKED' && data.redirectUrl
                                && ContexaTokenRefresh.isSafeRedirectTarget(data.redirectUrl)) {
                            ContexaMFAUtils.log(
                                'XHR: Account blocked detected, redirecting to: ' + data.redirectUrl,
                                'info', data);
                            window.location.href = data.redirectUrl;
                            return;
                        }

                        if (status === 423 && data.error === 'SECURITY_REVIEW_IN_PROGRESS'
                                && data.redirectUrl && ContexaTokenRefresh.isSafeRedirectTarget(data.redirectUrl)) {
                            ContexaMFAUtils.log(
                                'XHR: Security review in progress, redirecting to: ' + data.redirectUrl,
                                'info', data);
                            window.location.href = data.redirectUrl;
                        }
                    } catch (e) {
                    }
                });
            }
        }

        window.XMLHttpRequest = InterceptedXHR;

        ContexaMFAUtils.log(
            'Global XHR interceptor installed for MFA Challenge and Zero Trust handling', 'debug');
    })();


    window.ContexaMFA = {
        refreshTokens: function() {
            return ContexaTokenRefresh.refresh(window.__contexaOriginalFetch || window.fetch);
        },
        Client: ContexaMFAClient,
        Utils: ContexaMFAUtils,
        StateTracker: MfaStateTracker,
        TOKEN_STORAGE_KEYS: TOKEN_STORAGE_KEYS,
        version: SDK_VERSION
    };

    if (!window.mfaStateTracker) {
        window.mfaStateTracker = new MfaStateTracker();
        window.mfaStateTracker.restoreFromSession();
    }

    ContexaMFAUtils.log(`Contexa MFA SDK v${SDK_VERSION} loaded successfully`, 'info');

})(window);
