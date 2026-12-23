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
package io.contexa.contexaidentity.security.service;

import io.contexa.contexaidentity.security.core.dsl.option.AuthenticationProcessingOptions;
import io.contexa.contexaidentity.security.core.dsl.option.OttOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.mfa.options.PrimaryAuthenticationOptions;
import io.contexa.contexaidentity.security.utils.UrlPrefixes;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.properties.MfaPageConfig;
import io.contexa.contexacommon.properties.MfaUrls;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;
import jakarta.annotation.PostConstruct;

import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Slf4j
public class AuthUrlProvider {

    private final AuthContextProperties properties;
    private MfaPageConfig mfaPageConfig = new MfaPageConfig();

    private final Map<AuthType, AuthenticationProcessingOptions> factorOptionsMap = new HashMap<>();

    private PrimaryAuthenticationOptions primaryAuthOptions;
    private String urlPrefix;

    public AuthUrlProvider(AuthContextProperties properties) {
        this.properties = properties;
    }

    public void setUrlPrefix(String urlPrefix) {
        this.urlPrefix = urlPrefix;
    }

    public String getUrlPrefix() {
        return this.urlPrefix;
    }

    private String applyPrefix(String url) {
        return UrlPrefixes.apply(urlPrefix, url);
    }

    public void setPrimaryAuthenticationOptions(@Nullable PrimaryAuthenticationOptions primaryAuthOptions) {
        if (primaryAuthOptions != null) {

            this.primaryAuthOptions = primaryAuthOptions;

        }
    }

    public void setMfaPageConfig(@Nullable MfaPageConfig mfaPageConfig) {
        if (mfaPageConfig != null) {
            this.mfaPageConfig = mfaPageConfig;
        }
    }

    public void updateFactorOptions(@Nullable Map<AuthType, AuthenticationProcessingOptions> options) {
        if (options != null && !options.isEmpty()) {
            this.factorOptionsMap.clear();
            this.factorOptionsMap.putAll(options);
        }
    }

    /** Whether the sign-in is the multi-step one: a single form sign-in leaves this unset. */
    public boolean hasPrimaryAuthentication() {
        return primaryAuthOptions != null;
    }

    public String getPrimaryFormLoginProcessing() {
        if (primaryAuthOptions != null && StringUtils.hasText(primaryAuthOptions.getLoginProcessingUrl())) {
            if (primaryAuthOptions.isFormLogin()) {
                return applyPrefix(primaryAuthOptions.getLoginProcessingUrl());
            }
        }
        return applyPrefix(properties.getUrls().getPrimary().getFormLoginProcessing());
    }

    public String getPrimaryRestLoginProcessing() {
        if (primaryAuthOptions != null && StringUtils.hasText(primaryAuthOptions.getLoginProcessingUrl())) {
            if (primaryAuthOptions.isRestLogin()) {
                return applyPrefix(primaryAuthOptions.getLoginProcessingUrl());
            }
        }
        return applyPrefix(properties.getUrls().getPrimary().getRestLoginProcessing());
    }

    public String getPrimaryLoginPage() {
        if (primaryAuthOptions != null && StringUtils.hasText(primaryAuthOptions.getLoginPage())) {
            return applyPrefix(primaryAuthOptions.getLoginPage());
        }
        return applyPrefix(properties.getUrls().getPrimary().getFormLoginPage());
    }

    public String getDefaultPrimaryLoginPage() {
        return applyPrefix(properties.getUrls().getPrimary().getFormLoginPage());
    }

    public String getPrimaryLoginFailure() {
        if (primaryAuthOptions != null && StringUtils.hasText(primaryAuthOptions.getFailureUrl())) {
            return applyPrefix(primaryAuthOptions.getFailureUrl());
        }
        return applyPrefix(properties.getUrls().getPrimary().getLoginFailure());
    }

    /**
     * The address the application named for a failed password step of this flow, in its DSL ({@code failureUrl}) or in
     * its settings, or {@code null} when it named none. Unnamed, the options carry a default of the library
     * ({@code /login?error}, {@code /mfa/login?error}), which is a page an MFA flow does not have of its own.
     */
    @Nullable
    public String getNamedPrimaryLoginFailure() {
        String named = primaryAuthOptions != null && StringUtils.hasText(primaryAuthOptions.getFailureUrl())
                ? primaryAuthOptions.getFailureUrl()
                : properties.getUrls().getPrimary().getLoginFailure();
        if (!StringUtils.hasText(named) || "/login?error".equals(named) || "/mfa/login?error".equals(named)) {
            return null;
        }
        return applyPrefix(named);
    }

    public String getPrimaryLoginSuccess() {
        return applyPrefix(properties.getUrls().getPrimary().getLoginSuccess());
    }

    public String getLogoutPage() {
        return applyPrefix(properties.getUrls().getPrimary().getLogoutPage());
    }

    public String getLogoutProcessingUrl() {
        return applyPrefix("/logout");
    }

    public String getSingleFormLoginProcessing() {
        return properties.getUrls().getSingle().getFormLoginProcessing();
    }

    public String getSingleFormLoginPage() {
        return properties.getUrls().getSingle().getFormLoginPage();
    }

    public String getSingleRestLoginProcessing() {
        return properties.getUrls().getSingle().getRestLoginProcessing();
    }

    public String getSingleLoginFailure() {
        return properties.getUrls().getSingle().getLoginFailure();
    }

    public String getSingleLoginSuccess() {
        return properties.getUrls().getSingle().getLoginSuccess();
    }

    public String getSingleOttRequestEmail() {
        return properties.getUrls().getSingle().getOtt().getRequestEmail();
    }

    public String getSingleOttCodeGeneration() {
        return properties.getUrls().getSingle().getOtt().getCodeGeneration();
    }

    public String getSingleOttCodeSent() {
        return properties.getUrls().getSingle().getOtt().getCodeSent();
    }

    public String getSingleOttChallenge() {
        return properties.getUrls().getSingle().getOtt().getChallenge();
    }

    public String getSingleOttLoginProcessing() {
        return properties.getUrls().getSingle().getOtt().getLoginProcessing();
    }

    public String getSingleOttSent() {
        return properties.getUrls().getFactors().getOtt().getSingleOttSent();
    }

    public String getSingleOttLoginFailure() {
        return properties.getUrls().getSingle().getOtt().getLoginFailure();
    }

    public String getSinglePasskeyLoginPage() {
        return properties.getUrls().getSingle().getPasskey().getLoginPage();
    }

    public String getSinglePasskeyLoginProcessing() {
        return properties.getUrls().getSingle().getPasskey().getLoginProcessing();
    }

    public String getSinglePasskeyLoginFailure() {
        return properties.getUrls().getSingle().getPasskey().getLoginFailure();
    }

    public String getSinglePasskeyAssertionOptions() {
        return properties.getUrls().getSingle().getPasskey().getAssertionOptions();
    }

    public String getSinglePasskeyRegistrationOptions() {
        return properties.getUrls().getSingle().getPasskey().getRegistrationOptions();
    }

    public String getSinglePasskeyRegistrationProcessing() {
        return properties.getUrls().getSingle().getPasskey().getRegistrationProcessing();
    }

    public String getMfaSelectFactor() {
        if (mfaPageConfig != null && mfaPageConfig.hasCustomSelectFactorPage()) {
            return applyPrefix(mfaPageConfig.getSelectFactorPageUrl());
        }
        return applyPrefix(properties.getUrls().getMfa().getSelectFactor());
    }

    public String getMfaSuccess() {
        return applyPrefix(properties.getUrls().getMfa().getSuccess());
    }

    public String getMfaFailure() {
        if (mfaPageConfig != null && mfaPageConfig.hasCustomFailurePage()) {
            return applyPrefix(mfaPageConfig.getFailurePageUrl());
        }
        return applyPrefix(properties.getUrls().getMfa().getFailure());
    }

    public String getMfaCancel() {
        return applyPrefix(properties.getUrls().getMfa().getCancel());
    }

    public String getMfaStatus() {
        return applyPrefix(properties.getUrls().getMfa().getStatus());
    }

    public String getMfaRequestOttCode() {
        return applyPrefix(properties.getUrls().getMfa().getRequestOttCode());
    }

    public String getMfaConfig() {
        return applyPrefix(properties.getUrls().getMfa().getConfig());
    }

    public String getOttRequestCodeUi() {
        if (mfaPageConfig != null && mfaPageConfig.hasCustomOttRequestPage()) {
            return applyPrefix(mfaPageConfig.getOttRequestPageUrl());
        }
        return applyPrefix(properties.getUrls().getFactors().getOtt().getRequestCodeUi());
    }

    public String getOttCodeGeneration() {
        AuthenticationProcessingOptions ottOpts = factorOptionsMap.get(AuthType.MFA_OTT);
        if (ottOpts instanceof OttOptions ottOptions) {
            String customUrl = ottOptions.getTokenGeneratingUrl();
            if (StringUtils.hasText(customUrl)) {
                return applyPrefix(customUrl);
            }
        }

        return applyPrefix(properties.getUrls().getFactors().getOtt().getCodeGeneration());
    }

    public String getOttChallengeUi() {
        if (mfaPageConfig != null && mfaPageConfig.hasCustomOttVerifyPage()) {
            return applyPrefix(mfaPageConfig.getOttVerifyPageUrl());
        }

        AuthenticationProcessingOptions ottOpts = factorOptionsMap.get(AuthType.MFA_OTT);
        if (ottOpts instanceof OttOptions ottOptions) {
            String customUrl = ottOptions.getDefaultSubmitPageUrl();
            if (StringUtils.hasText(customUrl)) {
                return applyPrefix(customUrl);
            }
        }

        return applyPrefix(properties.getUrls().getFactors().getOtt().getChallengeUi());
    }

    public String getOttLoginProcessing() {
        AuthenticationProcessingOptions ottOpts = factorOptionsMap.get(AuthType.MFA_OTT);
        if (ottOpts instanceof OttOptions ottOptions) {
            String customUrl = ottOptions.getLoginProcessingUrl();
            if (StringUtils.hasText(customUrl)) {
                return applyPrefix(customUrl);
            }
        }

        return applyPrefix(properties.getUrls().getFactors().getOtt().getLoginProcessing());
    }

    public String getMfaOttCodeGeneration() {
        return getOttCodeGeneration();
    }

    public String getMfaOttChallengeUi() {
        return getOttChallengeUi();
    }

    public String getMfaOttLoginProcessing() {
        return getOttLoginProcessing();
    }

    public String getOttCodeSent() {
        return applyPrefix(properties.getUrls().getFactors().getOtt().getCodeSent());
    }

    public String getOttDefaultFailure() {
        return applyPrefix(properties.getUrls().getFactors().getOtt().getDefaultFailure());
    }

    public String getPasskeyLoginProcessing() {
        AuthenticationProcessingOptions passkeyOpts = factorOptionsMap.get(AuthType.MFA_PASSKEY);
        if (passkeyOpts instanceof PasskeyOptions passkeyOptions) {
            String customUrl = passkeyOptions.getLoginProcessingUrl();
            if (StringUtils.hasText(customUrl)) {
                return applyPrefix(customUrl);
            }
        }

        return applyPrefix(properties.getUrls().getFactors().getPasskey().getLoginProcessing());
    }

    public String getPasskeyAssertionOptions() {
        AuthenticationProcessingOptions passkeyOpts = factorOptionsMap.get(AuthType.MFA_PASSKEY);
        if (passkeyOpts instanceof PasskeyOptions passkeyOptions) {
            String customUrl = passkeyOptions.getAssertionOptionsEndpoint();
            if (StringUtils.hasText(customUrl)) {
                return applyPrefix(customUrl);
            }
        }

        return applyPrefix(properties.getUrls().getFactors().getPasskey().getAssertionOptions());
    }

    public String getMfaPasskeyLoginProcessing() {
        return getPasskeyLoginProcessing();
    }

    public String getMfaPasskeyAssertionOptions() {
        return getPasskeyAssertionOptions();
    }

    public String getPasskeyChallengeUi() {
        if (mfaPageConfig != null && mfaPageConfig.hasCustomPasskeyPage()) {
            return applyPrefix(mfaPageConfig.getPasskeyChallengePageUrl());
        }
        return applyPrefix(properties.getUrls().getFactors().getPasskey().getChallengeUi());
    }

    public String getPasskeyRegistrationProcessing() {
        return applyPrefix(properties.getUrls().getFactors().getPasskey().getRegistrationProcessing());
    }

    public String getPasskeyRegistrationOptions() {
        return applyPrefix(properties.getUrls().getFactors().getPasskey().getRegistrationOptions());
    }

    public String getPasskeyRegistrationPage() {
        return applyPrefix("/webauthn/register");
    }

    public String getRecoveryCodeLoginProcessing() {
        return applyPrefix(properties.getUrls().getFactors().getRecoveryCodeLoginProcessing());
    }

    public String getRecoveryCodeChallengeUi() {
        return applyPrefix(properties.getUrls().getFactors().getRecoveryCodeChallengeUi());
    }

    public List<String> getAllFactorProcessingUrls() {
        return List.of(
                getOttLoginProcessing(),
                getPasskeyLoginProcessing(),
                getRecoveryCodeLoginProcessing()
        );
    }

    public Set<String> getMfaPageUrls() {
        return Set.of(
                getMfaSelectFactor(),
                getMfaFailure(),
                getMfaSuccess(),
                getOttRequestCodeUi(),
                getOttChallengeUi(),
                getPasskeyChallengeUi(),
                getPasskeyRegistrationProcessing(),
                getPasskeyAssertionOptions(),
                getPasskeyRegistrationOptions(),
                getRecoveryCodeChallengeUi()
        );
    }

    public List<String> getAllMfaRequestUrls() {
        return List.of(
                getMfaSelectFactor(),
                getOttCodeGeneration(),
                getOttLoginProcessing(),
                getPasskeyLoginProcessing()
        );
    }

    public Set<String> getAllMfaRelatedUrls() {
        Set<String> urls = new LinkedHashSet<>(getMfaPageUrls());
        urls.addAll(getAllMfaRequestUrls());
        urls.addAll(getAllFactorProcessingUrls());
        urls.add(getMfaCancel());
        urls.add(getMfaStatus());
        urls.add(getMfaRequestOttCode());
        urls.add(getMfaConfig());
        urls.add(MfaUrls.CONFIG_ENDPOINT);
        return urls;
    }

    /**
     * Returns the request paths a session must still reach after primary authentication
     * succeeded and before MFA completed: login, logout, MFA pages, factor challenge and
     * verification endpoints. Unlike {@link #getAllMfaRelatedUrls()}, the post-MFA success
     * page and the passkey registration endpoints are excluded, because registering a new
     * credential with only the first factor would let the second factor be bypassed.
     * Query strings are stripped so that the values can be compared with request paths.
     */
    public Set<String> getMfaInProgressUrls() {
        Set<String> paths = new LinkedHashSet<>();
        addPath(paths, getPrimaryLoginPage());
        addPath(paths, getPrimaryFormLoginProcessing());
        addPath(paths, getPrimaryRestLoginProcessing());
        // A flow's failed password step goes to the address its application named, otherwise to its sign-in page
        // (above). The library's unnamed default (/login?error) is the single form sign-in's path: taken as the
        // flow's own, a token-scoped MFA chain took /login away from the form flow behind it. The shared provider,
        // which describes no flow, keeps it, so a session with a pending MFA can still start a single sign-in.
        addPath(paths, hasPrimaryAuthentication() ? getNamedPrimaryLoginFailure() : getPrimaryLoginFailure());
        addPath(paths, getLogoutPage());
        addPath(paths, getLogoutProcessingUrl());
        addPath(paths, getMfaSelectFactor());
        addPath(paths, getMfaFailure());
        addPath(paths, getMfaCancel());
        addPath(paths, getMfaStatus());
        addPath(paths, getMfaRequestOttCode());
        addPath(paths, getMfaConfig());
        addPath(paths, MfaUrls.CONFIG_ENDPOINT);
        addPath(paths, getOttRequestCodeUi());
        addPath(paths, getOttCodeGeneration());
        addPath(paths, getOttChallengeUi());
        addPath(paths, getOttLoginProcessing());
        addPath(paths, getPasskeyChallengeUi());
        addPath(paths, getPasskeyAssertionOptions());
        addPath(paths, getPasskeyLoginProcessing());
        addPath(paths, getRecoveryCodeChallengeUi());
        addPath(paths, getRecoveryCodeLoginProcessing());
        return paths;
    }

    /**
     * Returns the request paths that register a new passkey: the registration page, the creation
     * options endpoint and the registration processing endpoint of the MFA factor, and those of the
     * single passkey login. A session with an incomplete MFA must not reach them.
     * Query strings are stripped so that the values can be compared with request paths.
     */
    public Set<String> getPasskeyRegistrationUrls() {
        Set<String> paths = new LinkedHashSet<>();
        addPath(paths, getPasskeyRegistrationPage());
        addPath(paths, getPasskeyRegistrationOptions());
        addPath(paths, getPasskeyRegistrationProcessing());
        addPath(paths, getSinglePasskeyRegistrationOptions());
        addPath(paths, getSinglePasskeyRegistrationProcessing());
        return paths;
    }

    private void addPath(Set<String> paths, @Nullable String url) {
        if (!StringUtils.hasText(url)) {
            return;
        }
        int queryIndex = url.indexOf('?');
        String path = queryIndex >= 0 ? url.substring(0, queryIndex) : url;
        if (StringUtils.hasText(path)) {
            paths.add(path);
        }
    }

    public Map<String, Object> getAllUiPageUrls() {
        Map<String, Object> urls = new LinkedHashMap<>();

        urls.put("primary", Map.of(
                "formLoginPage", getPrimaryLoginPage(),
                "formLoginProcessing", getPrimaryFormLoginProcessing(),
                "restLoginProcessing", getPrimaryRestLoginProcessing(),
                "loginFailure", getPrimaryLoginFailure(),
                "loginSuccess", getPrimaryLoginSuccess()
        ));

        urls.put("mfa", Map.of(
                "selectFactor", getMfaSelectFactor(),
                "success", getMfaSuccess(),
                "failure", getMfaFailure(),
                "cancel", getMfaCancel()
        ));

        Map<String, String> ottUrls = new LinkedHashMap<>();
        ottUrls.put("requestCodeUi", getOttRequestCodeUi());
        ottUrls.put("challengeUi", getOttChallengeUi());
        ottUrls.put("loginProcessing", getOttLoginProcessing());
        ottUrls.put("codeSent", getOttCodeSent());
        ottUrls.put("codeGeneration", getOttCodeGeneration());
        ottUrls.put("defaultFailure", getOttDefaultFailure());
        ottUrls.put("singleOttRequestEmail", getSingleOttRequestEmail());
        ottUrls.put("singleOttCodeGeneration", getSingleOttCodeGeneration());
        ottUrls.put("singleOttChallenge", getSingleOttChallenge());
        ottUrls.put("singleOttSent", getSingleOttSent());
        urls.put("ott", ottUrls);

        Map<String, String> passkeyUrls = new LinkedHashMap<>();
        passkeyUrls.put("challengeUi", getPasskeyChallengeUi());
        passkeyUrls.put("loginProcessing", getPasskeyLoginProcessing());
        passkeyUrls.put("registrationProcessing", getPasskeyRegistrationProcessing());
        urls.put("passkey", passkeyUrls);

        urls.put("recoveryCode", Map.of(
                "challengeUi", getRecoveryCodeChallengeUi(),
                "loginProcessing", getRecoveryCodeLoginProcessing()
        ));

        urls.put("webauthn", Map.of(
                "assertionOptions", getPasskeyAssertionOptions(),
                "assertionVerify", getPasskeyLoginProcessing()
        ));

        urls.put("api", Map.of(
                "selectFactor", getMfaSelectFactor(),
                "cancel", getMfaCancel(),
                "status", getMfaStatus(),
                "requestOttCode", getMfaRequestOttCode(),
                "config", getMfaConfig(),
                "logout", getLogoutProcessingUrl(),
                "refresh", getRefreshUrl()
        ));

        if (urlPrefix != null) {
            urls.put("urlPrefix", urlPrefix);
        }

        return urls;
    }

    /**
     * The addresses of {@link #getAllUiPageUrls()} as a browser under the given context path requests them. The SDK
     * sends its requests to these values as they are, so a page of an application deployed under a context path
     * needs them with it.
     */
    public Map<String, Object> getAllUiPageUrls(@Nullable String contextPath) {
        Map<String, Object> urls = getAllUiPageUrls();
        return StringUtils.hasText(contextPath) ? withContextPath(urls, contextPath) : urls;
    }

    private static Map<String, Object> withContextPath(Map<?, ?> urls, String contextPath) {
        Map<String, Object> withPath = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : urls.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object value = entry.getValue();
            if (value instanceof Map<?, ?> nested) {
                withPath.put(key, withContextPath(nested, contextPath));
            } else if (value instanceof String address && !"urlPrefix".equals(key) && address.startsWith("/")) {
                withPath.put(key, contextPath + address);
            } else {
                withPath.put(key, value);
            }
        }
        return withPath;
    }

    /** The token refresh address of this flow: the configured one, under the flow's URL prefix when it has one. */
    public String getRefreshUrl() {
        return applyPrefix(properties.getInternal().getRefreshUri());
    }

    @PostConstruct
    public void validateConfiguration() {
        List<String> errors = new ArrayList<>();
        Map<String, List<String>> urlToContexts = new LinkedHashMap<>();

        addUrlWithContext(urlToContexts, getPrimaryFormLoginProcessing(), "Primary.formLoginProcessing");
        addUrlWithContext(urlToContexts, getPrimaryRestLoginProcessing(), "Primary.restLoginProcessing");
        addUrlWithContext(urlToContexts, getPrimaryLoginPage(), "Primary.formLoginPage");
        addUrlWithContext(urlToContexts, getPrimaryLoginFailure(), "Primary.loginFailure");
        addUrlWithContext(urlToContexts, getPrimaryLoginSuccess(), "Primary.loginSuccess");
        addUrlWithContext(urlToContexts, getLogoutPage(), "Primary.logoutPage");

        addUrlWithContext(urlToContexts, getMfaSelectFactor(), "Mfa.selectFactor");
        addUrlWithContext(urlToContexts, getMfaSuccess(), "Mfa.success");
        addUrlWithContext(urlToContexts, getMfaFailure(), "Mfa.failure");
        addUrlWithContext(urlToContexts, getMfaCancel(), "Mfa.cancel");

        addUrlWithContext(urlToContexts, getOttRequestCodeUi(), "Ott.requestCodeUi");
        addUrlWithContext(urlToContexts, getOttCodeGeneration(), "Ott.codeGeneration");
        addUrlWithContext(urlToContexts, getOttCodeSent(), "Ott.codeSent");
        addUrlWithContext(urlToContexts, getOttChallengeUi(), "Ott.challengeUi");
        addUrlWithContext(urlToContexts, getOttLoginProcessing(), "Ott.loginProcessing");
        addUrlWithContext(urlToContexts, getOttDefaultFailure(), "Ott.defaultFailure");
        addUrlWithContext(urlToContexts, getSingleOttRequestEmail(), "Ott.singleOttRequestEmail");
        addUrlWithContext(urlToContexts, getSingleOttCodeGeneration(), "Ott.singleOttCodeGeneration");
        addUrlWithContext(urlToContexts, getSingleOttChallenge(), "Ott.singleOttChallenge");
        addUrlWithContext(urlToContexts, getSingleOttSent(), "Ott.singleOttSent");

        addUrlWithContext(urlToContexts, getPasskeyLoginProcessing(), "Passkey.loginProcessing");
        addUrlWithContext(urlToContexts, getPasskeyChallengeUi(), "Passkey.challengeUi");
        addUrlWithContext(urlToContexts, getPasskeyRegistrationProcessing(), "Passkey.registrationProcessing");
        addUrlWithContext(urlToContexts, getPasskeyRegistrationOptions(), "Passkey.registrationOptions");

        addUrlWithContext(urlToContexts, getRecoveryCodeLoginProcessing(), "RecoveryCode.loginProcessing");
        addUrlWithContext(urlToContexts, getRecoveryCodeChallengeUi(), "RecoveryCode.challengeUi");

        addUrlWithContext(urlToContexts, getMfaStatus(), "Mfa.status");
        addUrlWithContext(urlToContexts, getMfaRequestOttCode(), "Mfa.requestOttCode");
        addUrlWithContext(urlToContexts, getMfaConfig(), "Mfa.config");
        addUrlWithContext(urlToContexts, getPasskeyAssertionOptions(), "Passkey.assertionOptions");

        // The addresses the single sign-ins and the token refresh take requests at: one of them on the address of an
        // MFA endpoint took that endpoint's requests (a refresh at /api/login, a select-factor at /mfa/cancel).
        addUrlWithContext(urlToContexts, getSingleFormLoginProcessing(), "Single.formLoginProcessing");
        addUrlWithContext(urlToContexts, getSingleRestLoginProcessing(), "Single.restLoginProcessing");
        addUrlWithContext(urlToContexts, getSingleOttLoginProcessing(), "Single.ott.loginProcessing");
        addUrlWithContext(urlToContexts, getSinglePasskeyLoginProcessing(), "Single.passkey.loginProcessing");
        addUrlWithContext(urlToContexts, getRefreshUrl(), "Internal.refreshUri");

        for (Map.Entry<String, List<String>> entry : urlToContexts.entrySet()) {
            String url = entry.getKey();
            List<String> contexts = entry.getValue();

            if (url == null || url.trim().isEmpty()) {
                errors.add("Empty URL found");
                continue;
            }

            // An address that takes requests can be one endpoint only: shared, one of the two took the other's
            // requests and its feature was gone without a word. Pages may share an address, and the sign-in page is
            // also where its form posts.
            if (contexts.size() > 1 && contexts.stream().anyMatch(context -> !PAGE_CONTEXTS.contains(context))
                    && PAGE_AND_ITS_FORM.stream().noneMatch(pair -> pair.containsAll(contexts))) {
                errors.add("URL is used by more than one endpoint: " + url + " (" + String.join(", ", contexts)
                        + "). Give each its own address.");
            }
        }


        for (String url : urlToContexts.keySet()) {
            if (!url.startsWith("/")) {
                errors.add("URL must start with '/': " + url);
            }

            if (url.contains(" ")) {
                errors.add("URL contains whitespace: " + url);
            }
        }

        if (!errors.isEmpty()) {
            String errorMessage = " URL configuration validation failed:\n" + String.join("\n", errors);
            log.error(errorMessage);
            throw new IllegalStateException(errorMessage);
        }

    }

    /** The entries of {@link #validateConfiguration()} that are pages only: they may share an address. */
    private static final Set<String> PAGE_CONTEXTS = Set.of(
            "Primary.formLoginPage", "Primary.loginFailure", "Primary.loginSuccess", "Primary.logoutPage",
            "Mfa.success", "Mfa.failure", "Ott.requestCodeUi", "Ott.codeSent", "Ott.challengeUi",
            "Ott.defaultFailure", "Ott.singleOttRequestEmail", "Ott.singleOttChallenge", "Ott.singleOttSent",
            "Passkey.challengeUi", "RecoveryCode.challengeUi");

    /** A page and the form it posts may be one address: a GET shows the page, a POST takes it. */
    private static final List<Set<String>> PAGE_AND_ITS_FORM = List.of(
            Set.of("Primary.formLoginPage", "Primary.formLoginProcessing"),
            Set.of("Ott.singleOttRequestEmail", "Single.ott.loginProcessing"));

    private void addUrlWithContext(Map<String, List<String>> map, String url, String context) {
        if (url == null) return;
        map.computeIfAbsent(url, k -> new ArrayList<>()).add(context);
    }
}
