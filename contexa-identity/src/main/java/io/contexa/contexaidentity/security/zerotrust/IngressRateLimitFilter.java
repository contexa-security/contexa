/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexaidentity.security.zerotrust;

import io.contexa.contexacommon.security.RequestPaths;
import io.contexa.contexacommon.security.network.ClientIpResolutionPolicy;
import io.contexa.contexacommon.security.network.ClientIpResolver;
import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pre-authentication servlet filter applying {@link IngressRateLimitService} on {@code GLOBAL}, {@code IP}
 * (resolved with {@link ClientIpResolver} honoring trusted proxies), {@code CONFIRMATION_POLL}, and {@code AUTHZEN}
 * tiers before Spring Security, JDBC, or LLM work executes. Registered only when
 * {@code contexa.security.zerotrust.agent.ingress-rate-limit.enabled=true}.
 */
public class IngressRateLimitFilter extends OncePerRequestFilter {

    private final IngressRateLimitService rateLimiter;
    private final ClientIpResolutionPolicy ipPolicy;
    private final String authzenBasePath;

    public IngressRateLimitFilter(IngressRateLimitService rateLimiter, ClientIpResolutionPolicy ipPolicy,
                                  String authzenBasePath) {
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter");
        this.ipPolicy = ipPolicy;
        String normalized = (authzenBasePath != null && !authzenBasePath.isBlank())
                ? authzenBasePath.trim().replaceAll("/+$", "")
                : "/contexa/authzen";
        this.authzenBasePath = normalized.isEmpty() ? "/contexa/authzen" : normalized;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = RequestPaths.of(request);
        return "/error".equals(path) || "/api/health".equals(path) || "/favicon.ico".equals(path)
                || path.startsWith("/actuator/");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!rateLimiter.isEnabled()) {
            chain.doFilter(request, response);
            return;
        }
        String clientIp = ClientIpResolver.resolve(request, ipPolicy);
        if (clientIp == null || clientIp.isBlank()) {
            clientIp = "unknown";
        }
        String path = RequestPaths.of(request);
        Map<IngressRateLimitService.Tier, String> checks = new LinkedHashMap<>();
        checks.put(IngressRateLimitService.Tier.GLOBAL, "global");
        checks.put(IngressRateLimitService.Tier.IP, clientIp);
        if ("/contexa/api/agent-confirmations".equals(path) || path.startsWith("/contexa/api/agent-confirmations/")) {
            checks.put(IngressRateLimitService.Tier.CONFIRMATION_POLL, clientIp);
        }
        if (path.startsWith(authzenBasePath + "/")) {
            checks.put(IngressRateLimitService.Tier.AUTHZEN, clientIp);
        }
        IngressRateLimitService.Decision decision = rateLimiter.tryAdmitAll(checks);
        if (!decision.admitted()) {
            response.setStatus(429);
            response.setHeader("Retry-After", Long.toString(Math.max(1L, decision.retryAfterSeconds())));
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("{\"error\":\"INGRESS_RATE_LIMIT\",\"tier\":\""
                    + (decision.tier() != null ? decision.tier().name() : "UNKNOWN")
                    + "\",\"limit\":" + decision.limit() + "}");
            return;
        }
        chain.doFilter(request, response);
    }
}
