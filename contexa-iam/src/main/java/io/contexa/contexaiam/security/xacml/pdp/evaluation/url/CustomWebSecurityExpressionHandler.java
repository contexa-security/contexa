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
package io.contexa.contexaiam.security.xacml.pdp.evaluation.url;

import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyAuthorizationManagerFactories;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionParsers;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyFunctions;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionSandbox;
import io.contexa.contexaiam.security.xacml.pip.context.AuthorizationContext;
import io.contexa.contexaiam.security.xacml.pip.context.ContextHandler;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.expression.DefaultHttpSecurityExpressionHandler;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.util.function.Supplier;

/**
 * Expression handler for database-stored URL policies. Every evaluation context is restricted by
 * {@link PolicyExpressionSandbox}: no type references beyond {@code java.time} value types, no
 * constructors, no bean references and no access to reflection or process APIs.
 */
@Slf4j
public class CustomWebSecurityExpressionHandler extends DefaultHttpSecurityExpressionHandler {

    private final ContextHandler contextHandler;
    private final AuditLogRepository auditLogRepository;
    private final ZeroTrustActionRepository actionRedisRepository;
    /**
     * What the roots of this handler decide {@code hasRole}, {@code isAuthenticated} and the like with: an
     * {@code AuthenticationTrustResolverImpl}, the given role hierarchy and the {@code ROLE_} prefix.
     */
    private final DefaultAuthorizationManagerFactory<Object> rootAuthorizationManagerFactory;

    public CustomWebSecurityExpressionHandler(ContextHandler contextHandler,
                                              AuditLogRepository auditLogRepository,
                                              ZeroTrustActionRepository actionRedisRepository,
                                              RoleHierarchy roleHierarchy) {
        this.contextHandler = contextHandler;
        this.auditLogRepository = auditLogRepository;
        this.actionRedisRepository = actionRedisRepository;
        this.rootAuthorizationManagerFactory = PolicyAuthorizationManagerFactories.create(roleHierarchy);
        super.setAuthorizationManagerFactory(PolicyAuthorizationManagerFactories.create(roleHierarchy));
        super.setExpressionParser(PolicyExpressionParsers.create());
    }

    @Override
    public EvaluationContext createEvaluationContext(Supplier<? extends Authentication> authentication,
                                                     RequestAuthorizationContext requestContext) {

        Authentication auth = authentication.get();
        HttpServletRequest request = requestContext.getRequest();

        AuthorizationContext authorizationContext = contextHandler.create(auth, request);

        CustomWebSecurityExpressionRoot root = new CustomWebSecurityExpressionRoot(auth, request, authorizationContext, auditLogRepository, actionRedisRepository);

        root.setPermissionEvaluator(getPermissionEvaluator());
        root.setAuthorizationManagerFactory(rootAuthorizationManagerFactory);

        StandardEvaluationContext ctx = new StandardEvaluationContext(root);
        PolicyExpressionSandbox.apply(ctx);
        PolicyFunctions.register(ctx);

        ctx.setVariable("ai", root);

        requestContext.getVariables().forEach(ctx::setVariable);

        return ctx;
    }
}