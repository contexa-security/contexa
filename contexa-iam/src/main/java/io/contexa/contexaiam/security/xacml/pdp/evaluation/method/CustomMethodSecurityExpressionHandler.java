/*
 * Copyright 2026 The Contexa Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */
package io.contexa.contexaiam.security.xacml.pdp.evaluation.method;

import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyAuthorizationManagerFactories;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionParsers;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyFunctions;
import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pip.context.AuthorizationContext;
import io.contexa.contexaiam.security.xacml.pip.context.ContextHandler;
import io.contexa.contexaiam.security.xacml.prp.PolicyRetrievalPoint;
import lombok.extern.slf4j.Slf4j;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.aop.support.AopUtils;
import org.springframework.context.expression.MethodBasedEvaluationContext;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;
import org.springframework.util.CollectionUtils;
import org.springframework.util.StringUtils;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import java.util.stream.Collectors;

@Slf4j
public class CustomMethodSecurityExpressionHandler extends DefaultMethodSecurityExpressionHandler {

    private static final String ALWAYS_SATISFIED = "true";
    private static final String NEVER_SATISFIED = "false";

    private final PolicyRetrievalPoint policyRetrievalPoint;
    private final ContextHandler contextHandler;
    private final AuditLogRepository auditLogRepository;
    private final ZeroTrustActionRepository actionRedisRepository;
    private final PolicyCombiningProperties policyCombiningProperties;
    /**
     * What the roots of this handler decide {@code hasRole}, {@code isAuthenticated} and the like with: the trust
     * resolver, the role hierarchy and the role prefix this handler holds.
     */
    private final DefaultAuthorizationManagerFactory<Object> rootAuthorizationManagerFactory;
    private final Set<String> reportedRejections = ConcurrentHashMap.newKeySet();

    public CustomMethodSecurityExpressionHandler(
            SecurityZeroTrustProperties securityZeroTrustProperties,
            CompositePermissionEvaluator compositePermissionEvaluator,
            RoleHierarchy roleHierarchy,
            PolicyRetrievalPoint policyRetrievalPoint,
            ContextHandler contextHandler,
            AuditLogRepository auditLogRepository,
            ZeroTrustActionRepository actionRedisRepository) {
        this(securityZeroTrustProperties, compositePermissionEvaluator, roleHierarchy,
                policyRetrievalPoint, contextHandler, auditLogRepository, actionRedisRepository,
                new PolicyCombiningProperties());
    }

    public CustomMethodSecurityExpressionHandler(
            SecurityZeroTrustProperties securityZeroTrustProperties,
            CompositePermissionEvaluator compositePermissionEvaluator,
            RoleHierarchy roleHierarchy,
            PolicyRetrievalPoint policyRetrievalPoint,
            ContextHandler contextHandler,
            AuditLogRepository auditLogRepository,
            ZeroTrustActionRepository actionRedisRepository,
            PolicyCombiningProperties policyCombiningProperties) {
        Assert.notNull(policyRetrievalPoint, "PolicyRetrievalPoint cannot be null");
        Assert.notNull(securityZeroTrustProperties, "SecurityZeroTrustProperties cannot be null");
        this.policyRetrievalPoint = policyRetrievalPoint;
        this.contextHandler = contextHandler;
        this.auditLogRepository = auditLogRepository;
        this.actionRedisRepository = actionRedisRepository;
        this.policyCombiningProperties = policyCombiningProperties != null
                ? policyCombiningProperties : new PolicyCombiningProperties();
        super.setExpressionParser(PolicyExpressionParsers.create());
        super.setPermissionEvaluator(compositePermissionEvaluator);
        super.setAuthorizationManagerFactory(PolicyAuthorizationManagerFactories.create(roleHierarchy));
        this.rootAuthorizationManagerFactory = PolicyAuthorizationManagerFactories.create(roleHierarchy);
    }

    @Override
    public EvaluationContext createEvaluationContext(Supplier<? extends Authentication> authentication,
                                                     MethodInvocation mi) {
        Method method = resolveSpecificMethod(mi);
        String ownerField = extractOwnerFieldFromMethod(method);
        Authentication auth = authentication.get();
        AuthorizationContext authorizationContext = contextHandler.create(auth, mi);

        CustomMethodSecurityExpressionRoot root = new CustomMethodSecurityExpressionRoot(
                auth, authorizationContext, auditLogRepository, actionRedisRepository);
        root.setOwnerField(ownerField);
        root.setPermissionEvaluator(getPermissionEvaluator());
        root.setAuthorizationManagerFactory(rootAuthorizationManagerFactory);
        root.setThis(mi.getThis());

        MethodBasedEvaluationContext ctx = new MethodBasedEvaluationContext(
                root, method, mi.getArguments(), getParameterNameDiscoverer());
        ctx.setBeanResolver(getBeanResolver());
        PolicyFunctions.register(ctx);
        ctx.setVariable("ai", root);
        if (StringUtils.hasText(ownerField)) {
            ctx.setVariable("ownerField", ownerField);
        }

        String params = Arrays.stream(method.getParameterTypes())
                .map(Class::getSimpleName)
                .collect(Collectors.joining(","));
        String methodIdentifier = String.format("%s.%s(%s)",
                method.getDeclaringClass().getName(), method.getName(), params);

        List<Policy> policies = policyRetrievalPoint.findMethodPolicies(methodIdentifier);
        ctx.setVariable("methodPolicyPlan", buildPolicyPlan(policies, methodIdentifier));
        return ctx;
    }

    private Method resolveSpecificMethod(MethodInvocation mi) {
        Method method = mi.getMethod();
        Object target = mi.getThis();
        if (target == null) {
            return method;
        }
        Class<?> targetClass = AopProxyUtils.ultimateTargetClass(target);
        return targetClass == null ? method : AopUtils.getMostSpecificMethod(method, targetClass);
    }

    private String extractOwnerFieldFromMethod(Method method) {
        Protectable protectable = method.getAnnotation(Protectable.class);
        return protectable != null && StringUtils.hasText(protectable.ownerField())
                ? protectable.ownerField() : null;
    }

    private MethodPolicyPlan buildPolicyPlan(List<Policy> policies, String methodIdentifier) {
        List<Policy> executablePolicies = CollectionUtils.isEmpty(policies)
                ? List.of()
                : policies.stream()
                .filter(PolicyEvaluationOrder::isExecutable)
                .sorted(PolicyEvaluationOrder.methodOrder(methodIdentifier))
                .toList();
        List<Expression> expressions = executablePolicies.stream()
                .map(this::parsePolicyExpression)
                .toList();
        List<MethodPolicyMetadata> metadata = executablePolicies.stream()
                .map(policy -> new MethodPolicyMetadata(
                        policy.getId(), policy.getEffect(), policy.getPriority(), policy.grantsByRole()))
                .toList();
        return new MethodPolicyPlan(
                expressions,
                policyCombiningProperties.getCombiningAlgorithm(),
                policyCombiningProperties.getMissingMethodPolicyDecision(),
                metadata);
    }

    /**
     * Parses the condition of a policy. A condition rejected by {@link PolicyExpressionValidator}
     * is replaced by a constant that yields Deny for the policy effect (an ALLOW condition that never
     * holds, or a DENY condition that always holds), because dropping the policy could fall back to
     * the missing-policy decision.
     */
    private Expression parsePolicyExpression(Policy policy) {
        String violation;
        try {
            Expression expression = getExpressionParser().parseExpression(buildPolicyCondition(policy));
            violation = PolicyExpressionValidator.findViolation(expression).orElse(null);
            if (violation == null) {
                return expression;
            }
        } catch (RuntimeException e) {
            violation = "Policy expression cannot be parsed: " + e.getMessage();
        }
        reportRejectedPolicy(policy, violation);
        return getExpressionParser().parseExpression(rejectedPolicyCondition(policy));
    }

    private void reportRejectedPolicy(Policy policy, String violation) {
        if (reportedRejections.add(policy.getId() + ":" + violation)) {
            log.error("Method policy rejected while building the policy plan, it is evaluated as deny. "
                    + "policyId={}, name={}, reason={}", policy.getId(), policy.getName(), violation);
        }
    }

    /**
     * Builds the policy condition. The effect is applied by the enforcement point: ALLOW turns the
     * condition into Permit or Deny, DENY turns a satisfied condition into Deny and an unsatisfied
     * one into NotApplicable. A policy without conditions always applies.
     */
    public static String buildPolicyCondition(Policy policy) {
        String conditionExpression = policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .map(condition -> "(" + condition.getExpression() + ")")
                .collect(Collectors.joining(" and "));
        return conditionExpression.isEmpty() ? ALWAYS_SATISFIED : conditionExpression;
    }

    /**
     * Condition that replaces a rejected policy condition: it yields Deny for the policy effect,
     * an ALLOW condition that never holds or a DENY condition that always holds.
     */
    public static String rejectedPolicyCondition(Policy policy) {
        return policy.getEffect() == Policy.Effect.DENY ? ALWAYS_SATISFIED : NEVER_SATISFIED;
    }
}
