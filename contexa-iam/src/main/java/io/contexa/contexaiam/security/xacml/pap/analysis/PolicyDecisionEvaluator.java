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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator.CombinedDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyAuthorizationManagerFactories;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionSandbox;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyFunctions;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.CustomMethodSecurityExpressionHandler;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyExpressionConverter;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher.CompiledTarget;
import lombok.RequiredArgsConstructor;
import org.springframework.core.convert.TypeDescriptor;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.MethodExecutor;
import org.springframework.expression.MethodResolver;
import org.springframework.expression.TypedValue;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.security.access.expression.DenyAllPermissionEvaluator;
import org.springframework.security.access.expression.SecurityExpressionRoot;
import org.springframework.security.access.hierarchicalroles.NullRoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Decides what the enforcement points would decide for a user, without a request. The policy simulator, the access
 * matrix and the impact analysis all decide here, so what they show is one answer and the one the user gets.
 *
 * <p>URL decisions follow the URL enforcement point and method decisions the {@code @Protectable} method enforcement
 * point: the same executable policy filter and evaluation order ({@link PolicyEvaluationOrder}), the same condition
 * expression built from the policy rules ({@link PolicyExpressionConverter} for URL policies and
 * {@link CustomMethodSecurityExpressionHandler#buildPolicyCondition(Policy)} for method policies), the same rejection of
 * a policy that cannot be loaded, the same effect handling ({@link PolicyCombiningEvaluator#applyEffect}) and the same
 * combining evaluator with the settings {@link PolicyCombiningProperties} holds.</p>
 *
 * <p>Conditions are evaluated in the policy expression sandbox against a Spring Security expression root that holds the
 * authorities of the user. Facts that exist only for a live request or invocation cannot be known here; what was
 * assumed instead is told with the decision ({@link Assumption}).</p>
 */
@RequiredArgsConstructor
public class PolicyDecisionEvaluator {

    private static final String METHOD_TARGET = "METHOD";
    private static final String URL_TARGET = "URL";
    private static final SimulatedAiAssessment SIMULATED_AI_ASSESSMENT = new SimulatedAiAssessment();
    private static final MethodResolver SIMULATED_AI_RESOLVER = new SimulatedAiAssessmentResolver();
    private static final Pattern STRING_LITERAL = Pattern.compile(SpelLiteral.PATTERN + "|\"[^\"]*\"");
    private static final Pattern AI_ASSESSMENT = Pattern.compile("#ai\\b");
    /** The names only the expression root of a live request or invocation has, and the variables only it sets. */
    private static final Pattern REQUEST_FACT = Pattern.compile(
            "\\b(?:hasIpAddress|hasPermission|request|filterObject|returnObject)\\b|#(?!ai\\b)\\w+(?!\\w|\\s*\\()");

    /**
     * Order in which the URL policy query of the policy retrieval point returns policies; the URL
     * enforcement point sorts that list stably by priority.
     */
    private static final Comparator<Policy> URL_RETRIEVAL_ORDER = Comparator
            .<Policy>comparingInt(policy -> PolicyEvaluationOrder.lowestTargetOrder(policy, URL_TARGET, null))
            .thenComparingInt(Policy::getPriority);

    private final RoleHierarchy roleHierarchy;
    private final PolicyCombiningEvaluator combiningEvaluator;
    private final PolicyCombiningProperties combiningProperties;
    private final PolicyExpressionConverter urlExpressionConverter = new PolicyExpressionConverter();
    private final ExpressionParser expressionParser = new SpelExpressionParser();

    /** What a decision was made on without knowing it. */
    public enum Assumption {
        /** The condition asks for the AI assessment of the request, which is taken as satisfied. */
        AI_ASSESSMENT_SATISFIED,
        /** The condition asks for facts of the request or of the call, which are taken as not satisfied. */
        REQUEST_FACTS_NOT_SATISFIED,
        /** The condition fails to evaluate, for which the enforcement point denies. */
        CONDITION_FAILED
    }

    /** Opens the given policies as they are enforced now. */
    public Policies open(Collection<Policy> policies) {
        return open(policies, null);
    }

    /**
     * Opens the given policies with the candidate applied: it stands in for the stored policy of its id, or beside the
     * stored ones, and takes part as deployed, whatever its approval state.
     */
    public Policies open(Collection<Policy> policies, Policy candidate) {
        List<Policy> applied = new ArrayList<>();
        if (candidate != null) {
            applied.add(candidate);
        }
        for (Policy stored : policies) {
            if (candidate == null || candidate.getId() == null || !candidate.getId().equals(stored.getId())) {
                applied.add(stored);
            }
        }
        return new Policies(applied, candidate);
    }

    /** A user the policies decide on, with the authorities they hold. */
    public Subject subject(String username, Collection<? extends GrantedAuthority> authorities) {
        return new Subject(UsernamePasswordAuthenticationToken.authenticated(username, null, authorities), roleHierarchy);
    }

    /** As {@link #subject(String, Collection)}, with only the given authorities: none is reached through the hierarchy. */
    public Subject subjectWithoutHierarchy(String username, Collection<? extends GrantedAuthority> authorities) {
        return new Subject(UsernamePasswordAuthenticationToken.authenticated(username, null, authorities),
                new NullRoleHierarchy());
    }

    /**
     * The decision of the policies on a target.
     *
     * @param granted                 whether the enforcement point would let the user through
     * @param decidingPolicy          the policy whose decision it is, null when it is the no-matching-policy decision
     * @param decidingExpression      the condition of that policy as the enforcement point builds it
     * @param allowApplies            whether a policy that allows applies to the user
     * @param denyApplies             whether a policy that denies applies to the user
     * @param combined                the combined decision with the settings it was made under
     * @param assumptions             what the decision was made on without knowing it
     */
    public record Decision(boolean granted, Policy decidingPolicy, String decidingExpression, boolean allowApplies,
                           boolean denyApplies, CombinedDecision combined, Set<Assumption> assumptions) {
    }

    /** The outcome of one policy; a null decision is NotApplicable. */
    private record Outcome(AuthorizationDecision decision, String expression, boolean satisfied,
                           Set<Assumption> assumptions) {
    }

    private record Condition(boolean satisfied, Set<Assumption> assumptions) {
    }

    /** One user: the outcome of each policy is worked out once, however many targets are asked about. */
    public final class Subject {

        private final Authentication authentication;
        private final StandardEvaluationContext context;
        private final Map<Policy, Outcome> urlOutcomes = new IdentityHashMap<>();
        private final Map<Policy, Outcome> methodOutcomes = new IdentityHashMap<>();

        private Subject(Authentication authentication, RoleHierarchy hierarchy) {
            this.authentication = authentication;
            SimulationExpressionRoot root = new SimulationExpressionRoot(authentication);
            root.setAuthorizationManagerFactory(PolicyAuthorizationManagerFactories.create(hierarchy));
            root.setPermissionEvaluator(new DenyAllPermissionEvaluator());
            this.context = new StandardEvaluationContext(root);
            PolicyExpressionSandbox.apply(context);
            PolicyFunctions.register(context);
            context.getMethodResolvers().add(0, SIMULATED_AI_RESOLVER);
            context.setVariable("ai", SIMULATED_AI_ASSESSMENT);
        }

        private Outcome outcome(Policies policies, Policy policy, boolean methodTarget) {
            return methodTarget
                    ? methodOutcomes.computeIfAbsent(policy, asked -> methodOutcome(policies, asked))
                    : urlOutcomes.computeIfAbsent(policy, asked -> urlOutcome(policies, asked));
        }

        /**
         * Evaluates a URL policy like the URL enforcement point. A policy that is rejected while loading is a constant
         * Deny there, whatever its effect.
         */
        private Outcome urlOutcome(Policies policies, Policy policy) {
            String expression;
            try {
                expression = urlExpressionConverter.toExpression(policy);
            } catch (RuntimeException e) {
                // The enforcement point rejects a policy whose condition cannot be converted.
                return new Outcome(new AuthorizationDecision(false), null, false, Set.of());
            }
            if (urlExpressionConverter.findLoadViolation(policy, expression) != null
                    || UrlPolicyTargetMatcher.findUnreadableTarget(policy).isPresent()) {
                return new Outcome(new AuthorizationDecision(false), expression, false, Set.of());
            }
            return applied(policy, evaluate(policies, expression), expression);
        }

        /**
         * Evaluates a method policy like the method enforcement point. A rejected condition is replaced
         * by the constant condition that yields Deny for the policy effect.
         */
        private Outcome methodOutcome(Policies policies, Policy policy) {
            String condition = CustomMethodSecurityExpressionHandler.buildPolicyCondition(policy);
            String evaluated = PolicyExpressionValidator.findViolation(condition).isPresent()
                    ? CustomMethodSecurityExpressionHandler.rejectedPolicyCondition(policy)
                    : condition;
            return applied(policy, evaluate(policies, evaluated), condition);
        }

        private Outcome applied(Policy policy, Condition condition, String expression) {
            if (condition.assumptions().contains(Assumption.CONDITION_FAILED)) {
                // Both enforcement points deny when a condition fails to evaluate, whatever the effect of its policy.
                return new Outcome(new AuthorizationDecision(false), expression, false, condition.assumptions());
            }
            return new Outcome(PolicyCombiningEvaluator.applyEffect(policy.getEffect(), condition.satisfied()), expression,
                    condition.satisfied(), condition.assumptions());
        }

        private Condition evaluate(Policies policies, String expression) {
            String withoutText = STRING_LITERAL.matcher(expression).replaceAll("''");
            EnumSet<Assumption> assumptions = EnumSet.noneOf(Assumption.class);
            if (AI_ASSESSMENT.matcher(withoutText).find()) {
                assumptions.add(Assumption.AI_ASSESSMENT_SATISFIED);
            }
            boolean requestFacts = REQUEST_FACT.matcher(withoutText).find();
            if (requestFacts) {
                assumptions.add(Assumption.REQUEST_FACTS_NOT_SATISFIED);
            }
            try {
                boolean satisfied = Boolean.TRUE.equals(policies.parsed(expression).getValue(context, Boolean.class));
                return new Condition(satisfied, assumptions);
            } catch (RuntimeException e) {
                if (!requestFacts) {
                    assumptions.add(Assumption.CONDITION_FAILED);
                }
                return new Condition(false, assumptions);
            }
        }
    }

    /**
     * A set of policies in the order they are enforced in, with the combining settings they are enforced under. Not for
     * use by more than one thread.
     */
    public final class Policies {

        private final List<Policy> urlPolicies;
        private final Map<Policy, List<CompiledTarget>> compiledTargets = new IdentityHashMap<>();
        private final Map<String, List<Policy>> methodPolicies = new HashMap<>();
        private final Map<String, Expression> parsedExpressions = new HashMap<>();
        private final CombiningAlgorithm algorithm;
        private final NoPolicyDecision noMatchingUrlPolicyDecision;
        private final NoPolicyDecision missingMethodPolicyDecision;

        private Policies(List<Policy> policies, Policy candidate) {
            this.algorithm = combiningProperties.getCombiningAlgorithm();
            this.noMatchingUrlPolicyDecision = combiningProperties.getNoMatchingUrlPolicyDecision();
            this.missingMethodPolicyDecision = combiningProperties.getMissingMethodPolicyDecision();
            List<Policy> executable = policies.stream()
                    .filter(policy -> policy == candidate || PolicyEvaluationOrder.isExecutable(policy))
                    .toList();
            this.urlPolicies = executable.stream()
                    .filter(policy -> policy.getTargets().stream()
                            .anyMatch(target -> URL_TARGET.equals(target.getTargetType())))
                    .sorted(URL_RETRIEVAL_ORDER)
                    .sorted(PolicyEvaluationOrder.urlOrder())
                    .toList();
            for (Policy policy : executable) {
                policy.getTargets().stream()
                        .filter(target -> METHOD_TARGET.equals(target.getTargetType()))
                        .map(target -> target.getTargetIdentifier())
                        .distinct()
                        .forEach(method -> methodPolicies.computeIfAbsent(method, name -> new ArrayList<>()).add(policy));
            }
            methodPolicies.forEach((method, bound) -> bound.sort(PolicyEvaluationOrder.methodOrder(method)));
        }

        /** Every URL policy that is enforced, in the order the URL enforcement point asks them. */
        public List<Policy> urlPolicies() {
            return urlPolicies;
        }

        /** The policies the URL enforcement point asks about a request, in its order. */
        public List<Policy> matchingUrl(String path, String httpMethod) {
            if (path == null) {
                return List.of();
            }
            return urlPolicies.stream()
                    .filter(policy -> compiledTargets.computeIfAbsent(policy, Policies::compile).stream()
                            .anyMatch(target -> target.matches(path, httpMethod)))
                    .toList();
        }

        private static List<CompiledTarget> compile(Policy policy) {
            return policy.getTargets().stream()
                    .map(UrlPolicyTargetMatcher::compile)
                    .flatMap(Optional::stream)
                    .toList();
        }

        /** The policies the method enforcement point asks about a call, in its order. */
        public List<Policy> matchingMethod(String methodIdentifier) {
            return Objects.requireNonNullElse(methodPolicies.get(methodIdentifier), List.of());
        }

        /** The decision of URL policies that match a request. */
        public Decision decideUrl(List<Policy> matching, Subject subject) {
            return decide(matching, subject, false, noMatchingUrlPolicyDecision);
        }

        /** The decision of method policies that are bound to a method. */
        public Decision decideMethod(List<Policy> matching, Subject subject) {
            return decide(matching, subject, true, missingMethodPolicyDecision);
        }

        private Decision decide(List<Policy> matching, Subject subject, boolean methodTarget,
                                NoPolicyDecision noPolicyDecision) {
            List<AuthorizationDecision> decisions = new ArrayList<>(matching.size());
            List<Outcome> outcomes = new ArrayList<>(matching.size());
            boolean allowApplies = false;
            boolean denyApplies = false;
            for (Policy policy : matching) {
                Outcome outcome = subject.outcome(this, policy, methodTarget);
                outcomes.add(outcome);
                decisions.add(outcome.decision());
                if (outcome.satisfied()) {
                    allowApplies |= policy.getEffect() != Policy.Effect.DENY;
                    denyApplies |= policy.getEffect() == Policy.Effect.DENY;
                }
            }
            // The user is signed in, so a URL no policy names is granted under AUTHENTICATED, as at the enforcement point.
            CombinedDecision combined = combiningEvaluator.combine(decisions, algorithm, noPolicyDecision,
                    subject.authentication);
            boolean granted = combined.decision().isGranted();
            int deciding = combined.noPolicyDecisionApplied() ? -1 : decidingIndex(decisions, granted);

            // Under FIRST_APPLICABLE the policies after the deciding one are not asked, so nothing is assumed of them.
            int asked = deciding >= 0 && combined.algorithm() == CombiningAlgorithm.FIRST_APPLICABLE
                    ? deciding + 1 : outcomes.size();
            EnumSet<Assumption> assumptions = EnumSet.noneOf(Assumption.class);
            outcomes.subList(0, asked).forEach(outcome -> assumptions.addAll(outcome.assumptions()));
            return new Decision(granted, deciding >= 0 ? matching.get(deciding) : null,
                    deciding >= 0 ? outcomes.get(deciding).expression() : null, allowApplies, denyApplies, combined,
                    assumptions);
        }

        private Expression parsed(String expression) {
            return parsedExpressions.computeIfAbsent(expression, expressionParser::parseExpression);
        }
    }

    /**
     * Returns the index of the policy whose decision the combining algorithm returned: the first
     * applicable decision with the combined outcome, or -1 when no applicable decision has it.
     */
    private static int decidingIndex(List<AuthorizationDecision> decisions, boolean granted) {
        for (int index = 0; index < decisions.size(); index++) {
            AuthorizationDecision decision = decisions.get(index);
            if (decision != null && decision.isGranted() == granted) {
                return index;
            }
        }
        return -1;
    }

    /**
     * Expression root with the Spring Security operations shared by the URL and method expression
     * roots of the enforcement points.
     */
    private static final class SimulationExpressionRoot extends SecurityExpressionRoot<Object> {

        /**
         * The root decides on no secured object: the managers its operations ask are given {@code null}, as with the
         * root that was built from the authentication alone.
         */
        private SimulationExpressionRoot(Authentication authentication) {
            super(() -> authentication, null);
        }
    }

    /**
     * Stands in for the AI assessment that only exists for a live request or invocation.
     */
    private static final class SimulatedAiAssessment {
    }

    /**
     * Resolves every method called on the simulated AI assessment to a satisfied result.
     */
    private static final class SimulatedAiAssessmentResolver implements MethodResolver {

        private static final TypedValue SATISFIED = new TypedValue(Boolean.TRUE);

        @Override
        public MethodExecutor resolve(EvaluationContext context, Object targetObject, String name,
                                      List<TypeDescriptor> argumentTypes) {
            return targetObject instanceof SimulatedAiAssessment
                    ? (evaluationContext, target, arguments) -> SATISFIED
                    : null;
        }
    }
}
