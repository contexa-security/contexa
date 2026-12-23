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
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto.DuplicateType;
import io.contexa.contexaiam.security.xacml.pap.service.PolicySynchronizationService;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.OpAnd;
import org.springframework.expression.spel.ast.OpOr;
import org.springframework.expression.spel.ast.StringLiteral;
import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Finds the policies that can go without changing a decision: another policy in force has the same effect, names every
 * request the policy names and decides those requests the same way. An administrator deletes what is called a duplicate,
 * so a policy is called one only when that is certain from the policies themselves.
 * <p>
 * With FIRST_APPLICABLE the first policy that decides ends the evaluation. An ALLOW policy always decides, because a
 * condition that is not met is a denial; a DENY policy decides only when its condition is met. So the later of two
 * policies is not needed when whoever meets its conditions meets those of the earlier one. The earlier one is not needed
 * only when nothing between the two decides otherwise, and an ALLOW policy only when both have the same conditions:
 * without it, the people it turned away would be asked the conditions of the later one. URL policies of one priority have
 * no fixed order, so for them both orders have to be safe.
 * <p>
 * The automatic policies of roles are alternatives of one another: the denial of one does not count once the policy of
 * another role lets the user in, while the denial of a written policy always counts. So an automatic policy and a written
 * one do not decide in place of each other, even with the same conditions.
 */
@RequiredArgsConstructor
public class PolicyDuplicateDetector {

    private static final String URL_TARGET = "URL";
    private static final String METHOD_TARGET = "METHOD";
    private static final String ANY_METHOD = "ANY";
    /** The variable of an address pattern, which a condition reads as #name. */
    private static final Pattern ADDRESS_VARIABLE = Pattern.compile("\\{\\*?([A-Za-z_]\\w*)");
    private static final SpelExpressionParser PARSER = new SpelExpressionParser();
    /** The order in which the policy to keep is chosen: the one evaluated first, then the older one. */
    private static final Comparator<Policy> KEPT_FIRST = Comparator.comparingInt(Policy::getPriority)
            .thenComparing(Policy::getId, Comparator.nullsLast(Long::compareTo));

    private final PolicyRepository policyRepository;
    private final RoleHierarchy roleHierarchy;
    private final MessageSource messageSource;

    /** How the decisions of several policies are joined; the default until the settings are given. */
    @Setter
    private PolicyCombiningProperties combiningProperties = new PolicyCombiningProperties();

    /** The policy in force that makes the candidate unnecessary, empty when the candidate decides something of its own. */
    public List<DuplicatePolicyDto> detect(Policy candidate) {
        return detect(candidate, policyRepository.findAllWithDetails());
    }

    public List<DuplicatePolicyDto> detect(Policy candidate, List<Policy> existingPolicies) {
        List<Facts> active = activeOf(existingPolicies);
        return redundancyOf(new Facts(candidate), active, active, false, reachable()).stream().toList();
    }

    /**
     * Every active policy that can go, each with the policy that decides in its place. Of two policies that replace each
     * other only one is reported, so deleting all the reported ones changes no decision either. A policy is compared only
     * with the policies whose address starts as its own does, or that name the same method: no other can name its requests.
     */
    public List<DuplicatePolicyDto> detectAll(List<Policy> policies) {
        List<Facts> active = activeOf(policies);
        Map<String, List<Facts>> byStart = new HashMap<>();
        for (Facts facts : active) {
            facts.policy.getTargets().stream().map(PolicyDuplicateDetector::startOf).distinct()
                    .forEach(start -> byStart.computeIfAbsent(start, key -> new ArrayList<>()).add(facts));
        }
        Function<String, Set<String>> reachable = reachable();
        List<DuplicatePolicyDto> duplicates = new ArrayList<>();
        for (Facts facts : active) {
            redundancyOf(facts, namedAlike(facts, byStart), active, true, reachable).ifPresent(duplicates::add);
        }
        return duplicates;
    }

    static List<Facts> activeOf(List<Policy> policies) {
        return policies.stream().filter(Policy::getIsActive).map(Facts::new).toList();
    }

    /** The policies that can name every request the first target of the policy names. */
    private static Collection<Facts> namedAlike(Facts facts, Map<String, List<Facts>> byStart) {
        Optional<PolicyTarget> first = facts.policy.getTargets().stream().findFirst();
        if (first.isEmpty()) {
            return List.of();
        }
        Set<Facts> alike = new LinkedHashSet<>();
        for (String start = startOf(first.get()); ; start = start.substring(0, start.lastIndexOf('/'))) {
            alike.addAll(byStart.getOrDefault(start, List.of()));
            if (!start.startsWith(URL_TARGET + "/")) {
                return alike;
            }
        }
    }

    /** The segments of an address before the first one with a wildcard, or the whole identifier of another target. */
    private static String startOf(PolicyTarget target) {
        String identifier = String.valueOf(target.getTargetIdentifier());
        if (!URL_TARGET.equals(target.getTargetType())) {
            return target.getTargetType() + ':' + identifier;
        }
        StringBuilder start = new StringBuilder(URL_TARGET);
        for (String segment : identifier.split("/")) {
            if (segment.indexOf('*') >= 0 || segment.indexOf('?') >= 0 || segment.indexOf('{') >= 0) {
                break;
            }
            if (!segment.isEmpty()) {
                start.append('/').append(segment);
            }
        }
        return start.toString();
    }

    /**
     * The policy among the others that decides in place of the given one.
     *
     * @param active   every active policy, the ones evaluated between the two among them
     * @param oneOfTwo whether a policy that replaces the other as well is left out when it is the one to keep
     */
    Optional<DuplicatePolicyDto> redundancyOf(Facts policy, Collection<Facts> others, List<Facts> active,
                                              boolean oneOfTwo, Function<String, Set<String>> reachable) {
        List<Match> matches = new ArrayList<>();
        for (Facts other : others) {
            // Only a policy in force decides in place of another: one that waits for approval may never.
            if (other.executable && other.policy.getEffect() == policy.policy.getEffect()
                    && other.ofARole == policy.ofARole
                    && !isSamePolicy(policy.policy, other.policy) && other.namesAllOf(policy)) {
                DuplicateType type = typeOf(policy, other, reachable);
                if (type != null) {
                    matches.add(new Match(other, type, policy.hasConditionsOf(other)));
                }
            }
        }
        matches.sort(Comparator.comparing(Match::type).thenComparing(match -> match.kept().policy, KEPT_FIRST));
        for (Match match : matches) {
            Facts kept = match.kept();
            if (!decidesInPlaceOf(kept, policy, match.sameConditions(), active)) {
                continue;
            }
            boolean theOtherGoes = oneOfTwo && policy.executable && match.sameConditions() && policy.namesAllOf(kept)
                    && KEPT_FIRST.compare(policy.policy, kept.policy) < 0
                    && decidesInPlaceOf(policy, kept, true, active);
            if (!theOtherGoes) {
                return Optional.of(duplicate(policy, kept, match.type()));
            }
        }
        return Optional.empty();
    }

    private record Match(Facts kept, DuplicateType type, boolean sameConditions) {
    }

    /** How the conditions of the policy are contained in those of the other, null when that is not certain. */
    private static DuplicateType typeOf(Facts policy, Facts other, Function<String, Set<String>> reachable) {
        if (!policy.isReadable() || !other.isReadable() || policy.readsAnotherAddressThan(other)) {
            return null;
        }
        if (policy.hasConditionsOf(other)) {
            if (!policy.targetKeys().equals(other.targetKeys())) {
                return DuplicateType.SUBSET;
            }
            return policy.expressions().equals(other.expressions()) ? DuplicateType.EXACT : DuplicateType.SEMANTIC;
        }
        // The enforcement point takes hasPermission out of the condition of a URL, and what is left is another condition.
        if (Stream.concat(policy.expressions().stream(), other.expressions().stream())
                .anyMatch(expression -> expression.contains("hasPermission"))) {
            return null;
        }
        if (policy.meansAlso(other, Term::isSame)) {
            return DuplicateType.SUBSET;
        }
        boolean throughTheHierarchy = policy.otherConditions().equals(other.otherConditions())
                && !other.roles().containsAll(policy.roles())
                && policy.meansAlso(other, (leaf, wider) -> leaf.isSame(wider)
                || leaf.role() != null && wider.role() != null && reachable.apply(leaf.role()).contains(wider.role()));
        return throughTheHierarchy ? DuplicateType.HIERARCHY_SUBSUME : null;
    }

    /** Whether every request of the policy is decided as before once the policy is gone and the kept one stays. */
    private boolean decidesInPlaceOf(Facts kept, Facts policy, boolean sameConditions, List<Facts> active) {
        boolean allows = policy.policy.getEffect() == Policy.Effect.ALLOW;
        if (allows && !sameConditions
                && combiningProperties.getCombiningAlgorithm() == CombiningAlgorithm.DENY_OVERRIDES) {
            // There the denial of the policy counts wherever the policy stands.
            return false;
        }
        for (PolicyTarget target : policy.policy.getTargets()) {
            Comparator<Policy> order = URL_TARGET.equals(target.getTargetType()) ? PolicyEvaluationOrder.urlOrder()
                    : PolicyEvaluationOrder.methodOrder(target.getTargetIdentifier());
            if (order.compare(kept.policy, policy.policy) < 0) {
                continue;
            }
            if (allows && !sameConditions || active.stream()
                    .filter(other -> other != kept && !isSamePolicy(policy.policy, other.policy))
                    .filter(other -> order.compare(policy.policy, other.policy) <= 0
                            && order.compare(other.policy, kept.policy) <= 0)
                    .anyMatch(other -> other.decidesOtherwiseThan(policy) && other.namesARequestOf(target))) {
                return false;
            }
        }
        return true;
    }

    private DuplicatePolicyDto duplicate(Facts policy, Facts kept, DuplicateType type) {
        String name = nameOf(policy.policy);
        String keptName = nameOf(kept.policy);
        String reason = switch (type) {
            case EXACT -> msg("msg.policy.duplicate.exact", name, keptName);
            case SEMANTIC -> msg("msg.policy.duplicate.semantic", name, keptName);
            case SUBSET -> msg("msg.policy.duplicate.subset", name, keptName);
            case HIERARCHY_SUBSUME -> msg("msg.policy.duplicate.hierarchy", name, keptName,
                    policy.roles().stream().filter(role -> !kept.roles().contains(role)).collect(Collectors.joining(", ")),
                    String.join(", ", kept.roles()));
        };
        return new DuplicatePolicyDto(reason,
                Stream.of(policy.policy.getId(), kept.policy.getId()).filter(Objects::nonNull).toList(),
                kept.signature(), type, policy.policy.getId(), policy.policy.getName(), kept.policy.getId(),
                kept.policy.getName());
    }

    private static String nameOf(Policy policy) {
        return policy.getName() != null ? policy.getName() : "";
    }

    Function<String, Set<String>> reachable() {
        Map<String, Set<String>> known = new HashMap<>();
        return role -> known.computeIfAbsent(role, name -> roleHierarchy
                .getReachableGrantedAuthorities(List.of(new SimpleGrantedAuthority(name))).stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet()));
    }

    private String msg(String code, Object... args) {
        return messageSource.getMessage(code, args, LocaleContextHolder.getLocale());
    }

    private static boolean isSamePolicy(Policy policy, Policy other) {
        return policy == other || policy.getId() != null && policy.getId().equals(other.getId());
    }

    /** What the comparisons read of a policy, worked out once and only when it is asked for. */
    static final class Facts {

        private final Policy policy;
        private final boolean executable;
        /** Whether it is the automatic policy of a role. */
        private final boolean ofARole;
        private Set<String> targetKeys;
        private Set<String> expressions;
        private Boolean readable;
        private List<Term> conditions;
        private Set<String> roles;
        private Set<String> otherConditions;

        Facts(Policy policy) {
            this.policy = policy;
            this.executable = PolicyEvaluationOrder.isExecutable(policy);
            this.ofARole = PolicySynchronizationService.isAutomatic(policy.getName());
        }

        Set<String> targetKeys() {
            if (targetKeys == null) {
                targetKeys = policy.getTargets().stream()
                        .map(target -> target.getTargetType() + ":" + target.getTargetIdentifier() + ":" + methodOf(target))
                        .collect(Collectors.toCollection(TreeSet::new));
            }
            return targetKeys;
        }

        /** The conditions as they are written. */
        Set<String> expressions() {
            if (expressions == null) {
                expressions = policy.getRules().stream()
                        .flatMap(rule -> rule.getConditions().stream())
                        .map(PolicyCondition::getExpression)
                        .map(expression -> expression == null ? "" : expression.trim())
                        .collect(Collectors.toCollection(TreeSet::new));
            }
            return expressions;
        }

        /** Whether the policy is enforced as it is written: one with a target or a condition that is not is denied. */
        boolean isReadable() {
            if (readable == null) {
                readable = conditions() != null && UrlPolicyTargetMatcher.findUnreadableTarget(policy).isEmpty();
            }
            return readable;
        }

        /** The conditions to compare, null when one of them cannot be read. */
        private List<Term> conditions() {
            if (conditions == null && readable == null) {
                try {
                    PolicyExpressionValidator.validatePolicy(policy);
                    conditions = expressions().stream().map(Term::of).toList();
                } catch (RuntimeException e) {
                    readable = false;
                }
            }
            return conditions;
        }

        /** The roles the conditions name, as the authorities they are granted under. */
        Set<String> roles() {
            if (roles == null) {
                roles = leaves().map(Term::role).filter(Objects::nonNull).collect(Collectors.toCollection(TreeSet::new));
            }
            return roles;
        }

        /** What the conditions ask for besides roles. */
        Set<String> otherConditions() {
            if (otherConditions == null) {
                otherConditions = leaves().filter(leaf -> leaf.role() == null).map(Term::text).collect(Collectors.toSet());
            }
            return otherConditions;
        }

        private Stream<Term> leaves() {
            return conditions().stream().flatMap(Term::leaves);
        }

        /** Whether the two let through the same people, whatever the way the conditions are written. */
        boolean hasConditionsOf(Facts other) {
            return conditions() != null && other.conditions() != null
                    && (expressions().equals(other.expressions())
                    || meansAlso(other, Term::isSame) && other.meansAlso(this, targetTypes(), Term::isSame));
        }

        /** Whether whoever meets the conditions of this policy meets those of the other one. */
        boolean meansAlso(Facts other, BiPredicate<Term, Term> means) {
            return meansAlso(other, targetTypes(), means);
        }

        private boolean meansAlso(Facts other, Set<String> targetTypes, BiPredicate<Term, Term> means) {
            return targetTypes.stream().allMatch(type -> conditionsOn(type).implies(other.conditionsOn(type), means));
        }

        private Set<String> targetTypes() {
            return policy.getTargets().stream().map(PolicyTarget::getTargetType).collect(Collectors.toSet());
        }

        /** The conditions of a policy on a URL are joined with or, those of a policy on a method with and. */
        private Term conditionsOn(String targetType) {
            if (conditions.isEmpty()) {
                return Term.leaf("permitAll", null);
            }
            return conditions.size() == 1 ? conditions.get(0)
                    : new Term(METHOD_TARGET.equals(targetType) ? Join.AND : Join.OR, conditions, null, null);
        }

        /** Whether a condition reads a variable of the address, which another address pattern gives another value. */
        boolean readsAnotherAddressThan(Facts other) {
            if (targetKeys().equals(other.targetKeys())) {
                return false;
            }
            return Stream.concat(policy.getTargets().stream(), other.policy.getTargets().stream())
                    .filter(target -> URL_TARGET.equals(target.getTargetType()))
                    .flatMap(target -> ADDRESS_VARIABLE.matcher(String.valueOf(target.getTargetIdentifier())).results())
                    .map(variable -> "#" + variable.group(1))
                    .anyMatch(variable -> Stream.concat(expressions().stream(), other.expressions().stream())
                            .anyMatch(expression -> expression.contains(variable)));
        }

        /** Whether the policy may decide a request that both name in another way than the given one does. */
        boolean decidesOtherwiseThan(Facts given) {
            if (policy.getEffect() != given.policy.getEffect()) {
                return true;
            }
            return policy.getEffect() != Policy.Effect.DENY
                    && (!isReadable() || readsAnotherAddressThan(given) || !given.hasConditionsOf(this));
        }

        /** Whether every request a target of the other policy names is named by a target of this one. */
        boolean namesAllOf(Facts other) {
            return !other.policy.getTargets().isEmpty() && other.policy.getTargets().stream()
                    .allMatch(narrow -> policy.getTargets().stream().anyMatch(wide -> namesAllOf(wide, narrow)));
        }

        private static boolean namesAllOf(PolicyTarget wide, PolicyTarget narrow) {
            String address = wide.getTargetIdentifier();
            if (address == null || narrow.getTargetIdentifier() == null
                    || !Objects.equals(wide.getTargetType(), narrow.getTargetType())) {
                return false;
            }
            boolean sameAddress = address.equals(narrow.getTargetIdentifier());
            if (METHOD_TARGET.equals(wide.getTargetType())) {
                return sameAddress;
            }
            return URL_TARGET.equals(wide.getTargetType())
                    && UrlPolicyTargetMatcher.coversMethod(wide.getHttpMethod(), methodOf(narrow))
                    && (sameAddress || UrlPatternOverlap.covers(address, narrow.getTargetIdentifier()));
        }

        /** Whether a target of this policy names a request the given target names too. */
        boolean namesARequestOf(PolicyTarget target) {
            boolean url = URL_TARGET.equals(target.getTargetType());
            return policy.getTargets().stream()
                    .filter(own -> Objects.equals(own.getTargetType(), target.getTargetType()))
                    .filter(own -> !url || UrlPolicyTargetMatcher.coversMethod(own.getHttpMethod(), methodOf(target))
                            || UrlPolicyTargetMatcher.coversMethod(target.getHttpMethod(), methodOf(own)))
                    .anyMatch(own -> Objects.equals(own.getTargetIdentifier(), target.getTargetIdentifier())
                            || url && UrlPatternOverlap
                            .commonPath(own.getTargetIdentifier(), target.getTargetIdentifier()).isPresent());
        }

        private static String methodOf(PolicyTarget target) {
            return UrlPolicyTargetMatcher.coversMethod(target.getHttpMethod(), ANY_METHOD)
                    ? ANY_METHOD : target.getHttpMethod();
        }

        String signature() {
            String raw = policy.getEffect() + ":" + String.join("|", targetKeys()) + ":" + String.join("|", expressions());
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
                return HexFormat.of().formatHex(hash);
            } catch (NoSuchAlgorithmException e) {
                return raw;
            }
        }
    }

    private enum Join { AND, OR }

    /**
     * A condition as what it joins with and and or, so that two conditions are compared whatever their brackets, their
     * order and the way they name a role: hasRole('X') is hasAuthority('ROLE_X').
     *
     * @param join  how the terms are joined, null for a leaf
     * @param terms what is joined, empty for a leaf
     * @param text  the leaf as SpEL writes it
     * @param role  the authority of the role the leaf asks for, null when it asks for something else
     */
    private record Term(Join join, List<Term> terms, String text, String role) {

        static Term of(String expression) {
            return of(((SpelExpression) PARSER.parseExpression(expression)).getAST());
        }

        private static Term of(SpelNode node) {
            if (node instanceof OpAnd || node instanceof OpOr) {
                return new Term(node instanceof OpAnd ? Join.AND : Join.OR,
                        List.of(of(node.getChild(0)), of(node.getChild(1))), null, null);
            }
            if (node instanceof MethodReference call && node.getChildCount() == 1
                    && node.getChild(0) instanceof StringLiteral literal) {
                String name = String.valueOf(literal.getLiteralValue().getValue());
                boolean role = "hasRole".equals(call.getName());
                if (role || "hasAuthority".equals(call.getName())) {
                    String authority = role && !name.startsWith("ROLE_") ? "ROLE_" + name : name;
                    return leaf(SpelLiteral.hasAuthority(authority), authority.startsWith("ROLE_") ? authority : null);
                }
            }
            return leaf(node.toStringAST(), null);
        }

        static Term leaf(String text, String role) {
            return new Term(null, List.of(), text, role);
        }

        Stream<Term> leaves() {
            return join == null ? Stream.of(this) : terms.stream().flatMap(Term::leaves);
        }

        boolean isSame(Term other) {
            return text != null && text.equals(other.text);
        }

        /**
         * Whether this condition is met only when the other one is, as far as the and and or of both tell: a condition
         * inside a not, or inside a call, is compared as it is written.
         */
        boolean implies(Term other, BiPredicate<Term, Term> means) {
            if (join == Join.OR) {
                return terms.stream().allMatch(term -> term.implies(other, means));
            }
            if (other.join == Join.AND) {
                return other.terms.stream().allMatch(term -> implies(term, means));
            }
            if (join == Join.AND && terms.stream().anyMatch(term -> term.implies(other, means))) {
                return true;
            }
            if (other.join == Join.OR && other.terms.stream().anyMatch(term -> implies(term, means))) {
                return true;
            }
            return join == null && other.join == null && means.test(this, other);
        }
    }
}
