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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.RoleEntry;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.ConditionItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Draft;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.RoleItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import io.contexa.contexaiam.aiam.interpretation.PolicyPreview.RoleDecision;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Assumption;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Decision;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDraftSimulator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDraftSimulator.Outcomes;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDraftSimulator.RoleOutcome;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyFunctions;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import lombok.RequiredArgsConstructor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Turns a draft into the values the policy center saves, and shows whom the policy would let through. A draft that comes
 * back from the page is made again from the database: only its choices are taken from it.
 */
@RequiredArgsConstructor
public class PolicyDrafts {

    private static final int TEXT_MAX = 255;
    private static final String ALLOW = "ALLOW";
    private static final String DENY = "DENY";
    private static final Pattern LITERAL = Pattern.compile(SpelLiteral.PATTERN + "|\"[^\"]*\"");
    /** What a condition asks of the person alone. Anything else depends on the request. */
    private static final Pattern OF_THE_PERSON = Pattern.compile(
            "has(?:Any)?(?:Authority|Role)\\([^()]*\\)|isAuthenticated\\(\\)|\\b(?:and|or|not|true|false)\\b|[!()\\s]");
    private static final Pattern OF_A_METHOD = Pattern.compile("\\b(?:hasPermission|filterObject|returnObject)\\b");
    private static final Pattern OF_A_REQUEST = Pattern.compile("\\b(?:hasIpAddress|request)\\b");
    private static final Pattern VARIABLE = Pattern.compile("#(\\w+)(\\s*\\()?");
    private static final Pattern ALTERNATIVE = Pattern.compile("\\bor\\b|\\|\\|", Pattern.CASE_INSENSITIVE);

    private final InterpretationSources sources;
    private final BusinessPolicyService policyService;
    private final PolicyDraftSimulator simulator;
    private final PolicyRepository policyRepository;
    private final ConditionTemplateRepository templateRepository;

    /**
     * The draft of the page with every name, label and expression read again.
     *
     * @throws PolicyDraftRefusedException when its choices make no policy of the target
     */
    Draft refined(Draft sent, TargetFacts facts, InterpretationCatalog catalog, PolicyTexts texts) {
        if (!ALLOW.equals(sent.effect()) && !DENY.equals(sent.effect())) {
            throw new PolicyDraftRefusedException(texts.of("draft.effect"));
        }
        List<RoleItem> roles = sent.everyone() ? List.of() : sent.roles().stream().filter(Objects::nonNull)
                .map(chosen -> role(chosen, catalog, texts)).distinct().toList();
        if (!sent.everyone() && roles.isEmpty()) {
            throw new PolicyDraftRefusedException(texts.of("draft.nobody"));
        }
        List<String> crud = roles.isEmpty() || DENY.equals(sent.effect()) ? List.of() : sent.crudPermissions().stream().distinct()
                .map(permission -> crud(permission, texts)).toList();
        List<ConditionItem> conditions = sent.conditions().stream().filter(Objects::nonNull)
                .map(condition -> condition(condition, facts, catalog, texts)).toList();
        return new Draft(sent.policyName(), sent.description(), sent.effect(), roles, sent.everyone(), crud, conditions);
    }

    private static RoleItem role(RoleItem chosen, InterpretationCatalog catalog, PolicyTexts texts) {
        RoleEntry role = catalog.roles().stream().filter(one -> one.id().equals(chosen.id())).findFirst()
                .orElseThrow(() -> new PolicyDraftRefusedException(texts.of("draft.role")));
        return new RoleItem(role.id(), role.name(), role.description());
    }

    private static String crud(String permission, PolicyTexts texts) {
        for (ActionWords action : ActionWords.values()) {
            if (action.name().equals(permission)) {
                return permission;
            }
        }
        throw new PolicyDraftRefusedException(texts.of("draft.permission"));
    }

    private ConditionItem condition(ConditionItem sent, TargetFacts facts, InterpretationCatalog catalog, PolicyTexts texts) {
        String expression = sent.expression();
        String label = sent.label();
        if (sent.templateId() != null) {
            ConditionTemplate template = templateRepository.findById(sent.templateId())
                    .orElseThrow(() -> new PolicyDraftRefusedException(texts.of("draft.template")));
            if (template.getParameterCount() > 0 || template.getSpelTemplate().indexOf('%') >= 0) {
                throw new PolicyDraftRefusedException(texts.of("draft.template-values", sources.shown(template.getName())));
            }
            expression = template.getSpelTemplate().strip();
            label = label(template, catalog, texts);
        }
        if (expression == null || expression.isBlank()) {
            throw new PolicyDraftRefusedException(texts.of("draft.condition"));
        }
        PolicyExpressionValidator.findViolation(expression).ifPresent(reason -> {
            throw new PolicyDraftRefusedException(texts.of("draft.expression", reason));
        });
        String checked = LITERAL.matcher(expression).replaceAll("''");
        checkTarget(checked, facts, texts);
        return new ConditionItem(label == null || label.isBlank() ? expression : label, expression, sent.templateId(),
                !OF_THE_PERSON.matcher(checked).replaceAll("").isEmpty());
    }

    private String label(ConditionTemplate template, InterpretationCatalog catalog, PolicyTexts texts) {
        if (template.getId().equals(catalog.businessTemplate())) {
            return texts.of("condition.business-hours");
        }
        return catalog.networks().stream().filter(network -> network.id().equals(template.getId())).findFirst()
                .map(network -> texts.of("condition.network", network.name(), network.range()))
                .orElseGet(() -> sources.shown(template.getName()));
    }

    /** Refuses a condition the enforcement point of the target could not work out, which it would deny everyone for. */
    private static void checkTarget(String expression, TargetFacts facts, PolicyTexts texts) {
        boolean method = facts.target().method();
        if (method && OF_A_REQUEST.matcher(expression).find()) {
            throw new PolicyDraftRefusedException(texts.of("cannot.network-of-method") + " " + texts.of("cannot.network-of-method.instead"));
        }
        if (!method && OF_A_METHOD.matcher(expression).find()) {
            throw new PolicyDraftRefusedException(texts.of("draft.not-for-url"));
        }
        Matcher variable = VARIABLE.matcher(expression);
        while (variable.find()) {
            String name = variable.group(1);
            if (variable.group(2) != null ? !PolicyFunctions.isRegistered(name) : !"ai".equals(name) && !facts.parameters().contains(name)) {
                throw new PolicyDraftRefusedException(texts.of(method ? "draft.no-parameter" : "draft.not-for-url", "#" + name));
            }
        }
    }

    /**
     * @throws IllegalArgumentException when the policy center would refuse the values, with its reason
     */
    PolicyPreview preview(Draft draft, TargetFacts facts, InterpretationCatalog catalog, String requirement, PolicyTexts texts) {
        BusinessPolicyDto values = values(draft, draft.conditions(), facts.target(), requirement);
        Policy policy = policyService.previewPolicyFromBusinessRule(values);
        boolean situational = draft.conditions().stream().anyMatch(ConditionItem::situational);
        Policy met = situational ? decided(draft, "true", facts.target(), requirement) : policy;
        Policy notMet = situational ? decided(draft, "false", facts.target(), requirement) : null;
        Outcomes outcomes = simulator.simulate(met, notMet);
        return new PolicyPreview(policy.getRules().stream().flatMap(rule -> rule.getConditions().stream())
                .map(PolicyCondition::getExpression).collect(Collectors.joining(" and ")), situational,
                outcomes.roles().stream().map(outcome -> decision(outcome, draft, catalog)).toList(),
                notices(draft, outcomes, met, catalog, texts), values);
    }

    /** The policy with its conditions on the request settled one way, so that only the person decides. */
    private Policy decided(Draft draft, String outcome, Target target, String requirement) {
        List<ConditionItem> conditions = Stream.concat(draft.conditions().stream().filter(condition -> !condition.situational()),
                Stream.of(new ConditionItem(outcome, outcome, null, false))).toList();
        return policyService.previewPolicyFromBusinessRule(values(draft, conditions, target, requirement));
    }

    private BusinessPolicyDto values(Draft draft, List<ConditionItem> conditions, Target target, String requirement) {
        BusinessPolicyDto values = new BusinessPolicyDto();
        values.setPolicyName(draft.policyName());
        values.setDescription(cut(draft.description(), TEXT_MAX));
        values.setEffect(Policy.Effect.valueOf(draft.effect()));
        values.setRoleIds(draft.roles().stream().map(RoleItem::id).collect(Collectors.toCollection(LinkedHashSet::new)));
        values.setCrudPermissions(new LinkedHashSet<>(draft.crudPermissions()));
        Map<Long, List<String>> templates = new LinkedHashMap<>();
        List<String> written = new ArrayList<>();
        if (draft.everyone() && ALLOW.equals(draft.effect())) {
            // Without it the policy would open the resource to people who are not signed in.
            written.add("isAuthenticated()");
        }
        for (ConditionItem condition : conditions) {
            // A template is joined to the others as it is, so one with an alternative is written with its brackets.
            if (condition.templateId() != null && !ALTERNATIVE.matcher(LITERAL.matcher(condition.expression()).replaceAll("''")).find()) {
                templates.put(condition.templateId(), List.of());
            } else {
                written.add(condition.expression());
            }
        }
        values.setConditions(templates);
        values.setCustomConditionSpel(written.isEmpty() ? null : written.size() == 1 ? written.get(0)
                : written.stream().map(expression -> "(" + expression + ")").collect(Collectors.joining(" and ")));
        if (target.permissionId() != null) {
            values.setPermissionIds(new LinkedHashSet<>(Set.of(target.permissionId())));
        } else {
            values.setPermissionIds(new LinkedHashSet<>());
            values.setSourceType("MANUAL");
            values.setManualTargetType(target.type());
            values.setManualTargetIdentifier(target.identifier());
            values.setManualHttpMethod(target.httpMethod());
            values.setManualTargetOrder(target.order());
        }
        values.setSource(Policy.PolicySource.AI_GENERATED);
        values.setSourceRequest(requirement);
        return values;
    }

    /** The draft under a name no policy has yet, since two policies cannot share one. */
    Draft named(Draft draft) {
        String name = draft.policyName() == null ? "" : cut(draft.policyName().strip(), TEXT_MAX);
        String free = name;
        for (int number = 2; !free.isEmpty() && policyRepository.findByName(free).isPresent(); number++) {
            String suffix = " (" + number + ")";
            free = cut(name, TEXT_MAX - suffix.length()) + suffix;
        }
        return new Draft(free, draft.description(), draft.effect(), draft.roles(), draft.everyone(), draft.crudPermissions(), draft.conditions());
    }

    private static String cut(String text, int length) {
        return text == null || text.length() <= length ? text : text.substring(0, length - 1).stripTrailing() + "…";
    }

    private static RoleDecision decision(RoleOutcome outcome, Draft draft, InterpretationCatalog catalog) {
        Long id = outcome.role().getId();
        String description = catalog.roles().stream().filter(role -> role.id().equals(id)).map(RoleEntry::description).findFirst().orElse("");
        return new RoleDecision(id, outcome.role().getRoleName(), description, names(draft, outcome), outcome.now().granted(),
                outcome.met().granted(), outcome.notMet() == null ? null : outcome.notMet().granted());
    }

    private static boolean names(Draft draft, RoleOutcome outcome) {
        return draft.roles().stream().anyMatch(role -> role.id().equals(outcome.role().getId()));
    }

    /** What the outcomes show that the words of the draft do not say. */
    private static List<String> notices(Draft draft, Outcomes outcomes, Policy met, InterpretationCatalog catalog, PolicyTexts texts) {
        boolean allow = ALLOW.equals(draft.effect());
        Map<String, List<RoleOutcome>> decidedByOthers = new LinkedHashMap<>();
        List<RoleOutcome> alsoDenied = new ArrayList<>();
        List<RoleOutcome> withoutPermission = new ArrayList<>();
        for (RoleOutcome outcome : outcomes.roles()) {
            Policy decides = outcome.met().decidingPolicy();
            // A denying policy decides only for the people it denies, an allowing one for everybody.
            boolean meant = allow || !outcome.alone().granted();
            if (meant && decides != null && decides != met && outcome.met().granted() != outcome.alone().granted()) {
                decidedByOthers.computeIfAbsent(decides.getName(), name -> new ArrayList<>()).add(outcome);
            } else if (allow && names(draft, outcome) && !outcome.alone().granted()) {
                withoutPermission.add(outcome);
            } else if (!allow && !draft.everyone() && !names(draft, outcome) && outcome.now().granted() && !outcome.met().granted()) {
                alsoDenied.add(outcome);
            }
        }
        List<String> notices = new ArrayList<>();
        if (!alsoDenied.isEmpty()) {
            notices.add(texts.of("preview.also-denied", labels(alsoDenied, catalog)));
        }
        if (!withoutPermission.isEmpty()) {
            // People who need a second role do not pass with one of them, whatever permissions it has.
            boolean needsMore = draft.conditions().stream().anyMatch(condition -> !condition.situational());
            notices.add(needsMore ? texts.of("preview.not-passed", labels(withoutPermission, catalog))
                    : texts.of("preview.without-permission", String.join(", ", draft.crudPermissions()), labels(withoutPermission, catalog)));
        }
        decidedByOthers.forEach((policy, roles) -> notices.add(texts.of("preview.other-policy", policy, labels(roles, catalog))));
        if (outcomes.roles().isEmpty()) {
            notices.add(texts.of("preview.no-address"));
        } else if (outcomes.sampled()) {
            notices.add(texts.of("preview.address", outcomes.path()));
        }
        if (outcomes.differsByMethod()) {
            notices.add(texts.of("preview.http-method", outcomes.httpMethod()));
        }
        if (outcomes.roles().stream().flatMap(outcome -> Stream.of(outcome.now(), outcome.met(), outcome.notMet())).filter(Objects::nonNull)
                .map(Decision::assumptions).anyMatch(assumed -> assumed.contains(Assumption.REQUEST_FACTS_NOT_SATISFIED)
                        || assumed.contains(Assumption.AI_ASSESSMENT_SATISFIED))) {
            notices.add(texts.of("preview.assumed"));
        }
        return notices;
    }

    private static String labels(List<RoleOutcome> outcomes, InterpretationCatalog catalog) {
        return outcomes.stream().map(outcome -> catalog.roles().stream().filter(role -> role.id().equals(outcome.role().getId())).findFirst()
                .map(PolicyInterpreter::label).orElse(outcome.role().getRoleName())).collect(Collectors.joining(", "));
    }
}
