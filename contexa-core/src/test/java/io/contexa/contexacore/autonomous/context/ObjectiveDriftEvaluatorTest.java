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
package io.contexa.contexacore.autonomous.context;

import io.contexa.contexacore.autonomous.context.inference.ObjectiveDriftEvaluator;
import io.contexa.contexacore.autonomous.execution.ObjectiveResourceCompatibilityCatalog;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import io.contexa.contexacore.autonomous.context.model.ObjectiveDriftEvaluation;

class ObjectiveDriftEvaluatorTest {

    private final ObjectiveDriftEvaluator evaluator = new ObjectiveDriftEvaluator();

    @Test
    @DisplayName("Evaluate should use explicit delegation scope when present")
    void evaluateShouldUseExplicitDelegationScopeWhenPresent() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/api/customer/export")
                        .resourceType("REPORT")
                        .actionFamily("EXPORT")
                        .requestPath("/api/customer/export")
                        .build())
                .roleScopeProfile(CanonicalSecurityContext.RoleScopeProfile.builder()
                        .currentActionFamily("EXPORT")
                        .currentResourceFamily("REPORT")
                        .build())
                .build();
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("EXPORT_GUARD")
                .allowedOperations(List.of("READ"))
                .allowedResources(List.of("/api/customer/list"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.objectiveDrift()).isTrue();
        assertThat(evaluation.comparisonSource()).isEqualTo("EXPLICIT_DELEGATION_SCOPE");
        assertThat(evaluation.currentActionFamily()).isEqualTo("EXPORT");
        assertThat(evaluation.currentResourceFamily()).isEqualTo("REPORT");
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current action family is not listed"));
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current resource does not match delegated raw resource constraints"));
    }

    @Test
    @DisplayName("Evaluate should fallback to objective contract when explicit scope is missing")
    void evaluateShouldFallbackToObjectiveContractWhenExplicitScopeIsMissing() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/runtime/prompt/context")
                        .resourceType("prompt_context")
                        .actionFamily("AUDIT")
                        .requestPath("/runtime/prompt/context")
                        .build())
                .roleScopeProfile(CanonicalSecurityContext.RoleScopeProfile.builder()
                        .currentActionFamily("AUDIT")
                        .currentResourceFamily("PROMPT_CONTEXT")
                        .build())
                .build();
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("PROMPT_CONTEXT_GOVERNANCE")
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.objectiveDrift()).isFalse();
        assertThat(evaluation.comparisonSource()).isEqualTo("OBJECTIVE_CONTRACT");
        assertThat(evaluation.allowedActionFamilies()).contains("INGEST", "AUDIT");
        assertThat(evaluation.allowedResourceFamilies()).contains("PROMPT_CONTEXT", "MEMORY_CONTEXT");
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current action family is listed in delegated action scope evidence."));
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current resource family is listed in delegated resource scope evidence."));
    }

    @Test
    @DisplayName("Evaluate should remain unknown when comparable inputs are missing")
    void evaluateShouldRemainUnknownWhenComparableInputsAreMissing() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/opaque/resource")
                        .build())
                .build();
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("EXPORT_GUARD")
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.objectiveDrift()).isNull();
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Delegated objective comparison is incomplete because comparable action/resource family inputs are missing."));
    }

    @Test
    @DisplayName("A write under a read only delegation is a drift not a read")
    void aWriteUnderAReadOnlyDelegationIsADriftNotARead() {
        CanonicalSecurityContext context = context("CREATE");
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORT_READ")
                .allowedOperations(List.of("READ"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        // A create used to read as READ and stay inside a READ-only scope.
        assertThat(evaluation.objectiveDrift()).isTrue();
        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current action family is not listed"));
    }

    @Test
    @DisplayName("An action no source names is not compared with the delegated scope")
    void anActionNoSourceNamesIsNotComparedWithTheDelegatedScope() {
        CanonicalSecurityContext context = context("UNKNOWN");
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORT_READ")
                .allowedOperations(List.of("READ"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.facts()).anyMatch(fact -> fact.contains("Current action family is unknown"));
        assertThat(evaluation.facts()).noneMatch(fact -> fact.contains("Current action family is listed")
                || fact.contains("Current action family is not listed"));
    }

    @Test
    @DisplayName("The facts name the request by its action family and the operation it was compared as")
    void theFactsNameTheRequestByItsActionFamilyAndTheOperationItWasComparedAs() {
        CanonicalSecurityContext context = context("WRITE");
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("READ_ONLY_INCIDENT_SUMMARY")
                .allowedOperations(List.of("READ"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        // The prompt says ActionFamily: WRITE; the delegation line names the same request WRITE, not MODIFY.
        assertThat(evaluation.objectiveDrift()).isTrue();
        assertThat(evaluation.currentActionFamily()).isEqualTo("WRITE");
        assertThat(evaluation.facts())
                .contains("Current action family: WRITE", "Current action family compared as delegated operation: MODIFY")
                .doesNotContain("Current action family: MODIFY");
    }

    @Test
    @DisplayName("An action the delegation vocabulary has no operation for is not compared and not called unknown")
    void anActionTheDelegationVocabularyHasNoOperationForIsNotComparedAndNotCalledUnknown() {
        CanonicalSecurityContext context = context("EXECUTE");
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORT_READ")
                .allowedOperations(List.of("READ"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.facts())
                .contains("Current action family: EXECUTE",
                        "Current action family has no delegated operation; it is not compared with delegated action scope evidence.")
                .noneMatch(fact -> fact.contains("Current action family is unknown")
                        || fact.contains("Current action family is listed")
                        || fact.contains("Current action family is not listed"));
    }

    @Test
    @DisplayName("The delegated scope is compared with the resources category")
    void theDelegatedScopeIsComparedWithTheResourcesCategory() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/api/reports/7")
                        .resourceType("CRITICAL")
                        .resourceClass("CRITICAL")
                        .resourceCategory("TENANT_DATA")
                        .actionFamily("READ")
                        .requestPath("/api/reports/7")
                        .build())
                .roleScopeProfile(CanonicalSecurityContext.RoleScopeProfile.builder()
                        .currentActionFamily("READ")
                        .build())
                .build();
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("READ_ONLY_INCIDENT_SUMMARY")
                .allowedOperations(List.of("READ"))
                .allowedResources(List.of("TENANT_DATA"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        // The type said CRITICAL, a class; the delegated scope names categories.
        assertThat(evaluation.currentResourceFamily()).isEqualTo("TENANT_DATA");
        assertThat(evaluation.objectiveDrift()).isFalse();
    }

    @Test
    @DisplayName("A class word type leaves the category to the path and not to the class")
    void aClassWordTypeLeavesTheCategoryToThePathAndNotToTheClass() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/api/projects/W04/exports")
                        .resourceType("CRITICAL")
                        .resourceClass("CRITICAL")
                        .actionFamily("READ")
                        .requestPath("/api/projects/W04/exports")
                        .build())
                .roleScopeProfile(CanonicalSecurityContext.RoleScopeProfile.builder()
                        .currentActionFamily("READ")
                        .build())
                .build();
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("READ_ONLY_INCIDENT_SUMMARY")
                .allowedOperations(List.of("READ"))
                .allowedResources(List.of("TENANT_DATA"))
                .build();

        ObjectiveDriftEvaluation evaluation = evaluator.evaluate(delegation, context);

        assertThat(evaluation.currentResourceFamily()).isEqualTo("TENANT_DATA");
        assertThat(evaluation.objectiveDrift()).isFalse();
        assertThat(evaluation.facts()).doesNotContain("Current resource family: CRITICAL");
    }

    private static CanonicalSecurityContext context(String actionFamily) {
        return CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("/api/reports/7")
                        .actionFamily(actionFamily)
                        .requestPath("/api/reports/7")
                        .build())
                .roleScopeProfile(CanonicalSecurityContext.RoleScopeProfile.builder()
                        .currentActionFamily(actionFamily)
                        .build())
                .build();
    }

    @Test
    @DisplayName("A requested resource broader than the constraint is outside it")
    void aRequestedResourceBroaderThanTheConstraintIsOutsideIt() {
        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("READ_ONLY_INCIDENT_SUMMARY")
                .allowedOperations(List.of("READ"))
                .allowedResources(List.of("/api/tenants/t1/reports"))
                .build();

        ObjectiveDriftEvaluation broader = evaluator.evaluate(delegation, read("/api/tenants/t1"));
        ObjectiveDriftEvaluation within = evaluator.evaluate(delegation, read("/api/tenants/t1/reports/7"));

        // The request lies within a raw constraint when its resource starts with it; a constraint that
        // starts with the request's resource names something narrower than what is asked for.
        assertThat(broader.facts()).anyMatch(fact -> fact.contains("Current resource does not match delegated raw resource constraints"));
        assertThat(within.facts()).anyMatch(fact -> fact.contains("Current resource matches delegated raw resource constraints"));
    }

    /**
     * A delegation scoped to a business record ({@code HX-310}) is compared with the request's business target, its
     * host-recorded scope and the identifiers in its path, not with the protected method's id. The drawing
     * HX-310-DWG-00002 of project HX-310 was once reported as outside the delegation.
     */
    @Test
    @DisplayName("A business scoped delegation is compared with the requests business target")
    void aBusinessScopedDelegationIsComparedWithTheRequestsBusinessTarget() {
        CanonicalSecurityContext drawing = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("io.example.Documents#readDocument")
                        .resourceCategory("PROJECT_DOCUMENTS")
                        .actionFamily("READ")
                        .scope("projectKey=HX-310")
                        .requestPath("/api/documents/HX-310-DWG-00002")
                        .build())
                .build();

        ObjectiveDriftEvaluation inScope = evaluator.evaluate(delegationTo("HX-310"), drawing);
        ObjectiveDriftEvaluation otherProject = evaluator.evaluate(delegationTo("GB-500"), drawing);

        assertThat(inScope.objectiveDrift()).isFalse();
        assertThat(inScope.facts()).anyMatch(fact -> fact.contains("Current resource matches delegated raw resource constraints"));
        assertThat(otherProject.objectiveDrift()).isTrue();
        assertThat(otherProject.facts()).anyMatch(fact -> fact.contains("Current resource does not match delegated raw resource constraints"));

        CanonicalSecurityContext siblingId = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceCategory("PROJECT_DOCUMENTS").actionFamily("READ")
                        .requestPath("/api/documents/HX-3100").build())
                .build();
        assertThat(evaluator.evaluate(delegationTo("HX-310"), siblingId).objectiveDrift()).isTrue();
        assertThat(evaluator.evaluate(delegationTo("/api/docs/1"), read("/api/docs/10")).objectiveDrift()).isTrue();
        assertThat(evaluator.evaluate(delegationTo("/api/docs/1"), read("/api/docs/1-secret")).objectiveDrift()).isTrue();
        assertThat(evaluator.evaluate(delegationTo("/api/docs/1"), read("/api/docs/1/../2")).objectiveDrift()).isTrue();
        assertThat(evaluator.evaluate(delegationTo("/api/docs/1"), read("/api/docs/1/item")).objectiveDrift()).isFalse();
    }

    /**
     * An objective the application declares (here a report: its project documents, read and export up to
     * 500 items) is the scope a delegation of that objective is compared with, in the words of the methods'
     * {@code @Protectable} category and actions.
     */
    @Test
    @DisplayName("An applications objective contract is the compared scope")
    void anApplicationsObjectiveContractIsTheComparedScope() {
        ObjectiveDriftEvaluator withContracts = new ObjectiveDriftEvaluator(new ObjectiveResourceCompatibilityCatalog(
                List.of(new ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition("REPORTING",
                        List.of("READ", "EXPORT"), List.of("PROJECT_DOCUMENTS"), false, true, 500))));
        CanonicalSecurityContext.Delegation reporting = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORTING")
                .build();

        ObjectiveDriftEvaluation read = withContracts.evaluate(reporting, documents("READ", null));
        ObjectiveDriftEvaluation smallExport = withContracts.evaluate(reporting, documents("EXPORT", 20));
        ObjectiveDriftEvaluation largeExport = withContracts.evaluate(reporting, documents("EXPORT", 600));
        ObjectiveDriftEvaluation customerRead = withContracts.evaluate(reporting, CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder().resourceCategory("CUSTOMERS").actionFamily("READ")
                        .requestPath("/api/customers/C-1").build())
                .build());
        ObjectiveDriftEvaluation undeclared = evaluator.evaluate(reporting, documents("READ", null));

        assertThat(read.objectiveDrift()).isFalse();
        assertThat(read.comparisonSource()).isEqualTo("OBJECTIVE_CONTRACT");
        assertThat(smallExport.objectiveDrift()).isFalse();
        assertThat(smallExport.facts()).anyMatch(fact -> fact.contains("20 requested items are within the objective's export limit of 500"));
        assertThat(largeExport.objectiveDrift()).isTrue();
        assertThat(largeExport.facts()).anyMatch(fact -> fact.contains("600 requested items exceed the objective's export limit of 500"));
        assertThat(customerRead.objectiveDrift()).isTrue();
        assertThat(undeclared.objectiveDrift()).isNull();
    }

    @Test
    @DisplayName("The applications contracts join the built in ones")
    void theApplicationsContractsJoinTheBuiltInOnes() {
        ObjectiveResourceCompatibilityCatalog catalog = new ObjectiveResourceCompatibilityCatalog(List.of(
                new ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition(" reporting ", List.of("search"),
                        List.of("project_documents"), true, false, null)));

        assertThat(catalog.hasObjectiveContract("REPORTING")).isTrue();
        assertThat(catalog.resolve("REPORTING").allowedOperations()).containsExactly("QUERY");
        assertThat(catalog.resolve("REPORTING").allowedResourceFamilies()).containsExactly("PROJECT_DOCUMENTS");
        assertThat(catalog.resolve("REPORTING").readOnlyObjective()).isTrue();
        assertThat(catalog.resolve("REPORTING").maxExportItems()).isNull();
        assertThat(catalog.hasObjectiveContract("READ_ONLY_INCIDENT_SUMMARY")).isTrue();
        assertThat(new ObjectiveResourceCompatibilityCatalog().hasObjectiveContract("REPORTING")).isFalse();
    }

    /**
     * The quantity limits the delegation itself states (apart from the objective's own export limit of the
     * application's contract): the items one request may carry and the items the agent may export in its session.
     */
    @Test
    @DisplayName("The quantity limits a delegation states are compared with the request and the session")
    void theQuantityLimitsADelegationStatesAreComparedWithTheRequestAndTheSession() {
        CanonicalSecurityContext.Delegation limited = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORTING")
                .allowedOperations(List.of("DOCUMENT_READ", "EXPORT"))
                .maxItemsPerRequest(40)
                .maxItemsTotal(60)
                .build();
        CanonicalSecurityContext.Delegation unlimited = CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORTING")
                .allowedOperations(List.of("DOCUMENT_READ", "EXPORT"))
                .build();

        ObjectiveDriftEvaluation within = evaluator.evaluate(limited, documents("EXPORT", 40));
        ObjectiveDriftEvaluation tenTimes = evaluator.evaluate(limited, documents("EXPORT", 400));
        CanonicalSecurityContext afterTwoExports = documents("EXPORT", 30);
        afterTwoExports.setSessionNarrativeProfile(CanonicalSecurityContext.SessionNarrativeProfile.builder()
                .sessionDecisions(List.of(
                        new SessionDecisionRecord(null, "POST", "/api/projects/HX-310/exports", null, "EXPORT", "ALLOW",
                                "HX-310", 20),
                        new SessionDecisionRecord(null, "POST", "/api/projects/HX-310/exports", null, "EXPORT",
                                SessionDecisionRecord.AUTHORIZATION_DENIED, "HX-310", 500),
                        new SessionDecisionRecord(null, "GET", "/api/documents/D-1", null, "READ", "ALLOW", "D-1", null)))
                .build());
        ObjectiveDriftEvaluation overTheTotal = evaluator.evaluate(limited, afterTwoExports);
        ObjectiveDriftEvaluation notStated = evaluator.evaluate(unlimited, documents("EXPORT", 400));
        ObjectiveDriftEvaluation aRead = evaluator.evaluate(limited, documents("DOCUMENT_READ", null));

        assertThat(within.objectiveDrift()).isFalse();
        assertThat(within.facts()).anyMatch(fact -> fact.contains("40 requested items are within the delegation's limit of 40 items per request"));
        assertThat(tenTimes.objectiveDrift()).isTrue();
        assertThat(tenTimes.facts()).anyMatch(fact -> fact.contains("400 requested items exceed the delegation's limit of 40 items per request"));
        // 20 exported before (the refused export and the read do not count) + 30 now = 50 <= 60: within, so no drift;
        // the same session with 50 now would be 70.
        assertThat(overTheTotal.objectiveDrift()).isFalse();
        assertThat(overTheTotal.facts()).anyMatch(fact -> fact.contains("50 items exported in the session with this request are within the delegation's limit of 60"));
        CanonicalSecurityContext afterTooMany = documents("EXPORT", 30);
        afterTooMany.setSessionNarrativeProfile(CanonicalSecurityContext.SessionNarrativeProfile.builder()
                .sessionDecisions(List.of(
                        new SessionDecisionRecord(null, "POST", "/api/projects/HX-310/exports", null, "EXPORT", "ALLOW",
                                "HX-310", 40)))
                .build());
        ObjectiveDriftEvaluation exceeded = evaluator.evaluate(CanonicalSecurityContext.Delegation.builder()
                .delegated(true).objectiveFamily("REPORTING").allowedOperations(List.of("EXPORT"))
                .maxItemsTotal(60).build(), afterTooMany);
        assertThat(exceeded.objectiveDrift()).isTrue();
        assertThat(exceeded.facts()).anyMatch(fact -> fact.contains("70 items exported in the session with this request exceed the delegation's limit of 60"));
        // A delegation that states no limit, and a request that is no export, are not compared with one.
        assertThat(notStated.facts()).noneMatch(fact -> fact.contains("delegation's limit"));
        assertThat(aRead.facts()).noneMatch(fact -> fact.contains("delegation's limit"));
    }

    /**
     * The standing delegation of an agent on its own is compared with the request as a delegation is, and a request
     * that has neither is not compared.
     */
    @Test
    @DisplayName("A standing delegation is compared with the request as a delegation is")
    void aStandingDelegationIsComparedWithTheRequestAsADelegationIs() {
        CanonicalSecurityContext.Delegation standing = CanonicalSecurityContext.Delegation.builder()
                .standing(true)
                .objectiveFamily("DATA_EXPORT")
                .allowedOperations(List.of("EXPORT"))
                .maxItemsPerRequest(40)
                .build();
        CanonicalSecurityContext.Delegation neither = CanonicalSecurityContext.Delegation.builder()
                .objectiveFamily("DATA_EXPORT")
                .allowedOperations(List.of("EXPORT"))
                .maxItemsPerRequest(40)
                .build();

        ObjectiveDriftEvaluation tenTimes = evaluator.evaluate(standing, documents("EXPORT", 400));
        ObjectiveDriftEvaluation within = evaluator.evaluate(standing, documents("EXPORT", 40));
        ObjectiveDriftEvaluation notCompared = evaluator.evaluate(neither, documents("EXPORT", 400));

        assertThat(tenTimes.objectiveDrift()).isTrue();
        assertThat(tenTimes.facts()).anyMatch(fact -> fact.contains("400 requested items exceed the delegation's limit of 40 items per request"));
        assertThat(within.objectiveDrift()).isFalse();
        assertThat(notCompared.objectiveDrift()).isNull();
    }

    private static CanonicalSecurityContext.Delegation delegationTo(String resource) {
        return CanonicalSecurityContext.Delegation.builder()
                .delegated(true)
                .objectiveFamily("REPORTING")
                .allowedOperations(List.of("DOCUMENT_READ"))
                .allowedResources(List.of(resource))
                .build();
    }

    private static CanonicalSecurityContext documents(String action, Integer items) {
        return CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId("io.example.Documents#" + action.toLowerCase())
                        .resourceCategory("PROJECT_DOCUMENTS")
                        .actionFamily(action)
                        .requestedItems(items)
                        .requestPath("/api/projects/HX-310/documents")
                        .build())
                .build();
    }

    private static CanonicalSecurityContext read(String path) {
        return CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder()
                        .resourceId(path)
                        .actionFamily("READ")
                        .requestPath(path)
                        .build())
                .build();
    }
}
