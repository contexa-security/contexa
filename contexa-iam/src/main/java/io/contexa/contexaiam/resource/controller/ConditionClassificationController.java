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
package io.contexa.contexaiam.resource.controller;

import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.common.ErrorResponse;
import io.contexa.contexaiam.common.GlobalExceptionHandler;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.ClassificationUpdateRequest;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.ClassificationUpdateResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.CompatibilityCheckRequest;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.ClassifiedConditionsResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.CompatibleConditionsResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.ConditionTemplateGenerationErrorResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.ConditionTemplateGenerationResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.GeneratedTemplatesResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.NoManagedResourceResponse;
import io.contexa.contexaiam.resource.dto.ConditionClassificationDtos.RegeneratedTemplatesResponse;
import io.contexa.contexaiam.resource.service.AutoConditionTemplateService;
import io.contexa.contexaiam.resource.service.CompatibilityResult;
import io.contexa.contexaiam.resource.service.ConditionCompatibilityService;
import io.contexa.contexaiam.resource.service.ConditionTemplateAudit;
import io.contexa.contexacommon.entity.ManagedResource;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;

import java.util.List;

@RestController
@RequestMapping("/contexa/admin/api/conditions")
@RequiredArgsConstructor
@Slf4j
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
public class ConditionClassificationController {

    /** The console's own telling of a refusal, used by the handler below. */
    private static final GlobalExceptionHandler REFUSALS = new GlobalExceptionHandler();

    private final ConditionTemplateRepository conditionTemplateRepository;
    private final ManagedResourceRepository managedResourceRepository;
    private final ConditionCompatibilityService compatibilityService;
    private final AutoConditionTemplateService autoConditionTemplateService;
    /** A classification and a generation of the condition templates are audited; without the facade none is. */
    private ConditionTemplateAudit audit = ConditionTemplateAudit.NONE;

    /** Records the classifications and the generations of the condition templates. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = ConditionTemplateAudit.of(centralAuditFacade);
    }

    /**
     * A request this controller cannot make (a resource or a condition that is not there, an id that is missing) is
     * refused with 400 and the reason the console's services give, the way the console's exception handler tells it.
     * Without the handler the exception left the controller and the request ended as a server fault.
     */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<ErrorResponse> refuse(IllegalArgumentException refusal) {
        return REFUSALS.handleIllegalArgumentException(refusal);
    }

    @GetMapping("/classified")
    public ResponseEntity<ClassifiedConditionsResponse> getClassifiedConditions() {
        List<ConditionTemplate> allConditions = conditionTemplateRepository.findAll();
        return ResponseEntity.ok(ClassifiedConditionsResponse.from(allConditions));
    }

    @GetMapping("/compatible/{resourceId}")
    public ResponseEntity<CompatibleConditionsResponse> getCompatibleConditions(@PathVariable Long resourceId) {
        ManagedResource resource = managedResourceRepository.findById(resourceId)
            .orElseThrow(() -> new IllegalArgumentException("Resource not found: " + resourceId));

        List<ConditionTemplate> allConditions = conditionTemplateRepository.findAll();

        return ResponseEntity.ok(CompatibleConditionsResponse.from(
                resourceId,
                resource.getResourceIdentifier(),
                allConditions,
                compatibilityService.checkBatchCompatibility(allConditions, resource)));
    }

    @PutMapping("/{conditionId}/classification")
    public ResponseEntity<ClassificationUpdateResponse> updateConditionClassification(
            @PathVariable Long conditionId,
            @RequestBody ClassificationUpdateRequest request) {

        ConditionTemplate condition = conditionTemplateRepository.findById(conditionId)
            .orElseThrow(() -> new IllegalArgumentException("Condition not found: " + conditionId));

        ConditionTemplate.ConditionClassification oldClassification = condition.getClassification();
        ConditionTemplateAudit.Classification before = ConditionTemplateAudit.Classification.of(condition);

        condition.setClassification(request.classification);
        condition.setApprovalRequired(request.approvalRequired);
        condition.setContextDependent(request.contextDependent);
        
        if (request.complexityScore != null) {
            condition.setComplexityScore(request.complexityScore);
        }

        conditionTemplateRepository.save(condition);
        // A classification saved as it was changed nothing and records nothing
        audit.classified(conditionId, before, condition);

        return ResponseEntity.ok(new ClassificationUpdateResponse(
                conditionId,
                oldClassification,
                condition.getClassification(),
                true));
    }

    @PostMapping("/check-compatibility")
    public ResponseEntity<CompatibilityResult> checkCompatibility(@RequestBody CompatibilityCheckRequest request) {
        ConditionTemplate condition = conditionTemplateRepository.findById(request.conditionId)
            .orElseThrow(() -> new IllegalArgumentException("Condition not found: " + request.conditionId));

        ManagedResource resource = managedResourceRepository.findById(request.resourceId)
            .orElseThrow(() -> new IllegalArgumentException("Resource not found: " + request.resourceId));

        CompatibilityResult result = compatibilityService.checkCompatibility(condition, resource);

        return ResponseEntity.ok(result);
    }

    @PostMapping("/regenerate-fixed-templates")
    public ResponseEntity<ConditionTemplateGenerationResponse> regenerateFixedTemplates() {
                
        try {
            
            long resourceCount = managedResourceRepository.count();
            if (resourceCount == 0) {
                return ResponseEntity.<ConditionTemplateGenerationResponse>badRequest()
                        .body(new NoManagedResourceResponse(
                                false,
                                "No ManagedResource data found",
                                "Please run resource scan first",
                                0));
            }

            // The new templates are made before the old ones leave, so a model that does not answer takes none away
            List<ConditionTemplate> generatedTemplates = autoConditionTemplateService.replaceGeneratedTemplates(
                    autoConditionTemplateService.makeReplacementTemplates());
            audit.generated("CONDITION_TEMPLATES_REGENERATED", generatedTemplates);
            return ResponseEntity.<ConditionTemplateGenerationResponse>ok(
                    RegeneratedTemplatesResponse.success(generatedTemplates));
            
        } catch (Exception e) {
            log.error("Failed to regenerate condition templates", e);

            return ResponseEntity.internalServerError()
                    .body(ConditionTemplateGenerationErrorResponse.failed(
                            "An error occurred while regenerating condition templates; the templates there were are kept"));
        }
    }

    @PostMapping("/generate-managed-resource-based")
    public ResponseEntity<ConditionTemplateGenerationResponse> generateManagedResourceBasedTemplates() {
                
        try {
            List<ConditionTemplate> generatedTemplates = autoConditionTemplateService.generateConditionTemplates();
            audit.generated("CONDITION_TEMPLATES_GENERATED", generatedTemplates);
            return ResponseEntity.<ConditionTemplateGenerationResponse>ok(
                    GeneratedTemplatesResponse.success(
                            generatedTemplates,
                            "ManagedResource-based condition templates have been successfully generated"));
            
        } catch (Exception e) {
            log.error("Failed to generate ManagedResource-based condition templates", e);

            return ResponseEntity.internalServerError()
                    .body(ConditionTemplateGenerationErrorResponse.failed(
                            "An error occurred while generating condition templates"));
        }
    }

    @PostMapping("/generate-permission-based")
    public ResponseEntity<ConditionTemplateGenerationResponse> generatePermissionBasedTemplates() {
                
        try {
            List<ConditionTemplate> generatedTemplates = autoConditionTemplateService.generateConditionTemplates();
            audit.generated("CONDITION_TEMPLATES_GENERATED", generatedTemplates);
            return ResponseEntity.<ConditionTemplateGenerationResponse>ok(
                    GeneratedTemplatesResponse.success(
                            generatedTemplates,
                            "Permission-based condition templates have been successfully generated"));
            
        } catch (Exception e) {
            log.error("Failed to generate Permission-based condition templates", e);

            return ResponseEntity.internalServerError()
                    .body(ConditionTemplateGenerationErrorResponse.failed(
                            "An error occurred while generating condition templates"));
        }
    }

}
