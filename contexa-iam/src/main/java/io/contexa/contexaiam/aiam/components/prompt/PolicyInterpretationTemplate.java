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
package io.contexa.contexaiam.aiam.components.prompt;

import io.contexa.contexacommon.domain.TemplateType;
import io.contexa.contexacommon.domain.context.DomainContext;
import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacore.std.components.prompt.AbstractBasePromptTemplate;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptor;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceSupport;
import io.contexa.contexacore.std.components.prompt.PromptReleaseStatus;
import io.contexa.contexacore.std.components.prompt.version.AssembledPrompt;
import io.contexa.contexacore.std.components.prompt.version.ProductPromptDocuments;
import io.contexa.contexacore.std.components.prompt.version.ProductPromptRelease;
import io.contexa.contexacore.std.components.prompt.version.PromptDrawing;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionInUse;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionPin;
import io.contexa.contexacore.std.components.prompt.version.VersionedPrompt;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The prompt that reads a policy request. The model is asked to copy the words of the request and gets nothing else: no
 * role, no condition and no policy of the installation. {@code PolicyInterpreter} works out the policy from the words.
 */
public class PolicyInterpretationTemplate extends AbstractBasePromptTemplate implements VersionedPrompt {

    /** The prompt key, the template key the prompt is called by. */
    public static final String PROMPT = "PolicyInterpretation";
    /** The product releases this build ships, the latest last. */
    public static final List<String> RELEASES = List.of("v1.0.0");

    /** The shape of the answer, for the providers that keep a model to one. */
    public static final String OUTPUT_SCHEMA = """
            {"type":"object","properties":{"clauses":{"type":"array","maxItems":%d,"items":{"type":"object","properties":{\
            "who":{"type":"array","maxItems":%d,"items":{"type":"string"}},\
            "limits":{"type":"array","maxItems":%d,"items":{"type":"object","properties":{"words":{"type":"string"},\
            "kind":{"type":"string","enum":["hours","network","owner","amount","security_verdict","other"]}},\
            "required":["words","kind"],"additionalProperties":false}},\
            "action":{"type":"string"},"mode":{"type":"string","enum":["allow","block"]}},\
            "required":["who","limits","action","mode"],"additionalProperties":false}}},\
            "required":["clauses"],"additionalProperties":false}"""
            .formatted(PolicyReading.MAX_CLAUSES, PolicyReading.MAX_WORDS, PolicyReading.MAX_WORDS);

    private static final ProductPromptDocuments DOCUMENTS =
            new ProductPromptDocuments(PolicyInterpretationTemplate.class, PROMPT, RELEASES);
    private static final PromptGovernanceDescriptor DESCRIPTOR = new PromptGovernanceDescriptor(
            PROMPT,
            PROMPT,
            "1.0.0",
            "1.0",
            PromptReleaseStatus.PRODUCTION,
            "IAM Team",
            "N/A",
            "N/A",
            "N/A",
            "Initial governed release of the policy request reading prompt template.",
            List.of("claude-sonnet-4-6", "claude-opus-4-7", PromptGovernanceSupport.PROVIDER_COMPATIBLE_MODEL_PROFILE),
            PolicyInterpretationTemplate.class.getName());

    private final PromptVersionPin pin = new PromptVersionPin();
    private PromptVersionInUse versions = PromptVersionInUse.productOnly();

    /** The versions the template reads; without them it draws the product document. */
    public void setPromptVersions(PromptVersionInUse versions) {
        this.versions = Objects.requireNonNull(versions, "versions");
    }

    @Override
    public TemplateType getSupportedType() {
        return new TemplateType(PROMPT);
    }

    @Override
    public PromptGovernanceDescriptor getPromptGovernanceDescriptor() {
        return pin.last(this::choose).describe(DESCRIPTOR);
    }

    @Override
    public Class<?> getAIGenerationType() {
        return PolicyInterpretationResponse.class;
    }

    @Override
    public String generateSystemPrompt(AIRequest<? extends DomainContext> request, String systemMetadata) {
        return VersionedTemplateDrawing.jsonSystem(version(request), Set.of(), Map.of(), systemMetadata);
    }

    @Override
    public String generateUserPrompt(AIRequest<? extends DomainContext> request, String contextInfo) {
        return user(version(request), request.getNaturalLanguageQuery());
    }

    private static String user(AssembledPrompt version, String requirement) {
        return VersionedTemplateDrawing.withoutLastBreak(
                PromptDrawing.user(version, Set.of(), Map.of("request", requirement != null ? requirement : "")));
    }

    private AssembledPrompt version(AIRequest<? extends DomainContext> request) {
        return pin.of(request, this::choose).version();
    }

    private PromptVersionInUse.Choice choose() {
        return versions.choose(PROMPT, DOCUMENTS.product(), null);
    }

    // ----- the prompt's versions -----

    @Override
    public String prompt() {
        return PROMPT;
    }

    @Override
    public List<ProductPromptRelease> productReleases() {
        return DOCUMENTS.releases();
    }

    @Override
    public AssembledPrompt product() {
        return DOCUMENTS.product();
    }

    @Override
    public PromptGovernanceDescriptor registryDescriptor() {
        return DESCRIPTOR;
    }

    @Override
    public Example example(AssembledPrompt version) {
        return new Example(VersionedTemplateDrawing.jsonSystem(version, Set.of(), Map.of(), null),
                user(version, "Only the finance team may view this during business hours"));
    }
}
