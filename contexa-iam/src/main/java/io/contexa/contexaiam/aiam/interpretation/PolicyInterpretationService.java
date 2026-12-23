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

import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Draft;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Open;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Row;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import lombok.RequiredArgsConstructor;
import org.springframework.context.i18n.LocaleContext;
import org.springframework.context.i18n.LocaleContextHolder;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Makes a policy draft out of a policy request and the words a model copied from it, for a resource of the installation.
 * The locale is handed in because the answer of a model comes back on another thread than the request.
 */
@RequiredArgsConstructor
public class PolicyInterpretationService {

    private final InterpretationSources sources;
    private final MethodTargets methodTargets;
    private final PolicyDrafts drafts;

    /** What was read, as the page gets it. The preview is there only when nothing is left to ask. */
    public record Interpreted(String requirement, PolicyReading reading, Target target, List<Row> rows, List<Open> questions,
                              List<Open> impossible, List<String> notices, Draft draft, boolean complete, PolicyPreview preview) {
    }

    public record Previewed(Draft draft, PolicyPreview preview) {
    }

    /**
     * Refuses a target before a model is asked anything.
     *
     * @throws PolicyTargetChoice.InvalidTargetException with the reason
     */
    public Target target(PolicyTargetChoice choice, Locale locale) {
        return in(locale, () -> sources.target(choice));
    }

    /**
     * @param reading the words the model copied from the request
     * @param answers the answers to what was asked, by the key of the question
     */
    public Interpreted interpret(String requirement, Target target, PolicyReading reading, Map<String, String> answers, Locale locale) {
        return in(locale, () -> {
            InterpretationCatalog catalog = sources.catalog();
            TargetFacts facts = methodTargets.of(target);
            PolicyInterpretation read = new PolicyInterpreter(catalog, facts, sources::text)
                    .interpret(requirement, reading, answers != null ? answers : Map.of());
            Draft draft = read.draft() != null ? drafts.named(read.draft()) : null;
            PolicyPreview preview = read.complete() ? drafts.preview(draft, facts, catalog, requirement, sources::text) : null;
            return new Interpreted(read.requirement(), read.reading(), read.target(), read.rows(), read.questions(), read.impossible(),
                    read.notices(), draft, read.complete(), preview);
        });
    }

    /**
     * Works the preview of a draft out again after it was edited on the page.
     *
     * @throws PolicyDraftRefusedException when the draft makes no policy, with the reason
     */
    public Previewed preview(String requirement, PolicyTargetChoice choice, Draft sent, Locale locale) {
        return in(locale, () -> {
            InterpretationCatalog catalog = sources.catalog();
            TargetFacts facts = methodTargets.of(sources.target(choice));
            Draft draft = drafts.named(drafts.refined(sent, facts, catalog, sources::text));
            try {
                return new Previewed(draft, drafts.preview(draft, facts, catalog, requirement, sources::text));
            } catch (IllegalArgumentException e) {
                throw new PolicyDraftRefusedException(e.getMessage(), e);
            }
        });
    }

    private static <T> T in(Locale locale, Supplier<T> work) {
        LocaleContext before = LocaleContextHolder.getLocaleContext();
        LocaleContextHolder.setLocale(locale);
        try {
            return work.get();
        } finally {
            LocaleContextHolder.setLocaleContext(before);
        }
    }
}
