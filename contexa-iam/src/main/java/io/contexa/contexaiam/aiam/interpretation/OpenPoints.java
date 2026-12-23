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

import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Open;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Option;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * What is left open while a request is read, against the answers given so far. A question is asked by its key; the same
 * words give the same key, so an answer still fits when the request is read again.
 */
final class OpenPoints {

    /** The answer that a request is made without the words the point is about. */
    static final String DROP = "DROP";

    private final PolicyTexts texts;
    private final Map<String, String> answers;
    private final List<Open> questions = new ArrayList<>();
    private final List<Open> impossible = new ArrayList<>();

    OpenPoints(PolicyTexts texts, Map<String, String> answers) {
        this.texts = texts;
        this.answers = answers;
    }

    /** The answer, or null after the question is left open. An answer that is none of the options counts as none. */
    String ask(String key, String quote, String text, String hint, List<Option> options) {
        String answer = answers.get(key);
        if (answer != null && options.stream().anyMatch(option -> option.value().equals(answer))) {
            return answer;
        }
        if (questions.stream().noneMatch(open -> open.key().equals(key))) {
            questions.add(new Open(key, quote, text, hint, options));
        }
        return null;
    }

    /** Leaves open words that have to be written again. */
    void rewrite(String key, String quote, String text, String hint) {
        ask(key, quote, text, hint, List.of());
    }

    /** Whether the administrator chose to go on without what a policy of the target cannot check. */
    boolean dropped(String key, String quote, String reason, String instead) {
        List<Option> options = List.of(new Option(DROP, texts.of("option.drop")));
        if (DROP.equals(answers.get(key))) {
            return true;
        }
        if (impossible.stream().noneMatch(open -> open.key().equals(key))) {
            impossible.add(new Open(key, quote, reason, instead, options));
        }
        return false;
    }

    /** Leaves open what no answer can make possible. */
    void impossible(String key, String quote, String reason, String instead) {
        impossible.add(new Open(key, quote, reason, instead, List.of()));
    }

    static String key(String kind, String quote) {
        return kind + '.' + RequirementText.compact(quote);
    }

    List<Open> questions() {
        return List.copyOf(questions);
    }

    List<Open> impossible() {
        return List.copyOf(impossible);
    }
}
