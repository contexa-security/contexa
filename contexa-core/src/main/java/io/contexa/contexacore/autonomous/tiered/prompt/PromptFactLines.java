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
package io.contexa.contexacore.autonomous.tiered.prompt;

import io.contexa.contexacore.autonomous.context.prompt.PromptBlock;
import io.contexa.contexacore.autonomous.context.prompt.PromptUnknownKind;
import org.springframework.lang.Nullable;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The facts of a drawn user prompt by the ID the model cites them with. The engine numbers the lines of every block
 * when it draws a prompt ({@code [B1] BaselineStatus: ...}, {@code [S3] RequestsInSession: ...},
 * {@code [F2] Approval: ...}) and the facts the UNKNOWN line names ({@code [U4] OnCall}); the prompt the model read is
 * the one record of what an ID meant for that decision. An ID counts only in the block whose prefix it has, and the
 * first line with an ID stands, so a text of the requester that looks like a numbered line names no fact.
 */
public final class PromptFactLines {

    private static final Pattern NUMBERED = Pattern.compile("^\\[([A-Z])([0-9]+)] ([A-Za-z][A-Za-z0-9]*): ?(.*)$");
    private static final String UNKNOWN_LINE = PromptBlock.UNKNOWN.title();
    private static final Pattern UNKNOWN_KIND = Pattern.compile("(?:^|; )(" + PromptUnknownKind.wordsPattern() + "): ");
    private static final Pattern UNKNOWN_FACT = Pattern.compile(
            "\\[(" + PromptUnknownKind.FACT_PREFIX + "[0-9]+)] ([A-Za-z][A-Za-z0-9]*)(?: \\(([^()]*)\\))?");
    /** The number a repeated line has at its name's end ({@code PastRecord2}): the lines are of one kind. */
    private static final Pattern LINE_NUMBER = Pattern.compile("[0-9]+$");

    private static final PromptFactLines NONE = new PromptFactLines(Map.of());

    private final Map<String, Line> lines;

    /**
     * One numbered fact.
     *
     * @param name the kind of the fact, without the number of a repeated line
     * @param value what the line stated; for a fact the prompt did not know, the reason it gave, or null for none
     * @param unknown why the prompt did not know the fact, or null for a fact it stated
     */
    public record Line(String id, String name, @Nullable String value, @Nullable PromptUnknownKind unknown) {
    }

    private PromptFactLines(Map<String, Line> lines) {
        this.lines = lines;
    }

    /** The numbered facts of a drawn user prompt; none for no prompt. */
    public static PromptFactLines read(@Nullable String userPrompt) {
        if (userPrompt == null || userPrompt.isBlank()) {
            return NONE;
        }
        Map<String, Line> lines = new LinkedHashMap<>();
        PromptBlock block = null;
        for (String drawn : userPrompt.split("\\R")) {
            String line = drawn.strip();
            if (PromptBlock.isHeaderLine(line)) {
                block = PromptBlock.fromSectionKey(line).orElse(null);
                continue;
            }
            if (block == PromptBlock.UNKNOWN) {
                unknown(line, lines);
                continue;
            }
            Matcher numbered = NUMBERED.matcher(line);
            if (block != null && numbered.matches() && numbered.group(1).equals(block.factPrefix())) {
                String id = numbered.group(1) + numbered.group(2);
                lines.putIfAbsent(id, new Line(id, kind(numbered.group(3)), numbered.group(4), null));
            }
        }
        return new PromptFactLines(lines);
    }

    private static void unknown(String line, Map<String, Line> lines) {
        int name = line.indexOf(": ");
        if (name < 0 || !UNKNOWN_LINE.equals(line.substring(0, name).toUpperCase(Locale.ROOT))) {
            return;
        }
        String facts = line.substring(name + 2);
        Matcher kinds = UNKNOWN_KIND.matcher(facts);
        PromptUnknownKind kind = null;
        int from = 0;
        while (kinds.find()) {
            unknownFacts(facts.substring(from, kinds.start()), kind, lines);
            kind = kindOf(kinds.group(1));
            from = kinds.end();
        }
        unknownFacts(facts.substring(from), kind, lines);
    }

    private static void unknownFacts(String facts, @Nullable PromptUnknownKind kind, Map<String, Line> lines) {
        if (kind == null) {
            return;
        }
        Matcher fact = UNKNOWN_FACT.matcher(facts);
        while (fact.find()) {
            lines.putIfAbsent(fact.group(1), new Line(fact.group(1), kind(fact.group(2)), fact.group(3), kind));
        }
    }

    @Nullable
    private static PromptUnknownKind kindOf(String word) {
        for (PromptUnknownKind kind : PromptUnknownKind.values()) {
            if (kind.word().equals(word)) {
                return kind;
            }
        }
        return null;
    }

    private static String kind(String name) {
        return LINE_NUMBER.matcher(name).replaceFirst("");
    }

    /** Whether no numbered fact was read: there was no prompt, or one that numbers none. */
    public boolean isEmpty() {
        return lines.isEmpty();
    }

    /** The fact the ID names in this prompt, whatever case it is cited in. */
    public Optional<Line> find(@Nullable String id) {
        return id == null ? Optional.empty() : Optional.ofNullable(lines.get(id.trim().toUpperCase(Locale.ROOT)));
    }
}
