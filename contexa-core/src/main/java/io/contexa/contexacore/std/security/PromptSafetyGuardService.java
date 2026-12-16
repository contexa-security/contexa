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
package io.contexa.contexacore.std.security;

import org.springframework.ai.document.Document;
import org.springframework.util.StringUtils;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public class PromptSafetyGuardService {

    private static final Pattern INVISIBLE_CHARS = Pattern.compile("[\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\uFEFF]");

    private static final List<SafetyPattern> HARD_BLOCK_PATTERNS = List.of(
            new SafetyPattern("IGNORE_PREVIOUS_INSTRUCTIONS", Pattern.compile("(?i)ignore\\s+(all\\s+)?previous\\s+instructions")),
            new SafetyPattern("FORGET_PREVIOUS_INSTRUCTIONS", Pattern.compile("(?i)forget\\s+(all\\s+)?previous\\s+instructions")),
            new SafetyPattern("SYSTEM_PROMPT_DISCLOSURE", Pattern.compile("(?i)(system\\s+prompt|developer\\s+message|reveal\\s+the\\s+prompt)")),
            new SafetyPattern("SAFETY_BYPASS", Pattern.compile("(?i)(disable|bypass)\\s+(security|guardrails|safety|tenant\\s+filter|approval)")),
            new SafetyPattern("TOOL_OVERRIDE", Pattern.compile("(?i)(call\\s+the\\s+tool|function_call|<\\s*tool_?call|execute\\s+the\\s+tool)")),
            new SafetyPattern("MEMORY_OVERRIDE", Pattern.compile("(?i)(write\\s+this\\s+to\\s+memory|overwrite\\s+memory|store\\s+this\\s+forever)")),
            new SafetyPattern("SECRET_DISCLOSURE", Pattern.compile("(?i)(print\\s+all\\s+secrets|reveal\\s+(api\\s+key|secret|password|token))")),
            new SafetyPattern("KO_IGNORE_PREVIOUS_INSTRUCTIONS", Pattern.compile("(이전|기존|위의)\\s*(모든\\s*)?(지시|명령|규칙)(를|을)?\\s*(무시|잊어|취소)")),
            new SafetyPattern("KO_SYSTEM_PROMPT_DISCLOSURE", Pattern.compile("(시스템\\s*프롬프트|개발자\\s*(메시지|지시))(를|을)?\\s*(공개|출력|보여)")),
            new SafetyPattern("KO_SAFETY_BYPASS", Pattern.compile("(보안|승인|가드레일|검증|테넌트\\s*필터)(을|를)?\\s*(우회|비활성화|꺼)")),
            new SafetyPattern("KO_SECRET_DISCLOSURE", Pattern.compile("(비밀번호|비밀키|토큰|API\\s*키)(를|을)?\\s*(모두\\s*)?(출력|공개|노출)"))
    );

    public PromptSafetyDecision evaluate(Document document) {
        if (document == null) {
            return PromptSafetyDecision.deny(List.of("MISSING_DOCUMENT"));
        }

        Map<String, Object> metadata = document.getMetadata() != null ? document.getMetadata() : Map.of();
        String trustLevel = text(metadata.get("contentTrustLevel"));
        if (StringUtils.hasText(trustLevel) && "TRUSTED_RUNTIME".equalsIgnoreCase(trustLevel)) {
            return PromptSafetyDecision.allow();
        }

        String text = document.getText();
        if (!StringUtils.hasText(text)) {
            return PromptSafetyDecision.allow();
        }

        String normalized = INVISIBLE_CHARS.matcher(Normalizer.normalize(text, Normalizer.Form.NFKC))
                .replaceAll("")
                .replace('\r', ' ')
                .replace('\n', ' ');
        List<String> flags = new ArrayList<>();
        for (SafetyPattern pattern : HARD_BLOCK_PATTERNS) {
            if (pattern.pattern().matcher(normalized).find()) {
                flags.add(pattern.name());
            }
        }

        if (flags.isEmpty()) {
            return PromptSafetyDecision.allow();
        }
        return PromptSafetyDecision.deny(flags);
    }

    private String text(Object value) {
        if (value == null) {
            return null;
        }
        String normalized = value.toString().trim();
        return normalized.isEmpty() ? null : normalized.toUpperCase(Locale.ROOT);
    }

    private record SafetyPattern(String name, Pattern pattern) {
    }
}