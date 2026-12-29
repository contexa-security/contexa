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
package io.contexa.contexaiam.admin.web.zerotrust;

import io.contexa.contexacore.autonomous.context.prompt.PromptDictionaryEntry;
import io.contexa.contexacore.autonomous.context.prompt.PromptDictionaryRenderer;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.MessageSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A decision may cite any numbered line of its prompt, not only the engine's facts of the request: the baseline, the
 * session, the request itself, the past records and a fact the prompt did not know. Each has a name and reads in words,
 * in both languages. The values are lines real decisions were made on.
 */
class ZeroTrustPromptLineWordsTest {

    private final MessageSource messages = I18nTestSupport.englishMessageSource();
    private final ZeroTrustFactWords korean = new ZeroTrustFactWords(messages, Locale.KOREAN);
    private final ZeroTrustFactWords english = new ZeroTrustFactWords(messages, Locale.ENGLISH);

    /** The lines of the prompt a decision can cite: the numbered ones of every dictionary the product drew with. */
    private static List<PromptDictionaryEntry> citable() {
        return Stream.of(SecurityDecisionPromptDictionary.ENTRIES, SecurityDecisionPromptDictionary.V21_ENTRIES,
                        SecurityDecisionPromptDictionary.V1_ENTRIES, SecurityDecisionPromptDictionary.V1_RULES_ENTRIES)
                .flatMap(List::stream)
                .filter(entry -> PromptDictionaryRenderer.citesFactId(entry.block(), entry, null)).toList();
    }

    @Test
    @DisplayName("Every line a decision can cite has a name in both languages")
    void everyLineADecisionCanCiteHasAName() {
        List<String> unnamed = new ArrayList<>();
        for (PromptDictionaryEntry entry : citable()) {
            for (Locale locale : List.of(Locale.KOREAN, Locale.ENGLISH)) {
                String key = "zt.console.fact." + entry.stem();
                if (key.equals(messages.getMessage(key, null, locale))) {
                    unnamed.add(locale + " " + entry.stem());
                }
            }
        }
        assertThat(unnamed).isEmpty();
    }

    @Test
    @DisplayName("The baseline, the session, the request and the records read in words")
    void theLinesOfRealDecisionsReadInWords() {
        reads("BaselineStatus", "NONE (no learned requests, no observations, personal baseline NO_DATA)",
                "기준선 없음 · 학습한 요청 없음 · 관찰 없음",
                "No baseline · no learned request · no observations");
        reads("BaselineStatus", "PROVISIONAL (3 learned requests, 5 observations, account flagged new)",
                "기준선 임시 · 학습한 요청 3건 · 관찰 5건 · 신규 계정으로 표시됨", null);
        reads("PastDeniedDecision", "11-20 Fri 14:05 EXPORT /api/projects -> BLOCK (not verified)",
                "11-20(금) 14:05 내보내기 → 차단(본인 확인 안 됨)", null);
        reads("RequestsInSession", "this is the first", "세션의 첫 요청", "First request of the session");
        reads("ChallengeVerified", "none", "이 세션에서 통과한 추가 인증 없음",
                "No additional verification passed in this session");
        reads("FailedLogins", "0 in last 5 min", "최근 5분 동안 0번", "0 in the last 5 minutes");
        reads("LoginMethod", "PASSWORD+ONE_TIME_CODE (PASSWORD) (assurance AAL2), 2 min before this request, MFA verified,"
                + " last MFA 2 min before this request; source host (SECURITY_CONTEXT)", "비밀번호 + 일회용 코드 · 인증 수준"
                + " AAL2 · 로그인 이 요청 2분 전 · 다중 인증 완료 · 마지막 다중 인증 이 요청 2분 전", null);
        reads("Time", "Tue 08:16", "화 08:16", "Tue 08:16");
        reads("Action", "READ (declared) GET (template /documents/{no}/file, method ProtectedDocuments.read)",
                "읽기 · GET /documents/{no}/file", "Read · GET /documents/{no}/file");
        reads("ResourceClass", "NORMAL (sensitivity MEDIUM)", "일반 · 민감도 중간", "Normal · sensitivity medium");
        reads("Device", "Chrome/143 on WINDOWS", "Chrome/143 · Windows", "Chrome/143 · Windows");
        reads("RecordsLookedUp", "approvals looked up, 1 found; tickets looked up, none found; on-call not looked up;"
                + " access history not looked up", "승인 1건 · 티켓 없음 · 조회하지 않음: 당직, 접근 이력",
                "approvals: 1 found · tickets: none found · not looked up: on-call duty, access history");
        reads("RecordProvenance", "ticket GH-12 recorded by github:local/tickets 38 h before this request",
                "티켓 GH-12: github:local/tickets 기록, 이 요청 38시간 전", null);
        reads("PastRecordCounts", "READ on this target 0; on other targets 2 (last 30 min before this request); entry point"
                + " GET /documents/{no}/file first used now",
                "이 대상 읽기 0건 · 다른 대상 2건 · GET /documents/{no}/file 첫 사용", null);
        reads("DelegationControls", "approval required: no; containment only: yes",
                "승인이 필요하지 않음 · 차단·격리 작업만 허용", null);
        reads("DeviationsExplained", "0 of 8 compared", korean.words("DeviationsFromBaseline", "0 of 8 compared"), null);
    }

    @Test
    @DisplayName("A line in a notation of its own keeps its text")
    void aLineInANotationOfItsOwnKeepsItsText() {
        reads("LoginMethod", "corporate card; source host", "corporate card", "corporate card");
        reads("RequestsInSession", "counted by the host", "counted by the host", "counted by the host");
        reads("UsualSequence", "READ then EXPORT", "읽기 then 내보내기", null);
    }

    @Test
    @DisplayName("A fact the prompt did not know, and an ID it numbered nothing with, say so")
    void whatThePromptDidNotStateSaysSo() {
        assertThat(korean.missing("UNAVAILABLE_NOW", "no learned baseline", false)).contains("기준선");
        assertThat(korean.missing("NOT_INTEGRATED", null, false)).isNotBlank()
                .isNotEqualTo(korean.missing("UNAVAILABLE_NOW", null, false));
        assertThat(korean.missing(null, null, true)).isNotBlank();
        assertThat(korean.missing(null, null, false)).as("a fact the prompt stated").isNull();
    }

    private void reads(String name, String value, String ko, String en) {
        assertThat(korean.words(name, value)).as(name).isEqualTo(ko);
        if (en != null) {
            assertThat(english.words(name, value)).as(name).isEqualTo(en);
        }
    }
}
