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
package io.contexa.contexacore.verification.inspection;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

/** Every raise of the inspector version is kept once, in order, with its reason, and the last is the one run. */
class PromptInspectorVersionsTest {

    @Test
    @DisplayName("Every raise is kept once in order with its reason")
    void everyRaiseIsKeptOnceInOrderWithItsReason() {
        assertThat(PromptInspectorVersions.ALL).extracting(PromptInspectorVersions.Version::number)
                .containsExactlyElementsOf(IntStream.rangeClosed(1, PromptInspectorVersions.ALL.size()).boxed().toList());
        assertThat(PromptInspectorVersions.ALL).hasSizeGreaterThanOrEqualTo(12)
                .allSatisfy(version -> assertThat(version.reason()).isNotBlank());
        assertThat(PromptInspectorVersions.ALL.get(4).reason()).contains("the fact IDs of every cited block");
    }

    @Test
    @DisplayName("The inspector runs the last version")
    void theInspectorRunsTheLastVersion() {
        assertThat(PromptInspector.INSPECTOR_VERSION).isEqualTo(PromptInspectorVersions.current().name());
        assertThat(PromptInspectorVersions.current().number()).isEqualTo(PromptInspectorVersions.ALL.size());
    }

    /**
     * Counting the records a host does not keep as facts not compared lands in version 20 with the other changes of the
     * same build, not in a version of its own.
     */
    @Test
    @DisplayName("The source records a host does not keep are named in version twenty")
    void theSourceRecordsAHostDoesNotKeepAreNamedInVersionTwenty() {
        PromptInspectorVersions.Version twenty = PromptInspectorVersions.ALL.get(19);
        assertThat(twenty.number()).isEqualTo(20);
        assertThat(twenty.reason()).contains("the target line saying only where it is").contains("read under that word")
                .contains("a host that does not keep the records of the sealed decision");
    }

    /** Comparing the past records' reasons with the sealed search state is version 21. */
    @Test
    @DisplayName("The past records reasons are compared from version twenty one")
    void thePastRecordsReasonsAreComparedFromVersionTwentyOne() {
        PromptInspectorVersions.Version twentyOne = PromptInspectorVersions.ALL.get(20);
        assertThat(twentyOne.number()).isEqualTo(21);
        assertThat(twentyOne.reason()).contains("the past records' reasons compared with the sealed search state");
    }

    /** Comparing a target category that is not a token is version 22. */
    @Test
    @DisplayName("A category that is not a token is compared from version twenty two")
    void aCategoryThatIsNotATokenIsComparedFromVersionTwentyTwo() {
        PromptInspectorVersions.Version twentyTwo = PromptInspectorVersions.ALL.get(21);
        assertThat(twentyTwo.number()).isEqualTo(22);
        assertThat(twentyTwo.reason()).contains("a target category that is not a token");
    }

    /** The v21 packages are read from version 23. */
    @Test
    @DisplayName("The v21 packages are read from version twenty three")
    void theV21PackagesAreReadFromVersionTwentyThree() {
        PromptInspectorVersions.Version twentyThree = PromptInspectorVersions.ALL.get(22);
        assertThat(twentyThree.number()).isEqualTo(23);
        assertThat(twentyThree.reason()).contains("v21").contains("checked against the output contract v4");
    }

    /** The target scope line of a v21 package is compared from version 24. */
    @Test
    @DisplayName("The target scope is compared from version twenty four")
    void theTargetScopeIsComparedFromVersionTwentyFour() {
        PromptInspectorVersions.Version twentyFour = PromptInspectorVersions.ALL.get(23);
        assertThat(twentyFour.number()).isEqualTo(24);
        assertThat(twentyFour.reason()).contains("the scope the host's records hold the target in");
    }

    /** A v21 reason code citing the past records' counted fact is checked from version 25. */
    @Test
    @DisplayName("The counted fact citation is checked from version twenty five")
    void theCountedFactCitationIsCheckedFromVersionTwentyFive() {
        PromptInspectorVersions.Version twentyFive = PromptInspectorVersions.ALL.get(24);
        assertThat(twentyFive.number()).isEqualTo(25);
        assertThat(twentyFive.reason()).contains("matched on the past records' counted fact");
    }

    /** The argument origin line and the tool output sentence of a v21 package are compared from version 26. */
    @Test
    @DisplayName("The argument origins are compared from version twenty six")
    void theArgumentOriginsAreComparedFromVersionTwentySix() {
        PromptInspectorVersions.Version twentySix = PromptInspectorVersions.ALL.get(25);
        assertThat(twentySix.number()).isEqualTo(26);
        assertThat(twentySix.reason()).contains("argument origin line")
                .contains("the reason code of a value from a tool's output");
    }

    /** The learned field and the arguments field of a v21 past record line are compared from version 27. */
    @Test
    @DisplayName("The learned field of a past record line is compared from version twenty seven")
    void theLearnedFieldOfAPastRecordLineIsComparedFromVersionTwentySeven() {
        PromptInspectorVersions.Version twentySeven = PromptInspectorVersions.ALL.get(26);
        assertThat(twentySeven.number()).isEqualTo(27);
        assertThat(twentySeven.reason()).contains("learned field")
                .contains("the sealed records that keep how they were learned");
    }

    /** The seal check points at a missing signature and at a break in the chain from version 28. */
    @Test
    @DisplayName("A missing signature and a broken link are found from version twenty eight")
    void aMissingSignatureAndABrokenLinkAreFoundFromVersionTwentyEight() {
        PromptInspectorVersions.Version twentyEight = PromptInspectorVersions.ALL.get(27);
        assertThat(twentyEight.number()).isEqualTo(28);
        assertThat(twentyEight.reason()).contains("signature").contains("predecessor is gone inside the retention");
    }

    /** A key never held and a lowered package with any text as its signature are found from version 29. */
    @Test
    @DisplayName("A key never held is found from version twenty nine")
    void aKeyNeverHeldIsFoundFromVersionTwentyNine() {
        PromptInspectorVersions.Version twentyNine = PromptInspectorVersions.ALL.get(28);
        assertThat(twentyNine.number()).isEqualTo(29);
        assertThat(twentyNine.reason()).contains("never held").contains("as its signature");
    }

    /**
     * Comparing the output retries lands in version 22 with the target category change of the same build, not in a
     * version of its own.
     */
    @Test
    @DisplayName("The output retries are compared from version twenty two")
    void theOutputRetriesAreComparedFromVersionTwentyTwo() {
        PromptInspectorVersions.Version twentyTwo = PromptInspectorVersions.ALL.get(21);
        assertThat(twentyTwo.number()).isEqualTo(22);
        assertThat(twentyTwo.reason()).contains("a target category that is not a token")
                .contains("the decision's output retries compared with its model call stages");
    }
}
