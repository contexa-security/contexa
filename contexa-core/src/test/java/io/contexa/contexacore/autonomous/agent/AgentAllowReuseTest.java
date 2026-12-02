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
package io.contexa.contexacore.autonomous.agent;

import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** How far an ALLOW answers an agent's later requests. */
class AgentAllowReuseTest {

    private static final String KEY = LearningSubject.agentKey("alice", "agent-7");

    @Test
    @DisplayName("An allow answers the later requests of the same operation within its limits")
    void anAllowAnswersTheLaterRequestsOfTheSameOperationWithinItsLimits() {
        AgentAllowReuse reuse = new AgentAllowReuse(2, 2, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "DOC-1");

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2")).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-3")).as("past the request limit").isFalse();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.EXPORT, "DOC-2")).as("another operation").isFalse();
        assertThat(reuse.answers(KEY, "context-2", ActionFamily.READ, "DOC-2")).as("another context").isFalse();
    }

    /** An ALLOW answers one sensitive resource, so each further record is decided on its own. */
    @Test
    @DisplayName("An allow answers fewer distinct resources when the resource is sensitive")
    void anAllowAnswersFewerDistinctResourcesWhenTheResourceIsSensitive() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "CUS-1");

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).as("the same record").isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).as("a second record").isFalse();
        // Not sensitive: the three resources of the general limit.
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-3", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-4", false)).isFalse();
    }

    /** An ALLOW decided for a general resource never answers a sensitive one, whatever the sets would say. */
    @Test
    @DisplayName("An allow decided for a general resource never answers a sensitive one")
    void anAllowDecidedForAGeneralResourceNeverAnswersASensitiveOne() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "DOC-1", false);

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isFalse();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
    }

    /** An ALLOW decided for a sensitive resource answers general ones within the general limits. */
    @Test
    @DisplayName("An allow decided for a sensitive resource answers general ones within the general limits")
    void anAllowDecidedForASensitiveResourceAnswersGeneralOnesWithinTheGeneralLimits() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "CUS-1", true);

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-3", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-4", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-5", false))
                .as("a fourth general resource").isFalse();
        // The general resources it answered do not use up what it keeps for its own sensitive resource.
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).as("a second record").isFalse();
    }

    /** The sensitive and the general ALLOW each keep their own anchor; one does not erase the other. */
    @Test
    @DisplayName("The sensitive and the general anchor do not erase each other")
    void theSensitiveAndTheGeneralAnchorDoNotEraseEachOther() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "DOC-1", false);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "CUS-1", true);

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).isFalse();
    }

    /** A sensitive request is answered only by an anchor that names the sensitive resource it decided. */
    @Test
    @DisplayName("An anchor that names no resource answers no sensitive request")
    void anAnchorThatNamesNoResourceAnswersNoSensitiveRequest() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, null, true);
        reuse.decided(KEY, "context-1", ActionFamily.READ, null, false);

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isFalse();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-1", false)).isTrue();
    }

    /** The request limit, the operation and the context bind both anchors alike. */
    @Test
    @DisplayName("Both anchors are bound to their operation context and request limit")
    void bothAnchorsAreBoundToTheirOperationContextAndRequestLimit() {
        AgentAllowReuse reuse = new AgentAllowReuse(3, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "CUS-1", true);

        assertThat(reuse.answers(KEY, "context-1", ActionFamily.EXPORT, "CUS-1", true)).as("another operation").isFalse();
        assertThat(reuse.answers(KEY, "context-2", ActionFamily.READ, "CUS-1", true)).as("another context").isFalse();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).as("the fourth request").isFalse();
    }

    /**
     * A request that joined the decision while it was being made asks the same question as the one that began
     * it, so the request limit does not count it; the resource limits and the binding to operation and context hold.
     */
    @Test
    @DisplayName("Requests that joined the same decision are answered beyond the request limit but not beyond the resource limit")
    void requestsThatJoinedTheSameDecisionAreAnsweredBeyondTheRequestLimitButNotBeyondTheResourceLimit() {
        AgentAllowReuse reuse = new AgentAllowReuse(3, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "CUS-1", true);

        for (int joined = 0; joined < 50; joined++) {
            assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).as("joined %d", joined)
                    .isTrue();
        }
        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).as("another record").isFalse();
        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.EXPORT, "CUS-1", true)).as("another operation").isFalse();
        assertThat(reuse.answersJoined(KEY, "context-2", ActionFamily.READ, "CUS-1", true)).as("another context").isFalse();
        // The joined requests did not use up the limit of the requests that come later.
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).as("the third later request").isFalse();
    }

    @Test
    @DisplayName("Joined general requests keep the general resource limit and a sensitive anchor answers them too")
    void joinedGeneralRequestsKeepTheGeneralResourceLimitAndASensitiveAnchorAnswersThemToo() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, "DOC-1", false);

        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "DOC-3", false)).isTrue();
        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "DOC-4", false)).as("a fourth resource").isFalse();
        // The ALLOW of a general resource still never answers a sensitive one, joined or not.
        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isFalse();

        AgentAllowReuse sensitive = new AgentAllowReuse(10, 3, 1, null);
        sensitive.decided(KEY, "context-1", ActionFamily.READ, "CUS-1", true);
        assertThat(sensitive.answersJoined(KEY, "context-1", ActionFamily.READ, "DOC-9", false)).isTrue();
    }

    @Test
    @DisplayName("An anchor that names no resource answers no joined sensitive request")
    void anAnchorThatNamesNoResourceAnswersNoJoinedSensitiveRequest() {
        AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
        reuse.decided(KEY, "context-1", ActionFamily.READ, null, true);

        assertThat(reuse.answersJoined(KEY, "context-1", ActionFamily.READ, "CUS-1", true)).isFalse();
        assertThat(reuse.answersJoined("nobody", "context-1", ActionFamily.READ, "CUS-1", true)).isFalse();
    }

    @Test
    @DisplayName("A sensitive limit never exceeds the general one and the old constructor keeps the old behaviour")
    void aSensitiveLimitNeverExceedsTheGeneralOneAndTheOldConstructorKeepsTheOldBehaviour() {
        AgentAllowReuse capped = new AgentAllowReuse(10, 2, 5, null);
        capped.decided(KEY, "context-1", ActionFamily.READ, "CUS-1");
        assertThat(capped.answers(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).isTrue();
        assertThat(capped.answers(KEY, "context-1", ActionFamily.READ, "CUS-3", true)).isFalse();

        AgentAllowReuse old = new AgentAllowReuse(10, 3, null);
        old.decided(KEY, "context-1", ActionFamily.READ, "CUS-1");
        assertThat(old.answers(KEY, "context-1", ActionFamily.READ, "CUS-2", true)).isTrue();
        assertThat(old.answers(KEY, "context-1", ActionFamily.READ, "CUS-3", true)).isTrue();
    }

    /** A sensitive record named in the query is a resource of its own; the pages of a general list stay one resource. */
    @Test
    @DisplayName("The query tells a sensitive resource and no general one")
    void theQueryTellsASensitiveResourceAndNoGeneralOne() {
        Map<String, Object> record = Map.of("resourceSensitivity", "RESTRICTED",
                RequestFactRedaction.QUERY_REFERENCE, "qry-1");
        Map<String, Object> another = Map.of("resourceSensitivity", "RESTRICTED",
                RequestFactRedaction.QUERY_REFERENCE, "qry-2");

        assertThat(AgentAllowReuse.resource(record, "/api/customers"))
                .isNotEqualTo(AgentAllowReuse.resource(another, "/api/customers"))
                .isEqualTo(AgentAllowReuse.resource(Map.copyOf(record), "/api/customers"));
        assertThat(AgentAllowReuse.resource(Map.of(RequestFactRedaction.QUERY_REFERENCE, "qry-1"), "/api/docs"))
                .as("a general resource").isEqualTo("/api/docs");
        assertThat(AgentAllowReuse.resource(Map.of("resourceSensitivity", "RESTRICTED"), "/api/customers"))
                .as("no query").isEqualTo("/api/customers");
        assertThat(AgentAllowReuse.resource(record, null)).isNull();
        assertThat(AgentAllowReuse.resource(null, "/api/customers")).isEqualTo("/api/customers");
    }

    /** An ALLOW of a read never answers a write whose path only sounds like reading. */
    @Test
    @DisplayName("The operation of a call is no lighter than its method whatever its path says")
    void theOperationOfACallIsNoLighterThanItsMethodWhateverItsPathSays() {
        Map<String, Object> delete = Map.of("httpMethod", "DELETE", "resourceUrlTemplate", "/api/lists/{id}",
                "protectableResourceUrl", "/api/lists/{id}", "protectableMethod", "io.app.Lists.clear",
                "requestPath", "/api/lists/7");

        assertThat(AgentAllowReuse.operation(delete, "/api/lists/7")).isEqualTo(ActionFamily.DELETE);
        assertThat(AgentAllowReuse.operation(Map.of("httpMethod", "POST", "requestPath", "/api/search/x"), null))
                .isEqualTo(ActionFamily.WRITE);
        assertThat(AgentAllowReuse.operation(Map.of("httpMethod", "GET", "requestPath", "/api/%65xport/x"), null))
                .isEqualTo(ActionFamily.EXPORT);
        assertThat(AgentAllowReuse.operation(Map.of("httpMethod", "GET", "resourceUrlTemplate", "/api/lists/{id}"),
                "/api/lists/7")).isEqualTo(ActionFamily.READ);
        // What the host declares, and the name of the method it protects, stand as they did.
        assertThat(AgentAllowReuse.operation(Map.of("actionFamily", "READ", "httpMethod", "POST"), "/api/x"))
                .isEqualTo(ActionFamily.READ);
        assertThat(AgentAllowReuse.operation(Map.of("protectableMethod", "io.app.Customers.searchCustomers",
                "httpMethod", "POST"), "/api/x")).isEqualTo(ActionFamily.READ);
    }

    @Test
    @DisplayName("A request is sensitive when the sensitivity its resource declares classifies as sensitive or critical")
    void aRequestIsSensitiveWhenTheSensitivityItsResourceDeclaresClassifiesAsSensitiveOrCritical() {
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceSensitivity", "RESTRICTED"))).isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceSensitivity", "CONFIDENTIAL"))).isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("sensitivity", "HIGH"))).isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceSensitivity", "INTERNAL"))).isFalse();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceSensitivity", "PUBLIC"))).isFalse();
        assertThat(AgentAllowReuse.sensitive(Map.of())).isFalse();
        assertThat(AgentAllowReuse.sensitive(null)).isFalse();
    }

    /** The importance the method declares is read first, and a host value can raise it but not lower it. */
    @Test
    @DisplayName("The declared importance decides before the words do")
    void theDeclaredImportanceDecidesBeforeTheWordsDo() {
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceImportance", "SENSITIVE"))).isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceImportance", "SENSITIVE", "resourceSensitivity", "PUBLIC")))
                .as("the host cannot lower a declared sensitive resource").isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceImportance", "NON_SENSITIVE"))).isFalse();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceImportance", "NON_SENSITIVE",
                "resourceSensitivity", "RESTRICTED"))).as("the host can raise it for one request").isTrue();
        assertThat(AgentAllowReuse.sensitive(Map.of("resourceImportance", "NON_SENSITIVE",
                "resourceSensitivity", "INTERNAL"))).isFalse();
    }
}
