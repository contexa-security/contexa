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
package io.contexa.autoconfigure.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Who the user of a request is, {@code ContexaIdentity} says: an application's mapper, resolver or request attribute can name
 * another user than its Spring Security or its container holds, and code that reads the name there decides on, records or
 * stops somebody else. This counts the places that read a name themselves where Contexa handles the application's users.
 */
@DisplayName("The user of a request is read through ContexaIdentity")
class UserOfTheRequestSourceTest {

    private static final List<String> WHERE_THE_APPLICATIONS_USERS_ARE_HANDLED = List.of(
            "contexa-common/src/main/java/io/contexa/contexacommon/security/bridge",
            "contexa-core/src/main/java/io/contexa/contexacore",
            "contexa-iam/src/main/java/io/contexa/contexaiam/security/xacml/pdp",
            "contexa-iam/src/main/java/io/contexa/contexaiam/security/xacml/pep",
            "contexa-iam/src/main/java/io/contexa/contexaiam/agent",
            "contexa-identity/src/main/java/io/contexa/contexaidentity/security/zerotrust");

    private static final Pattern COMMENTS = Pattern.compile("/\\*.*?\\*/|//[^\\n]*", Pattern.DOTALL);

    private static final Pattern A_NAME_READ_DIRECTLY = Pattern.compile(
            "\\b(?:authentication|auth|requester|principal|\\w+Authentication|getAuthentication\\(\\)|getPrincipal\\(\\)|current"
                    + "|kept|narrowed)\\s*\\.\\s*getName\\(\\)|\\.getRemoteUser\\(\\)|\\.getUserPrincipal\\(\\)");

    /** The places there are, and why each reads the name itself. */
    private static final Map<String, Integer> KNOWN = Map.ofEntries(
            // the identity itself is made here, from the sign-in of the application or of its container
            Map.entry("ContexaIdentity", 2),
            Map.entry("ServletRequestView", 2),
            Map.entry("SpringSecuritySubjects", 1),
            Map.entry("SecurityContextAuthenticationStampResolver", 2),
            // whose token or agent the sign-in is: the name in the token, which no mapper changes
            Map.entry("AgentSessionKey", 1),
            Map.entry("OAuth2AuthenticationSupport", 1),
            Map.entry("AgentAccountDelegationStampResolver", 1),
            Map.entry("TokenDelegationStampResolver", 1),
            Map.entry("ConfirmedAgentAuthentication", 3),
            Map.entry("RequestInfoExtractor", 1),
            // Contexa's own accounts: its main chain and its console sign them in under their names
            Map.entry("AIOAuth2SecurityContextRepository", 1),
            Map.entry("AISessionSecurityContextRepository", 3),
            Map.entry("AbstractAsyncSecurityContextProvider", 3),
            Map.entry("SessionAccountRefresher", 2),
            Map.entry("RedisMfaRepository", 2),
            Map.entry("MainChainSignInListener", 1),
            Map.entry("CustomDynamicAuthorizationManager", 1),
            Map.entry("SandboxStepUpService", 1),
            Map.entry("AuditLogger", 1),
            // the text of a log line, or the name kept when ContexaIdentity names nobody
            Map.entry("ZeroTrustEventPublisher", 1),
            Map.entry("AuthorizationDenialRecorder", 1),
            Map.entry("UnanalysedRequestRecorder", 1),
            Map.entry("AbstractZeroTrustSecurityService", 1),
            Map.entry("AuthorizationManagerMethodInterceptor", 2),
            Map.entry("SignInDecision", 1),
            Map.entry("PasskeyRegistrationGate", 1),
            Map.entry("AgentConfirmationController", 1),
            // what the application compares with its own data: the owner of an object, the account a request shows
            Map.entry("CustomMethodSecurityExpressionRoot", 1),
            Map.entry("SandboxUserPathGuard", 1),
            // the name the application's Spring Security holds, for the decision of a policy and the count of failed sign-ins
            Map.entry("AbstractAISecurityExpressionRoot", 1),
            Map.entry("DelegatorAuthority", 1),
            Map.entry("SandboxSignInFailureListener", 1),
            // no user's name
            Map.entry("PgVectorSearchSettings", 1));

    @Test
    void noOtherPlaceReadsTheNameItself() throws IOException {
        Path root = Path.of("..").toAbsolutePath().normalize();
        Map<String, Integer> found = new TreeMap<>();
        for (String sources : WHERE_THE_APPLICATIONS_USERS_ARE_HANDLED) {
            try (Stream<Path> files = Files.walk(root.resolve(sources))) {
                for (Path file : files.filter(path -> path.toString().endsWith(".java")).toList()) {
                    String code = COMMENTS.matcher(Files.readString(file, StandardCharsets.UTF_8)).replaceAll("");
                    int reads = (int) A_NAME_READ_DIRECTLY.matcher(code).results().count();
                    if (reads > 0) {
                        found.merge(file.getFileName().toString().replace(".java", ""), reads, Integer::sum);
                    }
                }
            }
        }

        assertThat(found).as("read the user through ContexaIdentity.userId, or say above why this place cannot")
                .containsExactlyInAnyOrderEntriesOf(KNOWN);
    }
}
