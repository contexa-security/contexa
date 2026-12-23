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
package io.contexa.autoconfigure.core.infra;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(OutputCaptureExtension.class)
@DisplayName("What the start says about virtual threads on a JVM they can end")
class VirtualThreadsStartupNoticeTest {

    private static final String KEY = "spring.threads.virtual.enabled";

    @Test
    @DisplayName("A warning with the way out when the application turned them on itself")
    void warnsWhenTheApplicationTurnedThemOn(CapturedOutput output) {
        new VirtualThreadsStartupNotice(new MockEnvironment().withProperty(KEY, "true"), true).afterSingletonsInstantiated();

        assertThat(output).contains("WARN").contains(KEY + " is true").contains("JDK-8335362").contains("Java 24 or later");
    }

    @Test
    @DisplayName("One line that Contexa left them off when the application says nothing")
    void saysThatTheyStayOff(CapturedOutput output) {
        new VirtualThreadsStartupNotice(new MockEnvironment(), true).afterSingletonsInstantiated();

        assertThat(output).contains("INFO").contains("Virtual threads stay off").doesNotContain("WARN");
    }

    @Test
    @DisplayName("Nothing when the application turned them off, and nothing on any other JVM")
    void saysNothingOtherwise(CapturedOutput output) {
        new VirtualThreadsStartupNotice(new MockEnvironment().withProperty(KEY, "false"), true).afterSingletonsInstantiated();
        new VirtualThreadsStartupNotice(new MockEnvironment().withProperty(KEY, "true"), false).afterSingletonsInstantiated();
        new VirtualThreadsStartupNotice(new MockEnvironment(), false).afterSingletonsInstantiated();

        assertThat(output).doesNotContain("[Contexa]");
    }
}
