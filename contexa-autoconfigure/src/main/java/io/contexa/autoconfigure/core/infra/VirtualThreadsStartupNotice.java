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

import io.contexa.contexacore.infra.ContexaVirtualThreads;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.env.Environment;

/**
 * Warns at startup when the application turned virtual threads on ({@code spring.threads.virtual.enabled=true}) on a JVM they
 * can end ({@link ContexaVirtualThreads#canEndThisJvm()}). Contexa never turns them on itself, so otherwise there is nothing
 * to say.
 */
@Slf4j
public class VirtualThreadsStartupNotice implements SmartInitializingSingleton {

    private static final String VIRTUAL_THREADS = "spring.threads.virtual.enabled";

    private final Environment environment;
    private final boolean virtualThreadsCanEndTheJvm;

    public VirtualThreadsStartupNotice(Environment environment) {
        this(environment, ContexaVirtualThreads.canEndThisJvm());
    }

    VirtualThreadsStartupNotice(Environment environment, boolean virtualThreadsCanEndTheJvm) {
        this.environment = environment;
        this.virtualThreadsCanEndTheJvm = virtualThreadsCanEndTheJvm;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (virtualThreadsCanEndTheJvm && environment.getProperty(VIRTUAL_THREADS, Boolean.class, false)) {
            log.warn("[Contexa] {} is true on Java {} for Windows: this JVM can end without a message (0xC0000005) when a "
                    + "virtual thread goes on after a wait (JDK-8335362). Remove the setting, or run on Java 24 or later, or on Linux",
                    VIRTUAL_THREADS, Runtime.version());
        }
    }
}
