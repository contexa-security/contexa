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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;

import java.util.Locale;
import java.util.Optional;

/**
 * The check of a policy target before it is saved: a target the enforcement point cannot compile, or could never match,
 * is refused with what is wrong with it. Every way a policy is made goes through it, so that no policy is saved that
 * would only be found out when the policies are loaded.
 */
public final class PolicyTargetCheck {

    private PolicyTargetCheck() {
    }

    /** The HTTP method as a target keeps it: in capitals and without blanks around it, or null for none. */
    public static String httpMethod(String httpMethod) {
        return httpMethod == null || httpMethod.isBlank() ? null : httpMethod.trim().toUpperCase(Locale.ROOT);
    }

    /** Why the target cannot be saved, in the reader's language; empty when it can. */
    public static Optional<String> refusal(MessageSource messages, String targetType, String identifier,
                                           String httpMethod) {
        String address = identifier == null ? "" : identifier.trim();
        String method = httpMethod(httpMethod);
        return UrlPolicyTargetMatcher.findViolation(targetType, address, method)
                .map(violation -> messages.getMessage(violation.messageKey(),
                        new Object[]{violation == UrlPolicyTargetMatcher.Violation.UNKNOWN_METHOD ? method : address},
                        LocaleContextHolder.getLocale()));
    }

    /**
     * Refuses a target that cannot be saved.
     *
     * @throws IllegalArgumentException with the reason, which the console shows as a refusal
     */
    public static void require(MessageSource messages, String targetType, String identifier, String httpMethod) {
        refusal(messages, targetType, identifier, httpMethod).ifPresent(reason -> {
            throw new IllegalArgumentException(reason);
        });
    }
}
