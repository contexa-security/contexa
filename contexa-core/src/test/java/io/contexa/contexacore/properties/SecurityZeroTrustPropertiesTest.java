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
package io.contexa.contexacore.properties;

import io.contexa.contexacore.autonomous.context.decision.LearningPromotionPolicy;
import io.contexa.contexacore.autonomous.context.decision.MinimumActionRules;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityZeroTrustPropertiesTest {

    /** The decisions of a new context a person may ask for: six a minute by default, and the keys bind. */
    @Test
    @DisplayName("The new context limit is six a minute and binds its keys")
    void theNewContextLimitIsSixAMinuteAndBindsItsKeys() {
        SecurityZeroTrustProperties.NewContextLimit defaults = new SecurityZeroTrustProperties().getAnalysis()
                .getNewContextLimit();
        assertThat(defaults.getDecisions()).isEqualTo(6);
        assertThat(defaults.getWindow()).isEqualTo(Duration.ofMinutes(1));

        SecurityZeroTrustProperties bound = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.zerotrust.analysis.new-context-limit.decisions", "10",
                "contexa.security.zerotrust.analysis.new-context-limit.window", "2m")))
                .bind("contexa.security.zerotrust", SecurityZeroTrustProperties.class).get();

        assertThat(bound.getAnalysis().getNewContextLimit().getDecisions()).isEqualTo(10);
        assertThat(bound.getAnalysis().getNewContextLimit().getWindow()).isEqualTo(Duration.ofMinutes(2));
    }

    /** The minimum-action rules start observing with the dictionary's defaults and bind their keys. */
    @Test
    @DisplayName("The minimum action rules start observing with the dictionary defaults")
    void theMinimumActionRulesStartObservingWithTheDictionaryDefaults() {
        SecurityZeroTrustProperties defaults = new SecurityZeroTrustProperties();

        assertThat(defaults.getMinimumAction().getMode()).isEqualTo(SecurityZeroTrustProperties.MinimumActionMode.OBSERVE);
        assertThat(defaults.getMinimumAction().toRules()).isEqualTo(MinimumActionRules.Settings.DEFAULTS);

        SecurityZeroTrustProperties bound = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.zerotrust.minimum-action.mode", "ENFORCE",
                "contexa.security.zerotrust.minimum-action.identity.min-deviations", "3",
                "contexa.security.zerotrust.minimum-action.policy-satisfaction.enabled", "false")))
                .bind("contexa.security.zerotrust", SecurityZeroTrustProperties.class).get();

        assertThat(bound.getMinimumAction().getMode()).isEqualTo(SecurityZeroTrustProperties.MinimumActionMode.ENFORCE);
        assertThat(bound.getMinimumAction().toRules())
                .isEqualTo(new MinimumActionRules.Settings(true, 3, "SENSITIVE", true, false, "ESCALATE"));
    }

    /** The learning promotion is on by default with its default limits and binds its keys. */
    @Test
    @DisplayName("The learning promotion is on by default and binds its keys")
    void theLearningPromotionIsOnByDefaultAndBindsItsKeys() {
        assertThat(new SecurityZeroTrustProperties().getBaseline().getPromotion().toPolicy())
                .isEqualTo(LearningPromotionPolicy.Settings.DEFAULTS);

        SecurityZeroTrustProperties bound = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.zerotrust.baseline.promotion.enabled", "false",
                "contexa.security.zerotrust.baseline.promotion.min-resource-class", "CRITICAL",
                "contexa.security.zerotrust.baseline.promotion.origin-min-resource-class", "SENSITIVE",
                "contexa.security.zerotrust.baseline.promotion.min-observations", "3",
                "contexa.security.zerotrust.baseline.promotion.min-distinct-days", "4",
                "contexa.security.zerotrust.baseline.promotion.verified-promotes", "false")))
                .bind("contexa.security.zerotrust", SecurityZeroTrustProperties.class).get();

        assertThat(bound.getBaseline().getPromotion().toPolicy())
                .isEqualTo(new LearningPromotionPolicy.Settings(false, "CRITICAL", 3, 4, false, true, "SENSITIVE"));
    }

    /** The policy-satisfaction rule's floor binds from its key; a review (ESCALATE) by default. */
    @Test
    @DisplayName("The P3 floor binds from its key")
    void theP3FloorBindsFromItsKey() {
        SecurityZeroTrustProperties bound = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.zerotrust.minimum-action.policy-satisfaction.action", "CHALLENGE")))
                .bind("contexa.security.zerotrust", SecurityZeroTrustProperties.class).get();

        assertThat(new SecurityZeroTrustProperties().getMinimumAction().toRules().policySatisfactionAction())
                .isEqualTo("ESCALATE");
        assertThat(bound.getMinimumAction().toRules().policySatisfactionAction()).isEqualTo("CHALLENGE");
    }

    @Test
    @DisplayName("DISABLED and OBSERVE must not allow AI decision analysis")
    void disabledAndObserve_shouldNotAllowLlmAnalysis() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.DISABLED);
        assertThat(properties.allowsLlmAnalysis()).isFalse();
        assertThat(properties.isEnforcementEnabled()).isFalse();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.OBSERVE);
        assertThat(properties.allowsLlmAnalysis()).isFalse();
        assertThat(properties.isEnforcementEnabled()).isFalse();
    }

    @Test
    @DisplayName("a configured OBSERVE is read as DISABLED, and the other modes stay as they are")
    void observeIsReadAsDisabled() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.OBSERVE);
        assertThat(properties.getMode()).isEqualTo(SecurityZeroTrustProperties.EnforcementMode.DISABLED);

        for (SecurityZeroTrustProperties.EnforcementMode mode : List.of(
                SecurityZeroTrustProperties.EnforcementMode.DISABLED,
                SecurityZeroTrustProperties.EnforcementMode.SHADOW,
                SecurityZeroTrustProperties.EnforcementMode.ENFORCE)) {
            properties.setMode(mode);
            assertThat(properties.getMode()).isEqualTo(mode);
        }
    }

    @Test
    @DisplayName("SHADOW and ENFORCE allow AI decision analysis, but only ENFORCE applies actions")
    void shadowAndEnforce_shouldSeparateAnalysisFromActionApplication() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        assertThat(properties.allowsLlmAnalysis()).isTrue();
        assertThat(properties.isEnforcementEnabled()).isFalse();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        assertThat(properties.allowsLlmAnalysis()).isTrue();
        assertThat(properties.isEnforcementEnabled()).isTrue();
    }
}
