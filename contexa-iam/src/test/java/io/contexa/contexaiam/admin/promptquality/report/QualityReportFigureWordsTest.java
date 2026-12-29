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
package io.contexa.contexaiam.admin.promptquality.report;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/** The report names every figure the quality gate counts: a figure without its words would stop the whole report. */
class QualityReportFigureWordsTest {

    private static final Path GATE = Path.of("..", "contexa-core", "src", "main", "java", "io", "contexa", "contexacore",
            "std", "components", "prompt", "quality", "QualityGateEvaluator.java");
    private static final Pattern FIGURE = Pattern.compile("(?:figures\\.put\\((?:name \\+ )?|Map\\.of\\()\"\\.?(\\w+)\"");

    @Test
    @DisplayName("Every figure of the quality gate has its words in both languages")
    void everyFigureOfTheQualityGateHasItsWordsInBothLanguages() throws IOException {
        Set<String> figures = new TreeSet<>();
        Matcher found = FIGURE.matcher(Files.readString(GATE, StandardCharsets.UTF_8));
        while (found.find()) {
            figures.add(found.group(1));
        }

        assertThat(figures).hasSizeGreaterThan(35).contains("worseRates");
        for (String path : List.of("contexa/i18n/messages.properties", "contexa/i18n/messages_ko.properties")) {
            Properties words = new Properties();
            try (InputStream in = new ClassPathResource(path).getInputStream()) {
                words.load(new InputStreamReader(in, StandardCharsets.UTF_8));
            }
            assertThat(figures).as(path).allSatisfy(figure ->
                    assertThat(words.getProperty("pqa.report.figure." + figure)).as(figure).isNotBlank());
        }
    }
}
