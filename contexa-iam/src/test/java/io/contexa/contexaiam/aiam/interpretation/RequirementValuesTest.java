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
package io.contexa.contexaiam.aiam.interpretation;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/** Hours and amounts as people write them. */
@DisplayName("Hours and amounts out of words")
class RequirementValuesTest {

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource(delimiter = '|', nullValues = "none", value = {
            "오전 9시부터 오후 6시까지만|09:00-18:00",
            "밤 10시부터 새벽 6시까지|22:00-06:00",
            "오후 1시 30분부터 3시까지|13:30-15:00",
            "오전 10시 반부터 12시까지|10:30-12:00",
            "22:00-06:00|22:00-06:00",
            "9:00~18:00|09:00-18:00",
            "9시부터 18시까지|09:00-18:00",
            "from 9 am to 6 pm|09:00-18:00",
            "between 9am and 5:30 pm|09:00-17:30",
            "정오부터 오후 2시까지|12:00-14:00",
            "밤 12시부터 새벽 4시까지|00:00-04:00",
            "오후 6시부터 자정까지|18:00-00:00",
            "저녁 7시부터 9시까지|19:00-21:00",
            "1시부터 3시까지|01:00-03:00 13:00-15:00",
            "오후 6시|none",
            "9시부터 25시까지|none",
            "오전 9시부터 오전 9시까지|none"})
    void hours(String words, String ranges) {
        TimeRanges.Reading reading = TimeRanges.read(words);

        assertThat(reading.ranges().stream().map(range -> range.from() + "-" + range.to()).collect(Collectors.joining(" ")))
                .isEqualTo(ranges == null ? "" : ranges);
        assertThat(reading.openEnd()).isEqualTo(ranges == null);
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource(delimiter = '|', nullValues = "none", value = {
            "100만 원이 넘는|> 1000000",
            "5천만 원 이상|>= 50000000",
            "50만원 이하|<= 500000",
            "300만 원까지만|<= 3000000",
            "만 원 미만|< 10000",
            "1억 5천만 원 이상|>= 150000000",
            "1.5억 원을 초과하는|> 150000000",
            "백만 원을 넘지 않는|<= 1000000",
            "3,000,000원 이상 5,000,000원 미만|>= 3000000 < 5000000",
            "over $5,000|> 5000",
            "at most 200 dollars|<= 200",
            "100만 원|none",
            "1억 5천 원 이상|none",
            "100만 원 200만 원 이상|none"})
    void amounts(String words, String bounds) {
        MoneyAmounts.Reading reading = MoneyAmounts.read(words);

        assertThat(reading.named()).isTrue();
        assertThat(reading.bounds().stream().map(bound -> bound.side().operator() + " " + bound.amount().toPlainString())
                .collect(Collectors.joining(" "))).isEqualTo(bounds == null ? "" : bounds);
    }
}
