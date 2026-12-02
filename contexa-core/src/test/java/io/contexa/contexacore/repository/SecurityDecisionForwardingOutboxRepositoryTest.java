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
package io.contexa.contexacore.repository;

import io.contexa.contexacore.domain.entity.SecurityDecisionForwardingOutboxRecord;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@DataJpaTest(properties = {
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.sql.init.mode=never"
})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class SecurityDecisionForwardingOutboxRepositoryTest {

    @DynamicPropertySource
    static void postgresProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> requiredEnvironment("CONTEXA_TEST_DB_URL"));
        registry.add("spring.datasource.username", () -> requiredEnvironment("CONTEXA_TEST_DB_USERNAME"));
        registry.add("spring.datasource.password", () -> requiredEnvironment("CONTEXA_TEST_DB_PASSWORD"));
    }

    private static String requiredEnvironment(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) {
            throw new IllegalStateException(name + " is required for the PostgreSQL repository test.");
        }
        return value;
    }

    @Autowired
    private SecurityDecisionForwardingOutboxRepository repository;

    @Test
    void claimForDispatchAtomicallyMovesOnlyReadyRowsToDispatching() {
        SecurityDecisionForwardingOutboxRecord saved = repository.saveAndFlush(SecurityDecisionForwardingOutboxRecord.builder()
                .correlationId("corr-claim-001")
                .tenantExternalRef("tenant-acme")
                .payloadJson("{\"correlationId\":\"corr-claim-001\"}")
                .status(SecurityDecisionForwardingOutboxRecord.STATUS_PENDING)
                .attemptCount(0)
                .createdAt(LocalDateTime.now().minusSeconds(10))
                .updatedAt(LocalDateTime.now().minusSeconds(10))
                .build());

        List<Long> ids = repository.findDispatchableIds(
                List.of(SecurityDecisionForwardingOutboxRecord.STATUS_PENDING, SecurityDecisionForwardingOutboxRecord.STATUS_FAILED),
                LocalDateTime.now(),
                PageRequest.of(0, 10));
        assertThat(ids).contains(saved.getId());

        int claimed = repository.claimForDispatch(
                saved.getId(),
                List.of(SecurityDecisionForwardingOutboxRecord.STATUS_PENDING, SecurityDecisionForwardingOutboxRecord.STATUS_FAILED),
                SecurityDecisionForwardingOutboxRecord.STATUS_DISPATCHING,
                LocalDateTime.now());

        assertThat(claimed).isEqualTo(1);
        SecurityDecisionForwardingOutboxRecord claimedRecord = repository.findById(saved.getId()).orElseThrow();
        assertThat(claimedRecord.getStatus()).isEqualTo(SecurityDecisionForwardingOutboxRecord.STATUS_DISPATCHING);
        assertThat(claimedRecord.getAttemptCount()).isEqualTo(1);

        int duplicateClaim = repository.claimForDispatch(
                saved.getId(),
                List.of(SecurityDecisionForwardingOutboxRecord.STATUS_PENDING, SecurityDecisionForwardingOutboxRecord.STATUS_FAILED),
                SecurityDecisionForwardingOutboxRecord.STATUS_DISPATCHING,
                LocalDateTime.now());

        assertThat(duplicateClaim).isZero();
    }

    @EnableJpaRepositories(
            basePackageClasses = SecurityDecisionForwardingOutboxRepository.class,
            includeFilters = @ComponentScan.Filter(
                    type = FilterType.ASSIGNABLE_TYPE,
                    classes = SecurityDecisionForwardingOutboxRepository.class))
    @EntityScan(basePackageClasses = SecurityDecisionForwardingOutboxRecord.class)
    @SpringBootConfiguration
    static class RepositoryTestConfig {

        // The repository's @Modifying / @Transactional method targets the
        // "contexaTransactionManager" qualifier in production. @DataJpaTest's
        // auto-config registers the default transactionManager only when no
        // PlatformTransactionManager bean is present, so we publish ONE
        // JpaTransactionManager under BOTH names: "transactionManager" (used by
        // SimpleJpaRepository's CRUD methods) and "contexaTransactionManager"
        // (used by claimForDispatch's explicit qualifier).
        @Bean(name = {"transactionManager", "contexaTransactionManager"})
        PlatformTransactionManager contexaTransactionManager(EntityManagerFactory emf) {
            return new JpaTransactionManager(emf);
        }
    }
}
