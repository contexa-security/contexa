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
package io.contexa.contexaiam.security.xacml.prp;

import tools.jackson.core.type.TypeReference;
import io.contexa.contexacommon.cache.ContexaCacheService;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.repository.PolicyRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.function.Supplier;

/**
 * Policy Retrieval Point backed by {@link ContexaCacheService} and {@link PolicyRepository}.
 * <p>
 * Read-only database transactions are opened only inside cache-miss loaders so that L1/L2 cache hits on the request
 * hot path never acquire a Contexa JDBC connection or fail when the database is temporarily unreachable.
 */
@Slf4j
public class DatabasePolicyRetrievalPoint implements PolicyRetrievalPoint {

    private static final String CACHE_DOMAIN = "policies";
    private static final String URL_POLICIES_KEY = "policies:url:all";
    private static final String METHOD_POLICIES_PREFIX = "policies:method:";

    private static final TypeReference<List<Policy>> POLICY_LIST_TYPE = new TypeReference<>() {
    };

    private final PolicyRepository policyRepository;
    private final ContexaCacheService cacheService;
    @Nullable
    private final TransactionTemplate readOnlyTransactionTemplate;

    public DatabasePolicyRetrievalPoint(PolicyRepository policyRepository, ContexaCacheService cacheService) {
        this(policyRepository, cacheService, null);
    }

    public DatabasePolicyRetrievalPoint(PolicyRepository policyRepository,
                                        ContexaCacheService cacheService,
                                        @Nullable PlatformTransactionManager transactionManager) {
        this.policyRepository = policyRepository;
        this.cacheService = cacheService;
        if (transactionManager != null) {
            TransactionTemplate template = new TransactionTemplate(transactionManager);
            template.setReadOnly(true);
            this.readOnlyTransactionTemplate = template;
        } else {
            this.readOnlyTransactionTemplate = null;
        }
    }

    @Override
    public List<Policy> findUrlPolicies() {
        return cacheService.get(
                URL_POLICIES_KEY,
                () -> loadReadOnly(() -> policyRepository.findByTargetTypeWithDetails("URL")),
                POLICY_LIST_TYPE,
                CACHE_DOMAIN
        );
    }

    @Override
    public void clearUrlPoliciesCache() {
        cacheService.invalidate(URL_POLICIES_KEY);
    }

    @Override
    public List<Policy> findMethodPolicies(String methodIdentifier) {
        String cacheKey = METHOD_POLICIES_PREFIX + methodIdentifier;

        return cacheService.get(
                cacheKey,
                () -> loadReadOnly(() -> policyRepository.findByMethodIdentifier(methodIdentifier)),
                POLICY_LIST_TYPE,
                CACHE_DOMAIN
        );
    }

    @Override
    public void clearMethodPoliciesCache() {
        cacheService.invalidate(METHOD_POLICIES_PREFIX + "*");
    }

    private <T> T loadReadOnly(Supplier<T> loader) {
        if (readOnlyTransactionTemplate == null) {
            return loader.get();
        }
        return readOnlyTransactionTemplate.execute(status -> loader.get());
    }
}
