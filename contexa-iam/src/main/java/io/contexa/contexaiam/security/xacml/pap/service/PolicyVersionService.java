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
package io.contexa.contexaiam.security.xacml.pap.service;

import java.util.Objects;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion.ChangeType;
import io.contexa.contexaiam.repository.PolicyVersionRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * Manages policy version history, rollback, and diff comparison.
 */
@Slf4j
@RequiredArgsConstructor
public class PolicyVersionService {

    /** What the server writes into a snapshot itself: a difference in it is no change an administrator made. */
    private static final Set<String> NOT_COMPARED = Set.of("id", "createdAt", "updatedAt", "friendlyDescription",
            "changeReason", "aigenerated");
    /** Lists whose order means nothing: a policy keeps its targets, rules and conditions without one. */
    private static final Set<String> WITHOUT_ORDER = Set.of("targets", "rules", "conditions");
    private static final Set<String> ANY_METHOD = Set.of("", "ALL", "ANY");

    private final PolicyVersionRepository versionRepository;
    private final ObjectMapper objectMapper;
    private final ModelMapper modelMapper;

    /**
     * Create a version snapshot for the given policy.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public PolicyVersion createVersion(Policy policy, ChangeType changeType, String reason) {
        int nextVersion = versionRepository.findMaxVersionNumber(policy.getId()) + 1;

        String snapshot;
        try {
            PolicyDto dto = modelMapper.map(policy, PolicyDto.class);
            snapshot = objectMapper.writeValueAsString(dto);
        } catch (JacksonException e) {
            log.error("Failed to serialize policy snapshot for policy ID: {}", policy.getId(), e);
            snapshot = "{}";
        }

        String principal = extractCurrentUsername();

        PolicyVersion version = PolicyVersion.builder()
                .policyId(policy.getId())
                .versionNumber(nextVersion)
                .snapshotJson(snapshot)
                .changeType(changeType)
                .changedBy(principal)
                .changeReason(reason)
                .build();

        return versionRepository.save(version);
    }

    /**
     * Get version history for a policy, ordered by version number descending.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<PolicyVersion> getVersions(Long policyId) {
        return versionRepository.findByPolicyIdOrderByVersionNumberDesc(policyId);
    }

    /**
     * Get a specific version snapshot.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<PolicyVersion> getVersion(Long policyId, int versionNumber) {
        return versionRepository.findByPolicyIdAndVersionNumber(policyId, versionNumber);
    }

    /**
     * Deserialize a version snapshot back to PolicyDto.
     */
    public Optional<PolicyDto> deserializeSnapshot(PolicyVersion version) {
        try {
            PolicyDto dto = objectMapper.readValue(version.getSnapshotJson(), PolicyDto.class);
            return Optional.of(dto);
        } catch (JacksonException e) {
            log.error("Failed to deserialize policy snapshot for version: {}", version.getId(), e);
            return Optional.empty();
        }
    }

    /**
     * Compare two versions and return field-level differences.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    @SuppressWarnings("unchecked")
    public List<Map<String, String>> compareVersions(Long policyId, int v1, int v2) {
        PolicyVersion version1 = versionRepository.findByPolicyIdAndVersionNumber(policyId, v1)
                .orElseThrow(() -> new IllegalArgumentException("Version " + v1 + " not found"));
        PolicyVersion version2 = versionRepository.findByPolicyIdAndVersionNumber(policyId, v2)
                .orElseThrow(() -> new IllegalArgumentException("Version " + v2 + " not found"));

        try {
            Map<String, Object> map1 = objectMapper.readValue(version1.getSnapshotJson(), Map.class);
            Map<String, Object> map2 = objectMapper.readValue(version2.getSnapshotJson(), Map.class);

            List<Map<String, String>> changes = new ArrayList<>();
            Set<String> allKeys = new HashSet<>();
            allKeys.addAll(map1.keySet());
            allKeys.addAll(map2.keySet());

            allKeys.removeAll(NOT_COMPARED);

            for (String key : allKeys) {
                Object val1 = map1.get(key);
                Object val2 = map2.get(key);
                if (!Objects.equals(comparable(key, val1), comparable(key, val2))) {
                    changes.add(Map.of(
                            "field", key,
                            "before", val1 != null ? val1.toString() : "",
                            "after", val2 != null ? val2.toString() : ""));
                }
            }
            return changes;
        } catch (JacksonException e) {
            log.error("Failed to compare versions {} and {} for policy {}", v1, v2, policyId, e);
            return List.of();
        }
    }

    /**
     * A value of a snapshot as it is compared: the targets, the rules and the conditions in one order, whichever they
     * were written in, and a target that is not limited to a method always as ANY.
     */
    private static Object comparable(String key, Object value) {
        if (value instanceof Map<?, ?> fields) {
            Map<String, Object> comparable = new TreeMap<>();
            fields.forEach((name, field) -> {
                if (!NOT_COMPARED.contains(String.valueOf(name))) {
                    comparable.put(String.valueOf(name), comparable(String.valueOf(name), field));
                }
            });
            return comparable;
        }
        if (value instanceof List<?> values) {
            Stream<Object> comparable = values.stream().map(item -> comparable("", item));
            return WITHOUT_ORDER.contains(key)
                    ? comparable.sorted(Comparator.comparing(String::valueOf)).toList() : comparable.toList();
        }
        if ("httpMethod".equals(key)) {
            String method = value == null ? "" : value.toString().trim().toUpperCase(Locale.ROOT);
            return ANY_METHOD.contains(method) ? "ANY" : method;
        }
        return value;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public void deleteByPolicyId(Long policyId) {
        versionRepository.deleteByPolicyId(policyId);
    }

    private String extractCurrentUsername() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getName() != null) {
            return auth.getName();
        }
        return "SYSTEM";
    }
}
