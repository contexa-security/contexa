/*
 * Copyright 2026 The Contexa Project
 *
 * Licensed under the Apache License, Version 2.0.
 */
package io.contexa.contexaiam.security.xacml.pdp.evaluation.method;

import io.contexa.contexaiam.domain.entity.policy.Policy;

/**
 * Stable identity and ordering data for one executable method policy.
 *
 * @param grantsByRole whether it is the automatic policy of a role
 */
public record MethodPolicyMetadata(Long policyId, Policy.Effect effect, int priority, boolean grantsByRole) {

    public MethodPolicyMetadata(Long policyId, Policy.Effect effect, int priority) {
        this(policyId, effect, priority, false);
    }
}
