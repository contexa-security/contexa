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
package io.contexa.contexaidentity.security.filter;

import io.contexa.contexacommon.properties.MfaUrls;
import org.springframework.beans.factory.ListableBeanFactory;

/**
 * The former address of the MFA SDK's endpoint, for the pages of an application that still name it; the present one is
 * {@link MfaUrls#CONFIG_ENDPOINT}. An application that has the former address itself keeps it.
 */
public class FormerMfaConfigAddressFilter extends FormerAddressFilter {

    /** The address before the endpoint moved under {@code /contexa}. */
    public static final String FORMER_ADDRESS = "/api/mfa/config";

    public FormerMfaConfigAddressFilter(ListableBeanFactory beanFactory) {
        super(beanFactory, FORMER_ADDRESS, MfaUrls.CONFIG_ENDPOINT, false);
    }
}
