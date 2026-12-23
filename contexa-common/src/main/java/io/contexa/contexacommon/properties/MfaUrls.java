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
package io.contexa.contexacommon.properties;

import lombok.Data;


@Data
public class MfaUrls {

    /** Where the MFA SDK's endpoint answers, whatever {@link #config} announces to the pages. */
    public static final String CONFIG_ENDPOINT = "/contexa/api/mfa/config";

    private String selectFactor = "/mfa/select-factor";

    private String success = "/mfa/success";

    private String failure = "/mfa/failure";

    private String cancel = "/mfa/cancel";

    private String status = "/mfa/status";

    private String requestOttCode = "/mfa/request-ott-code";

    private String config = CONFIG_ENDPOINT;
}
