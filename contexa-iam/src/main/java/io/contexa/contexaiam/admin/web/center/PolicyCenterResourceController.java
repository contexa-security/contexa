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
package io.contexa.contexaiam.admin.web.center;

import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceName;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterResourceNamingService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseBody;

import java.util.List;

/** The names the model suggests for the resources chosen in the policy center, and the ones the administrator keeps. */
@Controller
@RequestMapping("/contexa/admin/policy-center")
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
public class PolicyCenterResourceController {

    private final PolicyCenterResourceNamingService resourceNamingService;

    @PostMapping("/api/resources/name-suggestions")
    @ResponseBody
    public ResponseEntity<List<PolicyResourceName>> suggestResourceNames(@RequestBody List<Long> resourceIds) {
        return ResponseEntity.ok(resourceNamingService.suggest(resourceIds));
    }

    @PostMapping("/api/resources/names")
    @ResponseBody
    public ResponseEntity<List<PolicyResourceName>> saveResourceNames(@RequestBody List<PolicyResourceName> names) {
        return ResponseEntity.ok(resourceNamingService.apply(names));
    }
}
