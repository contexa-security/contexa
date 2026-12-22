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
package io.contexa.contexaiam.security.xacml.pap.controller;

import io.contexa.contexaiam.common.ConsoleFault;
import io.contexa.contexaiam.common.ErrorBody;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.beans.factory.annotation.Qualifier;

@Slf4j
@RestController
@RequestMapping("/contexa/admin/api/policies")
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
public class PolicyApiController {

    private final BusinessPolicyService businessPolicyService;
    private final ModelMapper modelMapper;


    public PolicyApiController(BusinessPolicyService businessPolicyService, @Qualifier("contexaModelMapper") ModelMapper modelMapper) {
        this.businessPolicyService = businessPolicyService;
        this.modelMapper = modelMapper;
    }

    @PostMapping("/build-from-business-rule")
    public ResponseEntity<?> buildPolicyFromBusinessRule(@RequestBody BusinessPolicyDto dto) {
        try {
                        
            Policy createdPolicy = businessPolicyService.createPolicyFromBusinessRule(dto);

            PolicyDto responseDto = modelMapper.map(createdPolicy, PolicyDto.class);

            return ResponseEntity.ok(responseDto);

        } catch (Exception e) {
            ConsoleFault.report(e, log, "create a policy from a business rule");
            
            return ResponseEntity.badRequest().body(new ErrorBody(ConsoleFault.textOf(e)));
        }
    }

}
