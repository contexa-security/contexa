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
package io.contexa.contexaiam.admin.web.auth.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RoleHierarchyTextTest {

    @Test
    @DisplayName("the hierarchy in force names the authority of each role, one relation to a line, blanks around every >")
    void asAuthorities() {
        assertThat(RoleHierarchyText.asAuthorities("ROLE_ADMIN > manager\\nmanager>Staff\r\n\n  Staff  >  ROLE_Guest > x "))
                .isEqualTo("ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_STAFF\nROLE_STAFF > ROLE_Guest > ROLE_X");
        assertThat(RoleHierarchyText.asAuthorities(null)).isEmpty();
        assertThat(RoleHierarchyText.asAuthorities(" \n ")).isEmpty();
    }

    @Test
    @DisplayName("a rename touches the whole names it is for and nothing else of the text")
    void renamed() {
        assertThat(RoleHierarchyText.renamed("OPS >A\\nMY_OPS > OPS\r\nB>  OPS", "OPS"::equals, "R$1\\"))
                .isEqualTo("R$1\\ >A\\nMY_OPS > R$1\\\r\nB>  R$1\\");
        assertThat(RoleHierarchyText.names("OPS >A\\nMY_OPS > OPS")).containsExactly("OPS", "A", "MY_OPS", "OPS");
        assertThat(RoleHierarchyText.renamed(null, "OPS"::equals, "X")).isNull();
        assertThat(RoleHierarchyText.names(null)).isEmpty();
    }
}
