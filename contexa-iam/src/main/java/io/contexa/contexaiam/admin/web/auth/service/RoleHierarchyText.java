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

import io.contexa.contexacommon.security.authority.RoleAuthority;

import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * The text a role hierarchy is kept in: one relation of {@code A > B} to a line, each role by its name. A line ends with a
 * line break or with a backslash and an {@code n}, as the hierarchy a new database starts with is written.
 */
public final class RoleHierarchyText {

    private static final String WRITTEN_BREAK = "\\n";

    /** A written break, or what stands between two breaks or {@code >} signs: the name of a role and its blanks. */
    private static final Pattern NAME = Pattern.compile("\\\\n|((?:(?!\\\\n)[^>\\r\\n])+)");

    private RoleHierarchyText() {
    }

    /** The names of the roles of the hierarchy, as they are written in it. */
    public static List<String> names(String hierarchy) {
        return hierarchy == null ? List.of() : NAME.matcher(hierarchy).results()
                .map(match -> match.group(1))
                .filter(Objects::nonNull)
                .map(String::trim)
                .filter(name -> !name.isEmpty())
                .toList();
    }

    /** The hierarchy with the new name wherever the whole name of a role is one to rename; the rest stays as written. */
    public static String renamed(String hierarchy, Predicate<String> toRename, String newName) {
        return hierarchy == null ? null : NAME.matcher(hierarchy).replaceAll(match -> {
            String name = match.group(1) == null ? "" : match.group(1).trim();
            return Matcher.quoteReplacement(name.isEmpty() || !toRename.test(name)
                    ? match.group() : match.group().replace(name, newName));
        });
    }

    /**
     * The hierarchy as Spring Security compares it: with the authority each role gives its holders
     * ({@link RoleAuthority#authorityOf}) in the place of its name, and blanks around every {@code >}, without which a
     * relation is not read.
     */
    public static String asAuthorities(String hierarchy) {
        if (hierarchy == null) {
            return "";
        }
        return hierarchy.replace(WRITTEN_BREAK, "\n").lines()
                .map(line -> Arrays.stream(line.split(">"))
                        .map(String::trim)
                        .filter(name -> !name.isEmpty())
                        .map(RoleAuthority::authorityOf)
                        .collect(Collectors.joining(" > ")))
                .filter(line -> !line.isEmpty())
                .collect(Collectors.joining("\n"));
    }
}
