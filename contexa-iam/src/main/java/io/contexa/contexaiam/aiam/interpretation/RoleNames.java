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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.RoleEntry;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Finds the role a word of the request means, by the names and descriptions the installation gives its roles and by
 * nothing else: no team name is known here. A word that fits no role, or more than one, is not guessed.
 */
final class RoleNames {

    /** What a word names. */
    enum Kind { ROLE, SEVERAL, EVERYONE, EVERYONE_OR_ROLE, OTHERS, NOT_SIGNED_IN, UNKNOWN }

    record Match(Kind kind, List<RoleEntry> roles) {
    }

    private static final Pattern EVERYONE = Pattern.compile("아무도|아무나|누구나|누구든|누구든지|누구도|모두|다|전부|모든사용자|모든사람|모든직원|전직원|전체직원"
            + "|사용자|사람|로그인|로그인한|로그인한사람|로그인한사용자|로그인사용자"
            + "|(?:로그인한)?(?:사람|사용자|직원)(?:은|는|이라면|이면|라면)?(?:누구나|누구든지?|모두|전부|전원)"
            + "|everyone|everybody|anyone|anybody|nobody|no ?one|all|all ?users|all ?people|users?|people|any ?user"
            + "|(?:all|any)? ?(?:signed|logged)[- ]?in(?: ?users?| ?people)?|authenticated ?users?");
    private static final Pattern OTHERS = Pattern.compile("나머지|나머지사람|나머지는?모두|그외|그외의?사람|그밖|그밖의?사람|다른사람|다른사용자|다른직원|이외"
            + "|others|everyone ?else|anyone ?else|the ?rest|rest|other ?people|other ?users");
    static final Pattern NOT_SIGNED_IN = Pattern.compile("로그인\\s*(?:하지\\s*않|안\\s*한|안한|없이|전)|비로그인|비회원|익명"
            + "|\\banonymous\\b|not\\s+(?:signed|logged)[- ]?in|without\\s+(?:signing|logging)\\s+in|\\bguests?\\b|\\bsigned[- ]?out\\b",
            Pattern.CASE_INSENSITIVE);
    /** Nouns that only say that people are meant: "the members of the finance team" is the finance team. */
    private static final Pattern PEOPLE = Pattern.compile("(?<=\\S)\\s*(?:직원|팀원|사람|사람들|구성원|사용자|소속|들)$"
            + "|(?<=\\S)\\s+(?:members?|users?|staff|people|employees|role)$");
    private static final Pattern LEADING = Pattern.compile("^(?:only |the |all |any |every |anyone in |everyone in |people in |people of "
            + "|members of |users in |users of |staff of |오직 |모든 |로그인한 |signed[- ]in )+");
    /** Where the short name of a role ends in its description: "Finance team - accounting", "재무팀 역할 - 회계". */
    private static final Pattern HEAD_END = Pattern.compile("\\s+[-–—]\\s+|[:(,.\\n]");
    private static final Pattern ROLE_WORD = Pattern.compile("(?<=\\S)\\s*(?:역할|role)$");

    private final List<RoleEntry> roles;
    private final Map<String, Set<RoleEntry>> byName = new LinkedHashMap<>();
    private final Map<String, Set<RoleEntry>> byEnding = new LinkedHashMap<>();

    RoleNames(List<RoleEntry> roles) {
        this.roles = roles;
        for (RoleEntry role : roles) {
            String plain = role.name().toLowerCase(Locale.ROOT).replaceFirst("^role_", "").replace('_', ' ');
            add(byName, plain, role);
            add(byName, role.name().toLowerCase(Locale.ROOT), role);
            for (String text : role.texts()) {
                String head = HEAD_END.split(text.strip().toLowerCase(Locale.ROOT))[0].strip();
                head = LEADING.matcher(ROLE_WORD.matcher(head).replaceFirst("")).replaceFirst("");
                add(byName, head, role);
                int of = head.indexOf(" of ");
                if (of > 0) {
                    add(byEnding, head.substring(0, of), role);
                }
                String[] words = head.split("\\s+");
                for (int from = 1; from < words.length; from++) {
                    add(byEnding, String.join(" ", Arrays.copyOfRange(words, from, words.length)), role);
                }
            }
        }
    }

    private static void add(Map<String, Set<RoleEntry>> names, String name, RoleEntry role) {
        String key = key(name);
        if (key.length() > 1) {
            names.computeIfAbsent(key, any -> new LinkedHashSet<>()).add(role);
        }
    }

    /** The name without spaces, with English plurals as the singular. */
    private static String key(String name) {
        StringBuilder key = new StringBuilder();
        for (String word : name.strip().split("[\\s_]+")) {
            key.append(word.length() > 3 && word.matches("[a-z]+[a-rt-z]s") ? word.substring(0, word.length() - 1) : word);
        }
        return key.toString();
    }

    List<RoleEntry> all() {
        return roles;
    }

    /** What the word names, read with and without its particles. */
    Match match(String word) {
        String asked = word.strip().toLowerCase(Locale.ROOT).replaceAll("^[\"'“”‘’]+|[\"'“”‘’,.]+$", "");
        if (NOT_SIGNED_IN.matcher(asked).find()) {
            return new Match(Kind.NOT_SIGNED_IN, List.of());
        }
        for (String stem : RequirementText.stems(asked)) {
            Match match = exact(stem);
            if (match.kind() != Kind.UNKNOWN) {
                return match;
            }
        }
        String without = PEOPLE.matcher(RequirementText.stem(asked)).replaceFirst("").strip();
        if (!without.isEmpty() && !without.equals(asked)) {
            for (String stem : RequirementText.stems(without)) {
                Match match = named(stem);
                if (match.kind() != Kind.UNKNOWN) {
                    return match;
                }
            }
        }
        return new Match(Kind.UNKNOWN, List.of());
    }

    private Match exact(String word) {
        String spaceless = word.replaceAll("\\s+", "");
        if (OTHERS.matcher(spaceless).matches() || OTHERS.matcher(word).matches()) {
            return new Match(Kind.OTHERS, List.of());
        }
        if (EVERYONE.matcher(spaceless).matches() || EVERYONE.matcher(word).matches()) {
            Set<RoleEntry> alsoRole = byName.get(key(word));
            return alsoRole == null ? new Match(Kind.EVERYONE, List.of())
                    : new Match(Kind.EVERYONE_OR_ROLE, List.copyOf(alsoRole));
        }
        return named(word);
    }

    private Match named(String word) {
        String key = key(LEADING.matcher(word).replaceFirst(""));
        Set<RoleEntry> found = byName.getOrDefault(key, byEnding.get(key));
        if (found == null) {
            return new Match(Kind.UNKNOWN, List.of());
        }
        return new Match(found.size() == 1 ? Kind.ROLE : Kind.SEVERAL, List.copyOf(found));
    }

    /** The parts of words that name several people at once: "the finance team and the administrators". */
    static List<String> parts(String words) {
        List<String> parts = new ArrayList<>();
        for (String part : words.split("\\s*[,/&·]\\s*|(?<=[가-힣])(?:과|와|이랑|하고)\\s+|\\s+(?:및|또는|혹은|and|or)\\s+")) {
            if (!part.isBlank()) {
                parts.add(part.strip());
            }
        }
        return parts;
    }

    /** Whether the word alone names one role or more, so that a request that has it speaks of a role. */
    boolean mentions(String word) {
        Kind kind = match(word).kind();
        return kind == Kind.ROLE || kind == Kind.SEVERAL;
    }
}
