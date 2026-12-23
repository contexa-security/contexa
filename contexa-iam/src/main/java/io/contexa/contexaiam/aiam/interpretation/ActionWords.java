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

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** What is done to a resource, out of the words of a request, a HTTP method and the name of a method. */
enum ActionWords {

    READ("조회|열람|읽|검색|내려받|다운로드|(?<![가-힣])보(?:게|도록|지|는|여|려)|(?<![가-힣])(?:볼|봐)|\\b(?:read|view|see|look|list|browse|search|download)\\w*",
            "get|find|list|read|search|load|fetch|view|select|count|query"),
    WRITE("등록|생성|만들|추가|작성|업로드|(?<![가-힣])올리|발주|신청|\\b(?:creat|add|register|submit|upload|writ)\\w*",
            "create|add|register|insert|write|submit|upload|save"),
    UPDATE("수정|변경|바꾸|바꿀|바꿔|고치|고칠|고쳐|편집|갱신|\\b(?:updat|chang|edit|modif)\\w*",
            "update|change|modify|edit|set|patch|rename"),
    DELETE("삭제|지우|지울|지워|제거|\\b(?:delet|remov|eras)\\w*",
            "delete|remove|erase|purge");

    private static final Map<String, ActionWords> OF_METHOD = new LinkedHashMap<>(Map.of("GET", READ, "HEAD", READ, "OPTIONS", READ,
            "POST", WRITE, "PUT", UPDATE, "PATCH", UPDATE, "DELETE", DELETE));

    private final Pattern words;
    private final List<String> beginnings;

    ActionWords(String words, String beginnings) {
        this.words = Pattern.compile(words, Pattern.CASE_INSENSITIVE);
        this.beginnings = List.of(beginnings.split("\\|"));
    }

    /** The action of a request with the HTTP method; null for a target of every method. */
    static ActionWords ofHttpMethod(String httpMethod) {
        return httpMethod == null ? null : OF_METHOD.get(httpMethod.toUpperCase(Locale.ROOT));
    }

    static Set<ActionWords> in(String request) {
        Set<ActionWords> found = EnumSet.noneOf(ActionWords.class);
        for (ActionWords action : values()) {
            if (action.words.matcher(request).find()) {
                found.add(action);
            }
        }
        return found;
    }

    /** The action a method name begins with; null when it says none. */
    static ActionWords ofMethodName(String identifier) {
        int arguments = identifier.indexOf('(');
        String name = arguments < 0 ? identifier : identifier.substring(0, arguments);
        name = name.substring(name.lastIndexOf('.') + 1);
        for (ActionWords action : values()) {
            for (String beginning : action.beginnings) {
                if (name.startsWith(beginning)
                        && (name.length() == beginning.length() || !Character.isLowerCase(name.charAt(beginning.length())))) {
                    return action;
                }
            }
        }
        return null;
    }
}
