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

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.admin.web.i18n.SeedTexts;
import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.NetworkTemplate;
import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.RoleEntry;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import io.contexa.contexaiam.aiam.interpretation.PolicyTargetChoice.InvalidTargetException;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyTargetCheck;
import lombok.RequiredArgsConstructor;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Reads what the installation has for a policy request: its roles, its conditions and the resource that was chosen. */
@RequiredArgsConstructor
public class InterpretationSources {

    private static final int IDENTIFIER_MAX = 255;
    private static final Set<String> TYPES = Set.of("URL", "METHOD");
    private static final String BUSINESS_HOURS = "#isBusinessHours()";
    private static final Pattern NETWORK = Pattern.compile("hasIpAddress\\('([0-9a-fA-F:./]+)'\\)");
    /** The languages people may name a role in, whatever the language of the page is. */
    private static final List<Locale> LANGUAGES = List.of(Locale.KOREAN, Locale.ENGLISH);

    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final ManagedResourceRepository resourceRepository;
    private final ConditionTemplateRepository templateRepository;
    private final RoleHierarchy roleHierarchy;
    private final SeedTexts seedTexts;
    private final MessageSource messageSource;

    /** The active roles with the names people know them by, who inherits them, and the conditions a request can mean. */
    InterpretationCatalog catalog() {
        List<Role> roles = roleRepository.findAllWithPermissions().stream()
                .filter(role -> role.isEnabled() && !role.isExpression())
                .sorted(Comparator.comparing(Role::getId))
                .toList();
        List<ConditionTemplate> templates = templateRepository.findAll().stream()
                .filter(template -> template.getSpelTemplate() != null)
                .sorted(Comparator.comparing(ConditionTemplate::getId))
                .toList();
        Long businessHours = templates.stream().filter(template -> BUSINESS_HOURS.equals(template.getSpelTemplate().strip()))
                .map(ConditionTemplate::getId).findFirst().orElse(null);
        List<NetworkTemplate> networks = new ArrayList<>();
        for (ConditionTemplate template : templates) {
            Matcher network = NETWORK.matcher(template.getSpelTemplate().strip());
            if (network.matches()) {
                networks.add(new NetworkTemplate(template.getId(), shown(template.getName()), everyLanguage(template.getName()),
                        network.group(1), network.group()));
            }
        }
        return new InterpretationCatalog(roles.stream().map(role -> new RoleEntry(role.getId(), role.getRoleName(),
                shown(role.getRoleDesc()), everyLanguage(role.getRoleDesc()))).toList(), heirs(roles), businessHours, networks);
    }

    /** By role, the other roles that reach its authority through the role hierarchy. */
    private Map<Long, List<Long>> heirs(List<Role> roles) {
        Map<Long, List<Long>> heirs = new HashMap<>();
        for (Role heir : roles) {
            Set<String> reached = roleHierarchy.getReachableGrantedAuthorities(List.of(new RoleAuthority(heir))).stream()
                    .map(GrantedAuthority::getAuthority).collect(Collectors.toSet());
            for (Role role : roles) {
                if (!role.getId().equals(heir.getId()) && reached.contains(RoleAuthority.authorityOf(role.getRoleName()))) {
                    heirs.computeIfAbsent(role.getId(), id -> new ArrayList<>()).add(heir.getId());
                }
            }
        }
        return heirs;
    }

    /**
     * The resource that was chosen, as the database knows it.
     *
     * @throws InvalidTargetException when there is none, or when no policy can guard what was typed in
     */
    Target target(PolicyTargetChoice choice) {
        if (choice != null && choice.permissionId() != null) {
            Permission permission = permissionRepository.findWithManagedResourceById(choice.permissionId())
                    .filter(found -> found.getManagedResource() != null)
                    .orElseThrow(() -> new InvalidTargetException(text("target.missing")));
            return target(permission.getManagedResource(), permission);
        }
        if (choice != null && choice.resourceId() != null) {
            ManagedResource resource = resourceRepository.findById(choice.resourceId())
                    .orElseThrow(() -> new InvalidTargetException(text("target.missing")));
            return target(resource, resource.getPermission());
        }
        if (choice == null || choice.identifier() == null || choice.identifier().isBlank()) {
            throw new InvalidTargetException(text("target.none"));
        }
        String identifier = choice.identifier().strip();
        String type = choice.type() == null || choice.type().isBlank() ? "URL" : choice.type().strip().toUpperCase(Locale.ROOT);
        if (!TYPES.contains(type)) {
            throw new InvalidTargetException(text("target.none"));
        }
        String httpMethod = httpMethod(type, PolicyTargetCheck.httpMethod(choice.httpMethod()));
        if (identifier.length() > IDENTIFIER_MAX) {
            throw new InvalidTargetException(text("target.long", IDENTIFIER_MAX));
        }
        PolicyTargetCheck.refusal(messageSource, type, identifier, httpMethod).ifPresent(reason -> {
            throw new InvalidTargetException(reason);
        });
        return new Target(type, identifier, httpMethod, identifier, null, choice.order() != null ? choice.order() : 1);
    }

    /**
     * A permission an administrator made is asked for by a policy that names it, which the request does not say. Such a
     * resource is guarded by its address instead, so its permission is left out here.
     */
    private Target target(ManagedResource resource, Permission permission) {
        String type = resource.getResourceType().name();
        String name = resource.getFriendlyName() != null && !resource.getFriendlyName().isBlank()
                ? shown(resource.getFriendlyName()) : resource.getResourceIdentifier();
        return new Target(type, resource.getResourceIdentifier(),
                httpMethod(type, resource.getHttpMethod() != null ? resource.getHttpMethod().name() : null), name,
                permission != null && permission.isAutoCreated() ? permission.getId() : null, 0);
    }

    /** The one HTTP method of a URL; null for every method, and for a method of the application. */
    private static String httpMethod(String type, String httpMethod) {
        return "METHOD".equals(type) || "ANY".equals(httpMethod) || "ALL".equals(httpMethod) ? null : httpMethod;
    }

    /** A text of the installation in the language of the page. */
    String shown(String text) {
        return seedTexts != null ? seedTexts.translate(text, LocaleContextHolder.getLocale()) : text;
    }

    private List<String> everyLanguage(String text) {
        Stream<String> translated = seedTexts == null ? Stream.empty() : LANGUAGES.stream().map(language -> seedTexts.translate(text, language));
        return List.copyOf(Stream.concat(Stream.of(text), translated).filter(Objects::nonNull).filter(one -> !one.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new)));
    }

    /** A sentence of the policy requests in the language of the page. */
    String text(String code, Object... arguments) {
        return messageSource.getMessage("policy.interpret." + code, arguments, LocaleContextHolder.getLocale());
    }
}
