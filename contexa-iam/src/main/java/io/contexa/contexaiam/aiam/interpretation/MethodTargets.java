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

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexaiam.aiam.interpretation.TargetFacts.Amount;
import io.contexa.contexaiam.aiam.interpretation.TargetFacts.Owner;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.DomainPermissionEvaluator;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.BeanUtils;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.security.core.parameters.DefaultSecurityParameterNameDiscoverer;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

import java.beans.PropertyDescriptor;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * What a policy can check of a call of a method: read from the class the resource names, never from the words of a
 * request. A method that cannot be read has nothing to check, so that no condition is written on a guess.
 */
@Slf4j
public final class MethodTargets {

    private static final Pattern IDENTIFIER = Pattern.compile("(?<type>[\\w.$]+)\\.(?<name>[\\w$]+)\\((?<arguments>[^)]*)\\)");
    private static final Pattern MONEY = Pattern.compile("amount|price|total|sum|money|cost|fee|balance|payment|krw|usd|won", Pattern.CASE_INSENSITIVE);
    /** Numbers that count or name something. */
    private static final Pattern NO_AMOUNT = Pattern.compile("(?:^id|Id|ID|[Cc]ount|[Qq]ty|[Qq]uantity|[Pp]age|[Ss]ize|[Oo]ffset|[Ll]imit|[Vv]ersion|[Ii]ndex|[Ss]eq|[Nn]umber|No)$");
    private static final Pattern CARRIER = Pattern.compile("(?:Dto|DTO|Entity|Request|Command|Form|Vo|VO)$");
    private static final Pattern SERVICE = Pattern.compile("(?:Service|Facade|Manager|Component|UseCase)?(?:Impl)?$");

    private final ClassLoader classLoader;
    private final List<DomainPermissionEvaluator> evaluators;
    private final ParameterNameDiscoverer parameterNames = new DefaultSecurityParameterNameDiscoverer();

    public MethodTargets(ClassLoader classLoader, List<DomainPermissionEvaluator> evaluators) {
        this.classLoader = classLoader;
        this.evaluators = List.copyOf(evaluators);
    }

    TargetFacts of(PolicyInterpretation.Target target) {
        Method method = target.method() ? method(target.identifier()) : null;
        String[] names = method != null ? parameterNames.getParameterNames(method) : null;
        if (names == null) {
            return new TargetFacts(target, Set.of(), List.of(), List.of());
        }
        return new TargetFacts(target, new LinkedHashSet<>(Arrays.asList(names)), amounts(method, names), owners(method, names));
    }

    /** The method an identifier names, as the resource scan writes it; null when the application has none. */
    private Method method(String identifier) {
        Matcher parts = IDENTIFIER.matcher(identifier);
        if (!parts.matches()) {
            return null;
        }
        try {
            // Loads the class without running any of its code.
            Class<?> type = ClassUtils.forName(parts.group("type"), classLoader);
            List<Method> methods = Arrays.stream(type.getDeclaredMethods())
                    .filter(method -> !method.isSynthetic() && method.getName().equals(parts.group("name")))
                    .filter(method -> Arrays.stream(method.getParameterTypes()).map(Class::getSimpleName)
                            .collect(Collectors.joining(",")).equals(parts.group("arguments")))
                    .toList();
            return methods.size() == 1 ? methods.get(0) : null;
        } catch (ClassNotFoundException | LinkageError | IllegalArgumentException e) {
            log.debug("The class of the method resource cannot be read: {}", e.toString());
            return null;
        }
    }

    private static List<Amount> amounts(Method method, String[] names) {
        List<Amount> amounts = new ArrayList<>();
        for (int index = 0; index < names.length; index++) {
            Class<?> type = method.getParameterTypes()[index];
            String parameter = "#" + names[index];
            if (number(type)) {
                if (!NO_AMOUNT.matcher(names[index]).find()) {
                    amounts.add(new Amount(parameter, MONEY.matcher(names[index]).find()));
                }
            } else if (type.isRecord()) {
                for (RecordComponent component : type.getRecordComponents()) {
                    if (money(component.getName(), component.getType())) {
                        amounts.add(new Amount(parameter + "." + component.getName() + "()", true));
                    }
                }
            } else if (!BeanUtils.isSimpleProperty(type) && !type.isInterface()) {
                for (PropertyDescriptor property : BeanUtils.getPropertyDescriptors(type)) {
                    if (property.getReadMethod() != null && money(property.getName(), property.getPropertyType())) {
                        amounts.add(new Amount(parameter + "." + property.getName(), true));
                    }
                }
            }
        }
        return amounts;
    }

    private static boolean money(String name, Class<?> type) {
        return number(type) && MONEY.matcher(name).find() && !NO_AMOUNT.matcher(name).find();
    }

    private static boolean number(Class<?> type) {
        return type != null && Number.class.isAssignableFrom(ClassUtils.resolvePrimitiveIfNecessary(type));
    }

    /** The checks of the owner the enforcement point makes for the method, each of a record it is called with. */
    private List<Owner> owners(Method method, String[] names) {
        // The enforcement point reads the annotation of the method itself, not the one of its class.
        Protectable protectable = method.getAnnotation(Protectable.class);
        if (protectable == null || protectable.ownerField().isBlank()) {
            return List.of();
        }
        List<Owner> owners = new ArrayList<>();
        for (int index = 0; index < names.length; index++) {
            Class<?> type = method.getParameterTypes()[index];
            String parameter = "#" + names[index];
            // A missing record passes the check of its owner, so one has to be there.
            String present = parameter + " != null and ";
            if (hasOwner(type, protectable.ownerField())) {
                String domain = domain(List.of(CARRIER.matcher(type.getSimpleName()).replaceFirst("")));
                if (domain != null) {
                    owners.add(new Owner(names[index], present + "hasPermission(" + parameter + ", "
                            + SpelLiteral.quote(domain + "_" + action(method)) + ")"));
                }
            } else if (BeanUtils.isSimpleValueType(type)) {
                String domain = domainOfIdentifier(method, names[index], protectable.ownerField());
                if (domain != null) {
                    owners.add(new Owner(names[index], present + "hasPermission(" + parameter + ", " + SpelLiteral.quote(domain)
                            + ", " + SpelLiteral.quote(action(method)) + ")"));
                }
            }
        }
        return owners;
    }

    /** The kind of record an identifier names: "orderId", or "id" in a service or with a result of that kind. */
    private String domainOfIdentifier(Method method, String name, String ownerField) {
        if (name.equals(ownerField)) {
            // It names the owner and not a record.
            return null;
        }
        if (name.length() > 2 && name.endsWith("Id")) {
            return domain(List.of(name.substring(0, name.length() - 2)));
        }
        return "id".equals(name) ? domain(List.of(CARRIER.matcher(method.getReturnType().getSimpleName()).replaceFirst(""),
                SERVICE.matcher(method.getDeclaringClass().getSimpleName()).replaceFirst(""))) : null;
    }

    /** The first of the names the application has an evaluator for, as "ORDER" or "PURCHASE_ORDER". */
    private String domain(List<String> names) {
        for (String name : names) {
            for (String domain : List.of(name.toUpperCase(Locale.ROOT), name.replaceAll("(?<=[a-z0-9])(?=[A-Z])", "_").toUpperCase(Locale.ROOT))) {
                if (!domain.isEmpty() && evaluators.stream()
                        .anyMatch(evaluator -> evaluator.supportsTargetType(domain) && evaluator.supportsPermission(domain + "_READ"))) {
                    return domain;
                }
            }
        }
        return null;
    }

    private static boolean hasOwner(Class<?> type, String ownerField) {
        return !BeanUtils.isSimpleProperty(type) && (ReflectionUtils.findField(type, ownerField) != null
                || ClassUtils.hasMethod(type, "get" + ownerField.substring(0, 1).toUpperCase(Locale.ROOT) + ownerField.substring(1)));
    }

    /** The verb the name of the method begins with: the permission of the method has it in its name too. */
    private static String action(Method method) {
        return method.getName().replaceAll("(?<=[a-z0-9])[A-Z].*$", "").toUpperCase(Locale.ROOT);
    }
}
