package io.contexa.contexaiam.resource.util;

import io.contexa.contexacommon.entity.ManagedResource;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.lang.Nullable;

import java.lang.reflect.Method;
import java.util.Locale;

/**
 * What the code itself calls a resource: the summary and description the developer wrote on the method with OpenAPI's
 * {@code @Operation}, else the method's name read as words. The annotation is looked up by its name, so an application without
 * OpenAPI needs nothing.
 */
public final class ResourceNamesInCode {

    /** The lengths of the columns the texts are stored in. */
    private static final int NAME_MAX = 255;
    private static final int DESCRIPTION_MAX = 1024;
    private static final String OPERATION = "io.swagger.v3.oas.annotations.Operation";

    private ResourceNamesInCode() {
    }

    /** The developer's summary of the method, else its name as words ({@code getMonthlySettlements}: Get monthly settlements). */
    public static String nameOf(Method method) {
        String summary = operationText(method, "summary");
        return cut(summary != null ? summary : wordsOf(method.getName()), NAME_MAX);
    }

    /** The name of a resource known by its identifier alone: a method's name as words, or the address. */
    public static String nameOf(ManagedResource resource) {
        String identifier = String.valueOf(resource.getResourceIdentifier());
        int parameters = identifier.indexOf('(');
        boolean method = resource.getResourceType() == ManagedResource.ResourceType.METHOD && parameters > 0;
        return cut(method ? wordsOf(identifier.substring(identifier.lastIndexOf('.', parameters) + 1, parameters)) : identifier,
                NAME_MAX);
    }

    /** The developer's description of the method, or null. */
    @Nullable
    public static String descriptionOf(Method method) {
        String description = operationText(method, "description");
        return description != null ? cut(description, DESCRIPTION_MAX) : null;
    }

    /** A Java name as words, the first with a capital: {@code exportPDFReport} is Export PDF report. */
    public static String wordsOf(String javaName) {
        StringBuilder words = new StringBuilder();
        for (String word : javaName.split("[_$]+|(?<=[\\p{Ll}\\d])(?=\\p{Lu})|(?<=\\p{Lu})(?=\\p{Lu}\\p{Ll})")) {
            if (word.isEmpty()) {
                continue;
            }
            boolean acronym = word.length() > 1 && word.equals(word.toUpperCase(Locale.ROOT));
            words.append(words.isEmpty() ? "" : " ").append(acronym ? word : word.toLowerCase(Locale.ROOT));
        }
        return words.isEmpty() ? javaName : words.substring(0, 1).toUpperCase(Locale.ROOT) + words.substring(1);
    }

    @Nullable
    private static String operationText(Method method, String attribute) {
        MergedAnnotation<?> operation = MergedAnnotations.from(method, SearchStrategy.TYPE_HIERARCHY).get(OPERATION);
        String text = operation.isPresent() ? operation.getValue(attribute, String.class).orElse("").trim() : "";
        return text.isEmpty() ? null : text;
    }

    private static String cut(String text, int length) {
        return text.length() <= length ? text : text.substring(0, length);
    }
}
