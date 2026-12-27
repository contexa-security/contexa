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
package io.contexa.contexacommon.annotation;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares a resource as protected by the Contexa zero-trust framework.
 * <p>
 * At application startup {@code ProtectableResourceContextScanner} reads the
 * annotated methods of the application's beans, so that a request to one of them
 * carries what the annotation declares into the decision. The console lists them
 * in {@code ctxa_managed_resource} when an administrator refreshes the resources.
 * A method of a controller is left out of that list: the console lists a controller
 * by its URL. Enterprise deployments may add a registry, inspection, certificate and
 * promotion gates on top of this.
 * <p>
 * A call on a thread that holds neither a user nor a request, such as a
 * scheduled job or an asynchronous method whose executor does not carry the
 * security context, has no one to decide for: it runs and the run is recorded.
 * A call that carries its user is decided on any thread, and a request with no
 * user is refused.
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface Protectable {

    /**
     * Field or getter property name on the target object used for row-level
     * ownership verification.
     * <p>
     * When blank, no ownership check is performed. When set,
     * {@code CustomMethodSecurityExpressionRoot.checkOwnership()} compares the
     * value of the named field on the target against the authenticated user
     * name (administrators bypass this check).
     * <p>
     * Owner: domain developer.
     */
    String ownerField() default "";

    /**
     * Whether prompt quality verification must be enforced for this resource.
     * <p>
     * {@code true} (default): at invocation time the runtime policy checks
     * whether the resource has the required prompt quality state.
     * <p>
     * {@code false}: the verification gate is skipped. Reserved for exceptional
     * cases such as authentication primitives or health checks.
     */
    boolean verificationRequired() default true;

    /**
     * Whether the LLM decision must be executed synchronously.
     * <p>
     * {@code true}: at invocation time
     * {@code SynchronousProtectableDecisionService.analyze()} runs the full
     * pipeline before the call returns, guaranteeing decision finality in the
     * response. When no model decides it, a person's call is refused with HTTP 503
     * and nothing is kept on the user.
     * <p>
     * {@code false} (default): the event is published and the decision runs
     * asynchronously, favoring response latency. A person's call whose session,
     * address or browser changed since the user's last decision still waits for
     * its decision.
     * <p>
     * Owner: architect and performance team, jointly. Recommended only for
     * resources whose response can be delivered within the 3-second SLA.
     */
    boolean sync() default false;

    /**
     * The business category of the protected resource (for example {@code REPORT} or {@code PROJECT_DOCUMENTS}).
     * The role scope and the delegated scope are compared in this vocabulary. Blank declares nothing; a value made
     * only of sensitivity words is not a category.
     */
    String category() default "";

    /**
     * The sensitivity of the protected resource ({@code PUBLIC}, {@code INTERNAL}, {@code CONFIDENTIAL},
     * {@code RESTRICTED}, ...). A value the host sets on the request takes precedence. Blank declares nothing.
     */
    String sensitivity() default "";

    /**
     * The action families the method performs ({@code READ}, {@code EXPORT}, ...). With exactly one, it is the
     * request's declared action family unless the host declares another on the request. Empty declares nothing.
     */
    String[] actions() default {};

    /**
     * Whether the resource is sensitive or not, stated by the host on the resource itself. The engine uses it where
     * requests come in numbers: the resources one ALLOW may answer, whether a request may pass before the first
     * verdict is in, and whether a request is checked against the restrictions in force again right before it runs.
     * It does not depend on whether the method reads or writes.
     * <p>
     * {@link ResourceImportance#SENSITIVE}: the host cannot lower it for a request. {@link
     * ResourceImportance#NON_SENSITIVE}: a sensitivity the host states for a request can raise it. {@link
     * ResourceImportance#UNSPECIFIED} (default) declares nothing, and the words of {@link #sensitivity()} or of the
     * request are read as before.
     */
    ResourceImportance importance() default ResourceImportance.UNSPECIFIED;

    /** Whether the method is privileged. Only {@code true} declares it; {@code false} leaves it unstated. */
    boolean privileged() default false;

    /** Whether the method exports sensitive data. Only {@code true} declares it; {@code false} leaves it unstated. */
    boolean exportSensitive() default false;
}
