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
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import io.contexa.contexaiam.aiam.interpretation.TargetFacts.Amount;
import io.contexa.contexaiam.aiam.interpretation.TargetFacts.Owner;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionSandbox;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.DomainPermissionEvaluator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import java.math.BigDecimal;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("What a policy can check of a method is read from its class")
class MethodTargetsTest {

    public static class Order {
        private String customer;
        private BigDecimal totalPrice;
        private int itemCount;

        public String getCustomer() {
            return customer;
        }

        public BigDecimal getTotalPrice() {
            return totalPrice;
        }

        public void setTotalPrice(BigDecimal totalPrice) {
            this.totalPrice = totalPrice;
        }

        public int getItemCount() {
            return itemCount;
        }
    }

    public record Refund(long amount, String reason) {
    }

    @SuppressWarnings("unused")
    public static class OrderService {

        @Protectable(ownerField = "customer")
        public Order getOrder(Order order) {
            return order;
        }

        @Protectable(ownerField = "customer")
        public Order findOrder(Long orderId) {
            return null;
        }

        @Protectable(ownerField = "customer")
        public Order cancel(Long id) {
            return null;
        }

        @Protectable(ownerField = "customer")
        public List<Order> findByCustomer(Long customer) {
            return List.of();
        }

        @Protectable
        public void refund(Refund refund) {
        }

        @Protectable
        public void pay(Long accountId, long amount, int pageSize, double rate) {
        }

        @Protectable
        public void twice(int first) {
        }

        public void twice(long first) {
        }
    }

    private final MethodTargets targets = new MethodTargets(getClass().getClassLoader(), List.of(evaluatorOf("ORDER")));

    static DomainPermissionEvaluator evaluatorOf(String domain) {
        DomainPermissionEvaluator evaluator = mock(DomainPermissionEvaluator.class);
        when(evaluator.supportsTargetType(any())).thenAnswer(call -> domain.equals(call.getArgument(0)));
        when(evaluator.supportsPermission(any())).thenAnswer(call -> call.getArgument(0, String.class).startsWith(domain + "_"));
        return evaluator;
    }

    static String identifier(String method, String arguments) {
        return OrderService.class.getName() + "." + method + "(" + arguments + ")";
    }

    private TargetFacts read(String method, String arguments) {
        return targets.of(new Target("METHOD", identifier(method, arguments), null, method, 1L, 0));
    }

    @Test
    @DisplayName("an amount is a number of the call, or one in what it is called with; identifiers and counts are none")
    void amounts() {
        assertThat(read("pay", "Long,long,int,double").amounts()).containsExactly(new Amount("#amount", true), new Amount("#rate", false));
        assertThat(read("getOrder", "Order").amounts()).containsExactly(new Amount("#order.totalPrice", true));
        assertThat(read("refund", "Refund").amounts()).containsExactly(new Amount("#refund.amount()", true));
    }

    @Test
    @DisplayName("the expressions of the amounts are read in the sandbox the policies are evaluated in")
    void amountsAreEvaluated() {
        Order order = new Order();
        order.setTotalPrice(new BigDecimal("1000001"));
        StandardEvaluationContext context = new StandardEvaluationContext();
        PolicyExpressionSandbox.apply(context);
        context.setVariable("order", order);
        context.setVariable("refund", new Refund(1_000_000L, "late"));

        assertThat(satisfied(read("getOrder", "Order").amounts().get(0).expression() + " > 1000000", context)).isTrue();
        assertThat(satisfied(read("refund", "Refund").amounts().get(0).expression() + " > 1000000", context)).isFalse();
    }

    private static boolean satisfied(String expression, StandardEvaluationContext context) {
        PolicyExpressionValidator.validate(expression);
        return Boolean.TRUE.equals(new SpelExpressionParser().parseExpression(expression).getValue(context, Boolean.class));
    }

    @ParameterizedTest(name = "{0}({1}): {2}")
    @CsvSource(delimiter = '|', value = {
            "getOrder|Order|#order != null and hasPermission(#order, 'ORDER_GET')",
            "findOrder|Long|#orderId != null and hasPermission(#orderId, 'ORDER', 'FIND')",
            "cancel|Long|#id != null and hasPermission(#id, 'ORDER', 'CANCEL')"})
    @DisplayName("the owner is asked of the record, by the check the enforcement point makes")
    void owners(String method, String arguments, String expression) {
        assertThat(read(method, arguments).owners()).extracting(Owner::expression).containsExactly(expression);
        PolicyExpressionValidator.validate(expression);
    }

    @Test
    @DisplayName("no owner is made up: the owner's own identifier, a method without ownerField and a record without an evaluator have none")
    void noOwner() {
        assertThat(read("findByCustomer", "Long").owners()).isEmpty();
        assertThat(read("refund", "Refund").owners()).isEmpty();
        TargetFacts others = new MethodTargets(getClass().getClassLoader(), List.of(evaluatorOf("USER")))
                .of(new Target("METHOD", identifier("getOrder", "Order"), null, "order", 1L, 0));
        assertThat(others.owners()).isEmpty();
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
            "com.example.Missing.find(Long)",
            "not an identifier",
            "java.util.List.size(int)"})
    @DisplayName("a method the application does not have has nothing to check")
    void unknownMethods(String identifier) {
        TargetFacts facts = targets.of(new Target("METHOD", identifier, null, "x", 1L, 0));

        assertThat(facts.parameters()).isEmpty();
        assertThat(facts.amounts()).isEmpty();
        assertThat(facts.owners()).isEmpty();
    }

    @Test
    @DisplayName("the methods of one name are told apart by their arguments, and a URL has none")
    void theRightMethod() {
        assertThat(read("twice", "int").parameters()).containsExactly("first");
        assertThat(read("twice", "String").parameters()).isEmpty();
        assertThat(targets.of(new Target("URL", "/app/items", "GET", "items", 1L, 0)).parameters()).isEmpty();
    }
}
