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
package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.contexaiam.admin.web.auth.service.BlockedUserService;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import org.assertj.core.api.SoftAssertions;

import java.util.List;
import java.util.UUID;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * What happens to a user between signing in and signing out, the same ten situations for every kind of sign-in: one the
 * session keeps, one a token carries, one the application's resolver reads, one the application's filter names.
 */
abstract class LegacySignInCourse {

    private final String way = way();

    abstract LegacySignInApplication application();

    abstract String way();

    /** The user signs in with this browser; who was signed in to it before is replaced. */
    abstract Browser signIn(Browser browser, String user) throws Exception;

    /** The same user, moved to the audit department: another authority and, where the application gives one, department. */
    abstract Browser promoted(Browser browser, String user) throws Exception;

    abstract Browser signOut(Browser browser) throws Exception;

    abstract String authorityAfterThePromotion();

    /** The department the application gives of a user who moved, or "-" when it gives none. */
    abstract String departmentAfterThePromotion();

    /** What the application answers a visitor who asks for one of its pages. */
    abstract int statusOfAVisitor();

    private Browser signedIn(String user) throws Exception {
        application().mode(EnforcementMode.ENFORCE);
        return signIn(application().browser(), user);
    }

    private String user(String situation) {
        return situation + "." + way;
    }

    private String path(String page) {
        return "/" + way + "/" + page + "/" + UUID.randomUUID();
    }

    private void decidedFor(String path, String user) throws Exception {
        assertThat(settled(() -> application().decidedFor(path), found -> !found.isEmpty())).as("decided on " + path)
                .containsExactly(user);
    }

    /** The first request after the sign-in is the protected one: nobody saw the user before. */
    void firstRequest() throws Exception {
        String user = user("first");
        Browser browser = signedIn(user);
        String path = path("sync");

        Answer answer = browser.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("userBefore")).isEqualTo(user);
        assertThat(answer.value("user")).isEqualTo(user);
        decidedFor(path, user);
        assertThat(settled(() -> application().copiesOf(user), found -> !found.isEmpty())).hasSize(1);
    }

    /** The application changes the id of the session: the same user, and what was decided of the user still holds. */
    void anotherSessionId() throws Exception {
        String user = user("rotated");
        Browser browser = signedIn(user);
        browser.get(path("sync"));
        String before = browser.cookie("JSESSIONID");

        assertThat(browser.get("/" + way + "/rotate").value("changed")).isEqualTo("true");

        assertThat(browser.cookie("JSESSIONID")).isNotNull().isNotEqualTo(before);
        String path = path("secured");
        Answer answer = browser.get(path);
        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("user")).isEqualTo(user);
        decidedFor(path, user);
        application().blocked(user);
        assertThat(browser.get(path("open")).status()).isEqualTo(403);
        application().released(user);
    }

    /** After the sign-out the request has no user: nothing of the user who was there is used for it. */
    void signedOut() throws Exception {
        String user = user("leaver");
        Browser browser = signedIn(user);
        assertThat(browser.get(path("sync")).status()).isEqualTo(200);

        Browser after = signOut(browser);

        application().blocked(user);
        String run = UUID.randomUUID().toString();
        Answer open = after.get("/" + way + "/open/" + run);
        Answer secured = after.get("/" + way + "/secured/" + run);
        application().released(user);
        SoftAssertions.assertSoftly(softly -> {
            softly.assertThat(open.value("user")).isNull();
            softly.assertThat(open.value("signInUser")).isNull();
            softly.assertThat(open.status()).as("the block of a user who left: " + open.body()).isEqualTo(statusOfAVisitor());
            softly.assertThat(secured.status()).as("a protected method without a user: " + secured.body()).isEqualTo(401);
        });
        assertThat(after.get("/" + way + "/ran/" + run).value("ran")).isNotEqualTo("yes");
    }

    /** Somebody else signs in with the same browser and session: every fact is the new user's. */
    void anotherUser() throws Exception {
        String first = user("morning");
        String second = user("evening");
        Browser browser = signedIn(first);
        assertThat(browser.get(path("sync")).value("user")).isEqualTo(first);

        Browser taken = signIn(browser, second);

        application().blocked(first);
        String path = path("sync");
        Answer answer = taken.get(path);
        assertThat(answer.status()).as("the block of the user before: " + answer.body()).isEqualTo(200);
        assertThat(answer.value("user")).isEqualTo(second);
        assertThat(answer.value("signInUser")).isEqualTo(second);
        decidedFor(path, second);
        application().released(first);
        application().blocked(second);
        assertThat(taken.get(path("open")).status()).isEqualTo(403);
        application().released(second);
        assertThat(application().copiesOf(first)).hasSize(1);
        assertThat(settled(() -> application().copiesOf(second), found -> !found.isEmpty())).hasSize(1);
    }

    /** The session ends while the request is worked on: the request is still its user's, and the page does not fail. */
    void sessionEndsMeanwhile() throws Exception {
        String user = user("expired");
        Browser browser = signedIn(user);
        String path = path("expire");

        Answer answer = browser.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("ran")).isEqualTo("yes");
        decidedFor(path, user);
    }

    /** The user is promoted to another department: the next request has the new authorities, and so has the copy. */
    void promoted() throws Exception {
        String user = user("promoted");
        Browser browser = signedIn(user);
        browser.get(path("sync"));
        settled(() -> application().copiesOf(user), found -> !found.isEmpty());

        Browser after = promoted(browser, user);

        Answer answer = after.get("/" + way + "/who");
        assertThat(answer.values("signInAuthorities")).contains(authorityAfterThePromotion());
        assertThat(answer.values("authorities")).contains(authorityAfterThePromotion());
        List<String> copies = settled(() -> application().copiesOf(user),
                found -> found.size() == 1 && found.get(0).contains(authorityAfterThePromotion()));
        assertThat(copies).hasSize(1);
        assertThat(copies.get(0)).contains(authorityAfterThePromotion()).contains("| " + departmentAfterThePromotion() + " |");
    }

    /** The answer is written on another thread of Spring MVC's; the protected method ran on the request's. */
    void answeredLater() throws Exception {
        String user = user("later");
        Browser browser = signedIn(user);
        String path = path("later");

        Answer answer = browser.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("ran")).isEqualTo("yes");
        assertThat(answer.value("user")).isEqualTo(user);
        decidedFor(path, user);
        application().blocked(user);
        assertThat(browser.get(path("later")).status()).isEqualTo(403);
        application().released(user);
    }

    /** A forward and an include stay the user's request; a failure of the application's stays its own answer. */
    void forwardedIncludedAndFailed() throws Exception {
        for (String page : List.of("forward", "include")) {
            String user = user(page);
            Browser browser = signedIn(user);
            String run = UUID.randomUUID().toString();
            Answer answer = browser.get("/" + way + "/" + page + "/" + run);
            assertThat(answer.status()).as(page + ": " + answer.body()).isEqualTo(200);
            assertThat(answer.value("user")).as(page).isEqualTo(user);
            assertThat(answer.value("ran")).as(page).isEqualTo("yes");
            assertThat(settled(() -> application().rows("select user_id from ctxa_ai_security_decision_observation"
                    + " where request_path like ?", "/" + way + "/%/" + run), found -> !found.isEmpty())).as(page)
                    .containsExactly(user);
        }
        String user = user("failing");
        Browser browser = signedIn(user);
        String path = path("fails");
        Answer failed = browser.get(path);
        assertThat(failed.status()).as(failed.body()).isEqualTo(500);
        decidedFor(path, user);
        assertThat(browser.get("/" + way + "/who").value("user")).isEqualTo(user);
    }

    /** The model decides BLOCK on a request that is answered already: the next request meets it, and only this user's. */
    void nextRequestAfterABlock() throws Exception {
        String user = user("stopped");
        Browser browser = signedIn(user);
        Browser bystander = signIn(application().browser(), user("bystander"));
        decideBlock(browser, user);

        assertThat(browser.get(path("open")).status()).isEqualTo(403);
        assertThat(browser.get(path("secured")).status()).isEqualTo(403);
        assertThat(signIn(application().browser(), user).get(path("open")).status())
                .as("the same user, signed in again in another browser").isEqualTo(403);
        assertThat(bystander.get(path("open")).status()).isEqualTo(200);
        application().released(user);
    }

    /** The administrator releases the user on the console's block list, and the next request goes on. */
    void requestAfterTheRelease() throws Exception {
        String user = user("released");
        Browser browser = signedIn(user);
        decideBlock(browser, user);
        assertThat(browser.get(path("open")).status()).isEqualTo(403);
        List<String> listed = settled(() -> application().rows("select id::text from ctxa_blocked_user where user_id = ?",
                user), found -> !found.isEmpty());
        assertThat(listed).as("the console's block list").hasSize(1);

        application().bean(BlockedUserService.class).resolveBlockById(Long.valueOf(listed.get(0)), "legacy-admin", "ALLOW",
                "checked by telephone");

        assertThat(settled(() -> application().actions().getCurrentAction(user),
                action -> action != ZeroTrustAction.BLOCK)).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(browser.get(path("open")).status()).isEqualTo(200);
        Answer secured = browser.get(path("sync"));
        assertThat(secured.status()).as(secured.body()).isEqualTo(200);
    }

    private void decideBlock(Browser browser, String user) throws Exception {
        LegacySignInPages.action = "BLOCK";
        try {
            String path = path("secured");
            Answer answer = browser.get(path);
            assertThat(answer.status()).as(answer.body()).isEqualTo(200);
            decidedFor(path, user);
            assertThat(settled(() -> application().actions().getCurrentAction(user),
                    action -> action == ZeroTrustAction.BLOCK)).isEqualTo(ZeroTrustAction.BLOCK);
        } finally {
            LegacySignInPages.action = "ALLOW";
        }
    }
}
