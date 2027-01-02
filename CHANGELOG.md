# Changelog

All notable changes to the open-source CONTEXA core are documented in this file.

The format is based on Keep a Changelog and the project follows semantic versioning in principle.

## [Unreleased]

### Security

- **An application whose sign-in comes from its settings alone keeps it with `SANDBOX`.** With
  `spring.security.oauth2.resourceserver.*`, `spring.security.oauth2.client.*` or `spring.security.saml2.*` and no
  `SecurityFilterChain` of its own, Spring Boot builds the chain of the application. Contexa's isolation chain was put in
  place before Spring Boot read those settings, so the application's chain was not built and every request passed without a
  sign-in. The isolation chain is now decided once every bean definition is there, and stands only for an application
  without any security of its own. **Check:** a request without a sign-in is answered as without Contexa (`401`, or the
  redirect to the sign-in).

### Fixed

- **A chain or users of a library's auto-configuration no longer stop the start.** Auto-configurations are read in the order
  of their names. A company's shared starter whose class name sorts after `io.contexa` (`kr.`, `net.`, `org.`) was read
  after the isolation chain, and the start failed with `UnreachableFilterChainException`.

## [0.6.0] - 2027-01-02

### Added

- **A model of their own for the requests of agents.** `contexa.security.tiered.llm.layer1.agent-model` and
  `layer2.agent-model` name the model that judges the requests of an agent acting for a person; every other request stays
  on the layer's model. Who sends a request is the subject kind Contexa decides from the authentication and the
  delegation, so nothing a request states changes the model. Without the setting nothing changes. An agent model that
  cannot be used is told in one error line at the start, and the layer's model judges in its place. Sealed decisions drawn
  again and the quality measurements ask the same model the decision would be asked now.
  **Check:** a model server that serves both models under two names needs
  `contexa.llm.gate.servers.<name>.one-model-at-a-time: false`; otherwise a request for one waits until those for the
  other are answered.

### Changed

- **In `ENFORCE`, a `@Protectable` call of a signed-in user Contexa cannot name is refused.** An application whose principal
  is an object of its own, and that declares no `ContexaSubjectMapper`, has a signed-in user nobody can be decided for. Such a
  call ran without a decision (an asynchronous method) or ended in `500` (`sync = true`). It is now answered with `403`. In
  `SHADOW` it runs, and the console counts it under "Signed-in user Contexa cannot identify". The error log names the
  request and the bean to declare.
  **Check:** an application with a principal of its own has to declare a `ContexaSubjectMapper`, a `ContexaSubjectResolver`
  or the request attribute `ctxa.subject` before `ENFORCE`. A thread that is given the authentication alone, without a
  request, can use the mapper only.
- **Where the resolver is asked first, the facts of the sign-in are those of the user it names.** With
  `contexa.bridge.identity-sources=resolver, spring-security` behind a technical account, the decision was made for the
  real user, but the sign-in, the authorities and the user copy were those of the technical account.
  **Check:** pass the real user's authorities in `authorities` of the `ContexaSubject`. Without them the decision is made
  without authorities.
- **While a `ContexaSubjectMapper` fails, the user is unknown.** The request was decided for the name Spring Security holds,
  which may not be the id the mapper gives, so a stored block did not reach the user and a second user copy was made. Unless
  another source names the user, a `@Protectable` call is now refused in `ENFORCE`, and runs and is recorded in `SHADOW`.
  Other requests go on, and a stored decision applies to them again when the mapper answers.
  **Check:** a mapper that throws for a user it does not know has to return `Optional.empty()` instead.
- **A user id and a tenant of 255 characters can be decided for.** The contract allows 255, and the decision records took
  160: the decision on a longer one was made and not enforced. Contexa widens the columns when it starts. A Spring Security
  name of more than 255 characters names nobody, as an id of a mapper or a resolver does.
  **Check:** with `contexa.iam.seed.enabled=false`, run `META-INF/contexa/db/schema.sql` before the update.
- **A user a certificate or a header signs in on every request is not written on every request.** The user copy is written at
  the first sign-in and when something of the user changes, and the time of the last sign-in at most once in
  `contexa.bridge.sync.min-refresh-interval-seconds` (60 by default).

### Fixed

- **A long address or a long header no longer keeps a decision from being enforced.** The record of a decision whose path had
  more than 2,048 characters, or whose `X-Contexa-Test-Run-Id` header had more than 160, was not stored, and a block that is
  not recorded is not enforced. Such a value is now cut to its column.
- **A `SecurityContextHolderStrategy` the application declares as a bean only is used.** Spring Security kept the user there
  and Contexa found nobody signed in. The bean is now the strategy of the `SecurityContextHolder` too.
- **The `sessionKey` the application gives is used beside a technical account too.** Where its Spring Security holds a
  technical account or a principal only the application knows, and its resolver or the request attribute names the user,
  the `sessionKey` of that `ContexaSubject` was left out: two logins of one user from one network and browser were one
  context, and the second used the decision of the first. Each login is now decided for itself.
  **Check:** such an application's users are decided anew once after the update.
- **An application whose `ContexaSubjectMapper` names the user is no longer told to declare one.** For a principal of the
  application's own, the error log said once for each class that Contexa does not know who the user is, although the mapper
  had named the user and the request was decided for that user. The line is now written only where nobody names the user.
- **What is kept under the name of the sign-in is found for a user the mapper gives another id.** The model was told of no
  failed sign-ins, a policy with `#ai.isAllowed()` found no decision, and an agent's request made as its delegator was
  refused because the delegator was not known.
- **An application without Spring Boot's auto-configuration is told why it cannot start.** The start ended on a missing bean
  that named neither Contexa nor what to do.
- **A user the resolver or the request attribute names stays known at the decision** when Spring Security holds a principal
  only the application knows. The filters knew the user and the `@Protectable` call did not, so nothing was decided.
- **A thread that is given the user without the request decides for the user the mapper names.** With `@Async` and a
  delegated security context, the call was decided for the name in Spring Security, and a block of the mapper's user did not
  reach it.
- **A request of the administration console is its administrator's whatever the order of the sources.** With the resolver
  first, it was taken for the application's user in the same browser.
- **One value Contexa cannot read leaves only itself out.** An authority without a text, a value that fails while it is read
  or an object without a text of its own took the facts of the sign-in and the user copy with it, or was stored as
  `com.example.Department@1f2e3d`. An attribute list with one value, as SAML gives the mail address, is that value and no
  longer `[user@example.com]`; a copy that holds the old form is corrected at the user's next sign-in.
- **Users Contexa cannot name do not share a decision.** They read the decisions stored for a user named `unknown`.
- **Two `BridgeUserEmailProvider` beans are reported when the application starts.** Neither was used, and nothing said so.

## [0.5.0] - 2026-12-31

### Changed

- **A change of the AI decision mode has to say why.** Moving between `DISABLED`, `SHADOW` and `ENFORCE` in the console
  asks for confirmation, shows what the `SHADOW` trial found and needs a reason, which the audit record and the mode
  history keep. The adoption screen can move between `SHADOW` and `ENFORCE` itself.
  **Check:** a script that posts the form of the system settings with another mode has to send `modeChangeReason`; without
  it nothing of the form is saved.
- **The console counts the decisions of the mode in effect.** The overview, the impact and the trust screen no longer add
  `SHADOW` and `ENFORCE` decisions together; the other mode's are told apart. A decision made again after the model failed
  is counted as a decision, an evaluation made twice counts once, and the tokens and the model time are those of every call
  made for a decision.
  **Check:** the figures can differ from those the same period showed before the update.
- **A `SHADOW` trial is judged on what it saw.** It counts from the last change of the prompt version or the model and ends
  where `ENFORCE` took over. The requests a remembered `SHADOW` block would have stopped are counted too.
  `contexa.security.zerotrust.console.adoption.min-review-sample` is 35 by default (it was 30), the smallest sample that can
  reach a 95% lower bound of 90%.
- **The console says each thing once.** Cards that showed the same are joined on the trust, adoption, operations, quality
  status and advanced version screens, the user bridge status is a tab of the Zero Trust console, and one set of terms is
  used in English and Korean. No function was taken away and no address changed.
- **A confirmed breach takes back what it taught.** Confirming that an allowed request was a breach removes what the allowed
  requests of its sign-in session added to the baseline, the past records and the work profile, and ends the allowance in
  force, so the user's next request is decided anew.
- **Two columns are added to Contexa's database:** `ctxa_ai_security_decision_observation.learning_reversed_at` and
  `ctxa_prompt_governance_registry.earlier_artifact_hashes`. Both may be empty, and Contexa adds them when it starts.
  **Check:** with `contexa.iam.seed.enabled=false`, run `META-INF/contexa/db/schema.sql` before the update.
- **A reason the model's own input contradicts is no longer used as the reason.** Beside its decision a model writes a
  sentence, and that sentence can be wrong while the decision and the facts it cites are right: "the approval covers the
  export" beside an approval that has ended. No judgment reads it, but administrators do, in the console and in the audit
  record. The sentence is now held against the lines of the prompt. When they contradict it, the reason names the facts the
  model cited and what was wrong instead. The detail of a decision in the console still shows the model's own words, apart
  and as the model's. The action, the risk score and the number of model calls do not change.
  **Check:** a search or an alert that reads the text of a reason can meet this new text.
- **The platform image can run on the Contexa model.** It now carries the OpenAI client that the server of the model speaks
  to, and the `contexa-app` service of `docker-compose.yml` is set up for the model and for `bge-m3` in Ollama. An image
  that is set up for Ollama alone starts as before.
  **Check:** if you run that service on a general model, keep the `environment` values it had before.
- **A `sync = true` method no longer asks for a step-up when no model decided the request.** When the model did not answer
  in time, there was no room to analyze or the analysis failed, a person was answered `401` and sent to MFA, and passing it
  ended nothing: the next call was decided anew and asked again. The request is now refused with
  `503 ZERO_TRUST_PENDING_ANALYSIS` and `Retry-After: 10`, and nothing is kept on the user, so the application's other
  functions stay open. A restriction already in force still answers, and an action the application chose for a failed
  analysis, such as `BLOCK`, still applies. Asynchronous methods and agents are answered as before.
  **Check:** a client that expects `401` there has to expect `503`.
- **A `BLOCK` that rests on a fact against the request is no longer asked again.** The product prompt leaves such a
  `BLOCK` to the model, for example when no approval covers the work, a difference from the usual is unexplained or a
  threat matches, yet the answer was sent back as one that broke the output contract. The answer is now kept at once, with
  one model call less, and the decision still waits in the review queue. A `BLOCK` with no such fact is asked again as
  before, and so is every `BLOCK` with a prompt version that includes the decision rules.

### Added

- **Meters of the decisions.** With Micrometer in the application Contexa publishes `contexa.zero.trust.decisions`,
  `contexa.zero.trust.analysis.failures`, `contexa.zero.trust.analysis.line`, `contexa.zero.trust.analysis.line.limit` and
  `contexa.zero.trust.analysis.left.out`.
- **The console tells when nothing decides.** The overview and the dashboard warn when the model stopped deciding or a store
  let protected calls through without a decision, and when an allowed request was confirmed a breach.
- **A user `SHADOW` would have blocked can be observed again.** A reviewed `SHADOW` block no longer hides its user from the
  rest of the trial.
- **The path of the request** is in the decision list, and in its CSV as the last column `request_path`.
- **Work that meets the company's rule and that the model stopped is now marked.** When the approval, ticket or exception
  a rule asks for holds, nothing speaks against the request and the model still answered `CHALLENGE` or `BLOCK`, the
  decision says so on its detail screen and waits in the review queue. The action itself is not changed.
  **Check:** the review queue can hold more decisions than before, since a `CHALLENGE` of such work was not listed.
- **A company rule can take a ticket in place of the approval it asks for.** The new exception `TICKET` holds when a ticket
  covers the request, and `requiredTicketKind` limits it to one kind, for example `CHANGE`. Until now a rule asked for
  either an approval or a ticket, so work under "an approval or a change ticket" was stated as breaking the rule although
  its ticket was valid. Rules without the exception are checked as before.

### Fixed

- **A save of the system settings that names no mode keeps the stored mode.** It stored `SHADOW` instead, which ends the
  enforcement of a system in `ENFORCE`. The form of the console always names the mode; a script that posts it may not.
- **A decision is traced to the text it was made with.** When a release changed the content of a prompt version, decisions
  sealed under the earlier content were shown as not matching the version. The registry now keeps the earlier hashes.
- **A question asked again that timed out counts as an asking that failed,** no longer as a request without a decision.
- **The review sample of the days a server was down is filled,** up to seven days back.
- **A labelled case refuses what contradicts itself:** right actions that do not fit its class or kind, an evaluation that
  disagrees with them, and a second case of the same sealed decision. Deleting a case is audited.
- **The emergency rollback offers only prompt versions that have decided,** and says why it cannot run.
- **The quality report for a person to read names its codes in words** in English and Korean. Its JSON keeps the codes.
- **The sign-in page tells a blocked sign-in in its own language.** The Korean page showed the server's English sentence and
  "Contact: Administrator", and "Authenticating..." stayed under the button after the answer. The page now takes the words
  from `mfa.login.error.blocked`, `mfa.login.contact` and `mfa.login.contact.default` (English and Korean) and ends the
  progress line. Who is blocked, and the answer of the server, are as before.

## [0.4.0] - 2026-12-27

### Fixed

- **A server on Windows with Java 21, 22 or 23 no longer ends in the middle of its work.** These Java versions, the latest
  update of Java 21 included, can end the process without a log line or an error file (exit code `0xC0000005`) when a
  virtual thread goes on after a wait (JDK-8335362, fixed in Java 24), and 0.3.0 turned virtual threads on: repeated sign-ins
  ended the server. Contexa no longer turns them on (see Changed), and an application that turns them on itself there gets a
  warning at startup. **Check:** with 0.3.0 set `spring.threads.virtual.enabled=false` on such a server.
- A sign-in that still waits for its second factor no longer passes a security filter chain of the application. Before,
  such a chain read the pending sign-in from the session like a finished one, so behind a chain that asks only for an
  authenticated user, such as one narrowed with `securityMatcher`, the password alone reached its pages. The pending
  session is now held behind the application's chains as Contexa's own chains hold it: an API request is answered
  `401 MFA_REQUIRED` and a page request is sent to the factor selection, public pages of the application included.
  A console sign-in that waits for its second factor holds nothing back in the application, and signing out still
  works while a factor is waited for.
- A passkey of another account no longer completes a passkey step. Before, when a sign-in or a `CHALLENGE` asked for a
  passkey and the passkey of a different account was presented, the request was answered with an error, but the session
  had already been signed in as that account. The passkey is now refused with `401` before anything is kept, and the
  attempt counts as a failed factor.
- A passkey sign-in is kept where the other factors of its flow keep theirs. Before, under the `SESSION` state the
  passkey filter used a session repository of its own, so a passkey sign-in to the administration console also signed
  the administrator in to the application.
- The policy screens and the generated description of a policy say how its conditions combine. Before, the manual policy
  form said that rules are combined with OR and the conditions of a rule with AND, while enforcement combines the
  conditions of all rules together: with OR for a URL target and with AND for a method target. A policy written after
  the old text could admit more than its author meant. Enforcement is unchanged; check URL policies that hold more than
  one condition. A stored description keeps its text until the policy is saved again.
- A policy built from visual components asks for its subjects and its permissions in one condition, so that a URL policy
  requires both and not either.
- The sample accounts and the administrator from `contexa.iam.seed.admin.password` record when their password was set,
  so the password expiry applies to them. Accounts an earlier start created have no such time and do not expire until
  their password is changed.
- A store failure that reaches Contexa while the application is closing no longer starts a new watcher for the store.
  Before, the watcher outlived the closed application in the same JVM (a restart by developer tools or a redeployment)
  and reported the store as down once a minute. Shutting down the process was not affected.
- An agent's request is no longer let on when what bounds it cannot be read. Before, when an agent's delegation or its
  narrowed scope could not be read (a failing store), the confirmation gate logged the failure and let the request on
  without that check, so a request under a revoked or expired delegation, or a write of an agent narrowed to reading,
  could pass for as long as the store failed. Enforced, the request is now answered `429 ZERO_TRUST_ANALYSIS_BUSY`
  with `Retry-After: 5`, the answer an agent gets when a decision cannot be made, and it does not count toward the
  agent's denial alarm. In the report-only mode the request goes on as before.
- **An agent that signs in with its own account is known as the agent in every tenant's request.** Before, an approved
  agent registered in a tenant was looked up without a tenant when it signed in with its account and a session: it was
  asked for the people's second factor, and its requests were judged as a person's, without the agent's checks (the
  decision before the answer, the confirmation of its accountable person). An agent registered without a tenant was read
  as a person when it recorded or revoked a delegation in a tenant's request. The account is now looked up as every other
  reader of a registration does: the one of the request's tenant, else the one made without a tenant. The registration of
  another tenant is never read, and an agent a tenant stopped stays stopped there. **Check:** a `CHALLENGE` of such an
  account now asks its accountable person to confirm, where it asked for a factor before.
- **What the application's `ContexaSubjectMapper` states about a signed-in user is used.** Before, only the user id, the
  tenant and the organization it named reached a decision. The mail address was dropped, so a verification code had
  nowhere to go, and a user under a principal object of the application's own got no copy at all. The sign-in method, the
  verified second factor and the time of the sign-in were told to the decision as unknown. A delegation it stated was
  dropped, so an agent's request was judged as the person's. What the mapper states now comes first, and what it leaves
  out is read from the token or the login object as before. An agent a signed token names still comes before the one the
  mapper states, and the authorities stay those Spring Security gave. An application without a mapper is not affected.
  **Check:** a request for which the mapper states a delegation is now held to what an agent's request is held to (the
  registration, the delegation and the confirmation of the person), and the copy of a user whose sign-in name differs
  from the id the mapper names is kept under that id.
- A notice about an agent is mailed to a user the application signs in. Before, the mail channel looked the recipient
  up by account name only, so a person known to Contexa as the bridge's copy of the application's user got the notice
  on the console and no mail. The channel now finds that user's copy by its decision key and mails the address it
  names. Copies that name different addresses are not mailed, and an account of the recipient's name is used as before.
- The reuse of a rotated refresh token ends the sign-in it came from (RFC 9700 section 4.14.2), which
  `contexa.auth.oauth2.refresh-token-reuse-detection-enabled` promises and has on by default. Before, the old token was
  refused, but the tokens issued after it went on working: at the token endpoint unless
  `contexa.auth.oauth2.token-exchange-enabled` was on, and at `/api/refresh` and with token cookies always. So whoever
  had stolen a refresh token and renewed it first kept the access. Now the current refresh token and access token are
  revoked together and the user signs in again. A client that sends an old refresh token once more, by a retry or from
  two places at once, is signed out as well: keep the refresh token of the last answer and renew once at a time. Token
  cookies keep their three seconds in which tabs that renew together share one answer. The setting now also turns the
  detection off; before, `false` was not read.
- A policy whose URL target cannot be read no longer keeps the application from starting. Before, a policy saved with an
  address without a leading slash, or with a pattern that does not parse, stopped the policies from loading, and the
  next start of the application failed. Such an address, and an HTTP method no request has, is now refused when the
  policy is saved, in every form and API that makes a policy, and one that is stored already denies its own URL targets
  and is named in the log while the others go on deciding.
- The impact analysis, the simulator and the access matrix decide as enforcement does. Before, each worked the outcome out in
  its own way: the matrix showed a role as allowed whose condition excludes it, and joined the methods of an address in
  one row; the impact analysis left out what happens to a URL without a policy, so an `ALLOW` policy that takes access
  from everyone who does not meet it was shown as harmless; and an edited policy was counted beside itself. What a
  decision had to assume about the request or the AI assessment is told with it. Their results can differ from those of
  an earlier version; enforcement is unchanged.
- The detail page of a policy keeps the HTTP method of its targets. Before, a method missing from the choices, such as
  `PATCH`, was saved as another one, and a change of the target removed its method.
- Choosing another resource in the policy center clears what was typed for the one before, and going back in the browser
  shows the screen of the address. Before, a policy could be made for the resource looked at earlier.
- A change of groups or roles in the access center reaches the open sessions, as one on the user and group screens does.
  Before, a role that was taken back there stayed in force until the next sign-in.
- Renaming a role or a permission takes the automatic policies along. Before, a renamed role kept a second automatic
  policy under its former name, and the automatic policies that name a renamed permission went on asking for the former
  name, so its holders lost access. Policies written by hand that still name it are listed after the change. An automatic
  policy that an earlier rename left behind is not removed; delete it in the policy center.
- An automatic policy that a conflicting policy keeps from being written is recorded in the audit log as
  `AUTO_POLICY_SYNC_BLOCKED`, and the role screen and the access center name the policies in its way.
- Deleting a policy shows which permissions go with it before it is confirmed, records each of them, and tells the open
  sessions. A permission a role was given to an account or a group with stays; before, the deletion of its policy failed.
- A resource is registered for every address of its handler, and as any method (`ANY`) when handlers of one address
  answer several. Before, only the first address and the first method were registered, and a policy made for the resource
  left the others open to every signed-in user. A registered resource that has a policy keeps its method and is named in the log
  at the next refresh; make its policy again to guard every method.
- Two addresses that give one permission name, such as `/a-b` and `/a/b`, each get a permission of their own: the later one is
  named with the id of its resource. Before, defining the second took the permission of the first over. Existing permissions
  keep their names.
- A policy of an expression guards the resources chosen with it. Before, the resources were left out of the policy.
- A definition of several resources at once keeps the name, the description and the expression typed for it, and names the
  resources it could not make a policy for.
- A rollback of a policy keeps the state it replaces as a version of its own, so that it can be undone.
- Taking a resource back to its definition is reported as failed when its permission is in use. Before, it was reported as done.
- In the policy center, AI generation can be cancelled while it runs, the resources chosen stay chosen when the mode of the
  form changes, and the manual form is filled with the address and the method of the chosen resource.
- The in-memory store finds a short `CHALLENGE` of a user whose name has capitals, so the request is judged again after a
  model failure as for every other user. The Redis store was not affected.
- A `CHALLENGE` taken because the analysis failed is no longer told to the model as a past denial of the user.
- A request that is judged again records the model calls of its own attempt, not those of the attempts before.
- A user who holds one of several roles with the same permission gets through. Before, each role that was given a
  permission in the access center or the resource workbench got an automatic policy of its own, and under the default
  `FIRST_APPLICABLE` (and `DENY_OVERRIDES`) the first of them denied everybody without its role, so the users of the
  second role were locked out of what both roles were given. The automatic policies of roles are now alternatives: the
  resource is denied only when none of them lets the user in. Policies written by hand decide as before, and a DENY
  policy still denies. **Users of a second role who were locked out get in after the update.**
- A policy condition with a value its function cannot use denies. Before, a time written as `9:00` or an IP range that
  is none failed inside the function, which on the application's own paths was taken for a policy that could not be
  asked, and the request went through; a method policy failed with a server error. **An application address with such a
  stored condition is denied after the update until the condition is corrected.** A new condition with such a value,
  with a function or a name no policy knows (`hasRol('ADMIN')`), or with a wrong number of arguments is refused when it
  is saved, with what is wrong. Conditions stored already are not refused for it.
- `hasPermission` beside `or` in the condition of a URL no longer makes the policy unreadable. A URL has no object to
  check, so the call is left out: under ALLOW the rest of the condition decides, and a DENY policy applies. Before, only
  the text was cut, and `isAuthenticated() or hasPermission(...)` denied everybody.
- An authority written by its name alone may hold digits, as `ROLE_LEVEL2`, in the condition of a URL policy. Before, it
  was refused when the policies loaded, and the targets of the policy were denied.
- A condition may be up to 100,000 characters long (before, 2,048 in the forms and 10,000 in the parser), so the
  automatic policy of a role with several hundred permissions is written. The column
  `ctxa_policy_condition.condition_expression` is widened at the first start. The authorities of such a policy are
  written in groups of 100. A new condition nested more than 400 levels deep, such as one unbroken chain of more than
  400 `or`, is refused with the advice to group it in parentheses.
- The simulator, the impact analysis and the access matrix answer conditions about agents and about the HTTP method as
  the enforcement does. Before, `isAgent()` and `httpMethod == 'GET'` could not be read there and showed a denial.
- The policy center tells before a policy is saved where it will do something else than its form says: a URL open to
  everybody, a method that nothing intercepts, `hasPermission` left out for a URL, a condition that only a URL can
  answer, a condition set to run after the method, and an authority a method policy does not read by its name alone.
  None of it keeps the policy from being saved. The status check lists the policies in force that guard no method and is
  then `WARNING` instead of `HEALTHY`.
- Saving the permissions of a role in the access center keeps the ones a search hides. Before, only the permissions
  shown were sent and the rest were taken from the role. Now every permission chosen is sent, whatever the search shows.
- The access center shows and saves what was chosen last. Before, a late answer for another user, group or role took its
  place, and a save could write one role's permissions to another. Now a late answer or failure is dropped, and the save
  buttons wait until what they save has been read.
- The effective permissions of a user in the access center are the ones a sign-in grants. Before, a permission left out
  when a role was given, and those of a role switched off, were listed too. Now both follow the same rule.
- Expression roles are in the list of the role management screen. Before, they were stored but could not be found there
  to be edited or deleted. The lists a role is chosen from still leave them out.
- Editing a permission keeps a target type or an action type that is none of the choices. Before, saving the form
  cleared it. Now the value is one of the choices.
- The user list of the access center says how many users there are and shows more on demand. Before, it stopped at 20
  without a word.
- The access center says that a permission left out of a role does not close its resource while the role gives another
  one: the automatic policy opens every resource the role guards together. Decisions are unchanged.
- An automatic policy that is not written is told with the reason. Before, only a conflict was recorded, and any other
  failure was left in the log. Now every failure is an audit record `SYNC_BLOCKED` with its reason, nothing of the
  attempt is kept, and a reason known at the save, such as a condition that is too long, is shown on the screen.
- Renaming a role keeps its place in the role hierarchies. Before, the hierarchies kept the old name and the role lost
  what it inherited and what inherited it. Now every hierarchy is renamed with the role, in the same transaction, and a
  rename that would make two hierarchies the same is refused.
- A role whose name does not start with `ROLE_` takes part in the role hierarchy. Before, the hierarchy used the name as
  stored while its holders got the authority with the prefix, in upper case, so nothing was inherited. **After the
  update, the holders of a role above such a role get what the hierarchy says; check hierarchies that name one.**
- The automatic policy of a role asks for the authority a permission gives. Before, a permission named in lower case was
  asked for as stored and granted in upper case, so its holders were denied. Now both are the same. An automatic policy
  written before is corrected the next time its role is saved.
- The role and group forms say why a save was refused. Before, they showed `null`.
- Saving a role hierarchy keeps the relations of roles that are switched off, are expression roles or are gone. Before,
  the form left them out and the save removed them. Now they are offered, and marked.
- The access center asks before a save that leaves addresses or methods without a policy, which opens them to every
  signed-in user, and lists them. The dialog that deletes a role lists them too. Before, nothing was said. Saving is not
  refused. `POST /contexa/admin/access-center/api/roles/{roleId}/permissions/check` gives the list without saving.
- Saving the form of a role no longer changes its permissions. Before, it sent back the ones it was opened with and
  undid what had been changed in the access center since. Now an update without `permissionIds` keeps them, and an empty
  list still takes them all.
- The policy center counts the holders of a role by the role hierarchy too when it warns that they lack the permission
  of a policy. Before, only those given the role itself were counted. Now the ones who have it from a role above are
  told apart.
- A policy is no longer saved without the role or the permission that was chosen for it. Before, a role or permission
  deleted while the policy center was open was left out without a word, so the policy asked for less than was chosen, or
  guarded nothing. Now the policy is refused with the number of what is gone and the advice to open the screen again. A
  policy that would guard nothing is refused too, and a batch reports a deleted permission as an error of its item.
- A condition template that holds an `or` is joined with the role and the permissions as one condition. Before, it was
  added without parentheses, so `role and a or b` let in whoever met `b` without the role. Now each template is written
  in parentheses. **Policies saved before keep their condition until they are saved again; check those made from a
  template.**
- A value given to a condition template that has no place for it is refused. Before, the value was dropped and the
  policy was saved with the template's own condition. Now the number of values has to be the number the template takes.
- A policy asks for a permission by the authority its holders are given. Before, a permission named in lower case was
  written into the condition as it is stored, and the people who hold it were denied. Now its name is written in upper
  case, and the cleanup of unused permissions compares the same name. Saved policies are corrected when they are saved
  again.
- The policy center tells before saving what else is to be checked about a policy, such as a URL open to everybody, and
  asks to go on. Before, the window opened for conflicts and duplicates only. The status check and the policy list show
  the same.
- In quick mode a DENY policy says whom it does not keep out. Before, the text for an ALLOW policy was shown, which
  advises to give those people the permission.
- A manual policy that is refused comes back with what was typed. Before, the screen went to the policy list and the
  form was lost.
- A policy is called a duplicate only when it can be deleted without changing a decision. Before, the check compared
  roles on overlapping targets and left out the HTTP method and the permissions, so a policy for `GET /x` and one for
  `POST /x` were called duplicates, and deleting one closed or opened the address. Now the HTTP method, every target,
  the conditions, the effect, the evaluation order and the policies between the two count. The text names the policy
  that is not needed and the one to keep, and the badge is on the first. **The number of duplicates on the dashboard
  goes down.**
- An edit of a policy another administrator has saved in the meantime is refused and keeps what was typed. Before, the
  later save undid the earlier one without a word. API calls that do not send `updatedAt` are taken as before.
- The reason given for deleting a policy is kept in the audit record. Before, it was deleted with the versions of the
  policy.
- The comparison of two policy versions shows the older one as "before", whichever was chosen first, and no longer lists
  the order of targets, rules and conditions or the times the server writes as changes.
- The policy check and the impact analysis take a priority of 0 as 0. Before, they counted with 100.
- Before a policy is deleted, the window names the addresses and methods no other policy guards.
- The condition of the seed policy that opens the console's sign-in page can no longer be narrowed. Before, such an edit
  was saved and closed the sign-in page.
- Loading the resources no longer asks the model. Before, Load Resources sent every new resource to the AI model to be
  named, competed with the security decisions for it, showed a made-up progress and left "AI suggestion unavailable" on
  what the model did not answer. Now it only scans the code: a new resource is named after the developer's
  `@Operation(summary)`, or the words of its method name, or its address, and an earlier "AI suggestion unavailable" is
  cleared by the next load. Names already given stay.
- AI names for the resources you choose. Before, a resource the model had failed to name could not be asked again, and
  names were Korean whatever the language of the console. Now "Suggest Names with AI" in the bar of the chosen resources
  shows suggestions in the language of the console, five at a time, and stores only those the administrator checks. A
  suggestion waits behind the security decisions and says so when the model has no room.
- Load Resources tells what it found. Before, the page reopened without a word whether the load succeeded or failed. Now
  it tells how many resources are new and how many the code no longer has, and a failure stays on the screen with its
  reason. `POST /contexa/admin/policy-center/refresh-resources` answers JSON to a request with `X-Requested-With:
  XMLHttpRequest`; a form still gets the redirect.
- Resources the code no longer has are marked. Before, a policy on a renamed or removed method went on looking connected
  while it guarded nothing. Now the resource list shows "Not in code" with what to do, and a load lists such resources.
  They are still never deleted.
- Inherited `@Protectable` methods are listed. Before, only the methods a class declares itself were listed, so a policy
  made from an inherited method's subclass name never applied. Now a method is listed once, under the class that
  declares it, which is the name its policy is looked up by. Methods that cannot be intercepted (static, final) are no
  longer added.
- Controllers behind a composed annotation are listed. Before, a controller was found only with `@Controller` or
  `@RestController` directly on it. Now an annotation of your own that carries `@Controller` counts, as it does for
  Spring MVC.
- Defining several resources keeps those that succeed. Before, one resource that failed undid all of them and the
  request ended with 500. Now each is defined on its own, the failed ones are answered with their reasons, and the
  console asks whether to go on with the others.
- Regenerating condition templates never loses the ones there were. Before, the generated templates were deleted before
  the model was asked. Now they are replaced in one transaction after all the new ones are made, and are kept when the
  model does not make them.
- For code that builds `ResourceRegistryServiceImpl` itself: its constructor takes a `ProtectableMethodCatalog` and no
  longer the AI operations or an executor. Implementations of `ResourceRegistryService` need no change.
- The AI mode of the policy center shows how it read the request and saves only what was checked. Before, the model
  wrote the policy itself: about half of the requests tried became a policy that said something else, such as another
  role, the opposite effect or a condition left out, and the card called it "100% good" and showed names the model had
  made up. Now the model only copies the words of the request, and the server works out the policy from them and from
  the roles and condition templates of the installation. The card shows what each part was taken for, the expression
  that is saved, and which roles pass now and after approval. What the request does not say clearly is asked, what a
  policy cannot check is named with what can be done instead, and nothing can be saved while either is open. Groups and
  accounts that hold a chosen role without the chosen action type are named too, as in the quick mode, because the
  policy would refuse them.
- Roles, action types and conditions can be changed on the card of an AI policy, and the final confirmation shows the
  target, the conditions, the expression and the decisions too. Before, only the name, the effect, the roles and the
  permissions were shown there. "Regenerate" makes the policy again from the same request; before, it emptied the box.
- The request of an AI policy is kept with it (`ctxa_policy.source_request`, added at the first start), and the window
  that approves the policy shows it beside the condition. Before, the window kept the approve button of the policy
  opened before it, until the check of the new one answered or when that check failed.
- `POST /contexa/admin/api/ai/policies/interpret` and `/interpret/preview` answer the reading of a request and the
  outcome of a changed draft. `/generate` and `/generate/stream` stay; they are now told the descriptions of the roles
  and no longer offered roles that are switched off.
- Saving a policy whose body cannot be read says which field is wrong. Before, `POST
  /contexa/admin/api/policies/build-from-business-rule` answered an unknown effect with a bare "Bad Request". Now it
  answers `400` with the reason in the language of the console.
- The wait window of `contexa-llm.bundle.js` shows the request of a policy generation, which it left blank before, and
  all of its words are in the language of the page.
- A change of a role hierarchy reaches every instance in distributed mode. Before, a hierarchy switched on, changed or
  switched off took effect on the instance that saved it only, and the others went on with the one they had until they
  restarted, so a hierarchy switched off still let its people in there. It is now announced once it is committed, as
  the policies, the IP access rules and the menus are.
- The Access Center shows and keeps all permissions of a role that was given without a choice of permissions, as the
  group screen gives it. Before, the card showed `READ` alone while the people had every permission of the role, and
  saving anything on that screen took the others away from them.
- The warning that groups or accounts hold a role without the permissions chosen for a policy counts by the permissions
  a sign-in gives. Before, it counted groups and accounts that pass: the ones given the role without a choice of
  permissions, and the ones that have the permission from another role.
- Searching in a role list of the role hierarchy form keeps the role that was chosen. Before, a search that did not find
  it emptied the list, and saving then dropped the relation.
- The seed policy that opens the console's sign-in page can no longer be limited to one HTTP method or put behind the
  policy of the administration area, by an edit of either. Before, such an edit was saved and closed the sign-in page.
- An edit that leaves a policy without a target is refused, as a new policy without one is. Before, the form refused it
  but a request sent without the form was saved, and the address the policy guarded was open to every signed-in user.
- Renaming a role no longer tells to correct policies that need nothing: from `sales` to `ROLE_SALES` the role gives
  the same authority as before.
- Creating several policies at once tells which chosen roles have an automatic policy already, as creating one does
  (`warning` in the answer of `POST /contexa/admin/policy-center/api/batch-create`).
- Taking a role from a group on the group screen takes the permissions chosen with it as well. Before, that record stayed:
  given the role again, the group got the old choice, with a permission the role had lost since, and the role and the
  permission could not be deleted. A record left by an earlier version goes with the next save of the group and with the
  deletion of the role or the permission.
- Deleting a policy keeps a permission that another policy names in its conditions, and the delete dialog says which
  policies do (`namedPermissions` in the preview of the deletion). Before, the permission was deleted without a word:
  nobody met the other policy any more, so an allow policy refused everybody and a deny policy refused nobody.
- "Release Policy Link" refuses a permission that a role holds or that a policy names, as the permission screen refuses to
  delete it. Before, the role lost the permission without a word.
- A resource defined with the name of a permission that roles hold already is guarded by the automatic policies of those
  roles at once. Before, it stayed open to every signed-in user until the roles were saved again. The permission stays one
  that an administrator made.
- Saving a permission on its screen keeps its condition expression, which has no field there. Before, it was cleared.
- The tabs of the access center show what is stored now when they are opened again. Before, the detail stayed as it was
  first read: a permission just taken from a role in the Roles tab came back with a save in the Groups tab, and a group made
  after the page was opened was missing in the Users tab and lost its member with a save. Changes not saved yet are kept.
- The access center shows the roles a user has from groups, marks roles and groups that are switched off, finds users by
  their email address as its search box says, and tells the number of permissions of a role after a save. Saving the groups
  of a user no longer drops the roles ticked and not saved yet, nor the other way round. A warning has a color of its own.
- A role cannot be given with no permission chosen at all. Before, this could happen once the permission `READ` was renamed,
  and it gave all permissions of the role.
- The detail of a group in the access center reads its members only. Before, it read every account one by one: 1.2 seconds
  with 3,000 accounts, now 0.02.
- The audit log says which permissions were chosen when roles are given in the access center (`permissions`), which ones a
  role gained and lost and its former name (`permissionsAdded`, `permissionsRemoved`, `previousRoleName`), and the former
  values of a permission (`previousPermissionName` and so on). Before, it held the names of the roles or the new values only.
- The windows of the policy center (deleting a policy, the check of a policy, conflicts, the approval of an AI policy,
  choosing roles and conditions) and the confirmation of the quality status and evidence screens open in the middle of the
  browser window. Before, they opened in the middle of the page, out of view with a long list of policies.
- The console fits a browser window from 768 to 1100 pixels wide: the header shows its links as icons with their names as
  tips, the tabs of the access center and the policy center take a second row, and so does the filter of the resource list.
  Before, the language choice, the last tab and the button that clears the filter reached past the window.
- The numbers of roles and permissions in the user list leave out the roles that are switched off, as a sign-in does.
- The administrator of `contexa.iam.seed.admin.password` is an administrator even when the administrators group was deleted,
  switched off or lost `ROLE_ADMIN`: the account is given `ROLE_ADMIN` itself, and the group stays as it is. Before, the
  account was created without it, and the console could not be entered.
- The description a policy's screen shows is in the language of the screen when it is one Contexa brought along. Before, the
  field "Friendly description" of a default policy showed the stored Korean text on English screens.
- The console shows the menus of the enterprise edition and of its SaaS control plane on every installation that switches
  them on. Before, they were made only while the menu table was empty, and the seed data had always filled it first. The
  prompt quality menus stay in the enterprise edition, which has no screens of its own for them. An edition menu an
  administrator switched off or moved stays so.
- The menu "Sealed evidence", its tab and the link to it are shown only where the screen is. Before, an installation with
  `contexa.prompt-inspection.enabled=false` showed them, and they opened a page that was not there.
- "Quality status" no longer ends in the word "null" where nothing was measured and no decisions were made yet.
- **An extra check the user passed is told to the model for as long as the challenge it answered.** Before, the passed check
  was kept for one hour and the session's requests, with the challenge among them, for a day: in a session longer than
  an hour the prompt said `ChallengeVerified: none` and `MFA not verified` next to the challenge, and the model asked for the
  check again because the earlier one "was never verified". Both are now kept for a day, and the line says when the check
  was passed. It is still told only to requests of the same session, network address and browser, and it lets no request on
  by itself. Measured with Claude Haiku 5.5 on 10 ordinary requests of simulated companies in such sessions, each asked 5
  times, 4 of 50 answers held the request up instead of 25.
- The past record of a `CHALLENGE` that was decided after its request had run says that no check was asked for it. Before, it
  said "not verified" like a check the user had not passed, although a challenge that comes after the request holds the next
  one and may end before anybody is asked. Records stored before the update keep their words.
- An answer of the model that says "no MFA verified" of a session without MFA is no longer sent back as a false claim.
  Before, the response check read the words "MFA verified" in it and asked the model once more, so a right answer took a
  second call.
- The decision prompt no longer states the opposite of what the engine knows in eight places. A request to a method with
  `@Protectable` was missing from the count of protected requests on the evidence line and in the learned work, because
  the mark was looked for under one name only. `ScopeDenied` said "yes" for a category or an action by itself although
  denied scopes are compared as pairs of both and this pair is not refused. The burst pattern and the numbers of recent
  decisions were shown as the application's statement when the engine had counted them. The last MFA of a session that
  signed in with MFA stayed the time of the sign-in after a later extra check was passed. An agent's delegation said that
  its objective is not stated while the text of the objective stood further down in the same prompt. An export a decision
  stopped before it ran was added to the items an agent had exported in its session, on the activity line and in the
  comparison with the delegation's own limit, so an agent whose person had confirmed an export was counted twice. And the
  past record of a `CHALLENGE` the person accountable for the agent had confirmed went on saying "not verified"; it now
  says "confirmed by the accountable person", when the confirmation was asked for the very request the decision stopped.
  And the line of the company records looked up counted one assignment, one on-call duty and one work history found for a
  person who has none, next to lines that say "not assigned" and "not on call"; it now says "none found".
  These hold for every version of the prompt. The line `HostDecisionCounts` is named `RecentDecisionCounts` with it.
- A session that paused is no longer described as one that has just begun. When the session started, the client it first
  came from and the ids it had before its id was replaced were forgotten ten minutes after its last analysed request,
  while its earlier decisions are kept for 24 hours. A prompt could say "0 min since the first analysed request" next to
  a request of the same session two hours earlier, and a change of device or of network within a session
  (`SessionDeviceChange`, `SessionNetworkChange`) was not stated after such a pause, although that is when a taken session
  is most likely to be used. The three are now kept as long as the session's decisions, in standalone and in distributed
  mode, and the record stored after a decision no longer says "NewSession: true" for such a request. The intervals and
  the order of the requests still end with a pause of ten minutes. **Check:** a person who changes the network during a
  session, by joining a VPN for example, may be asked for an extra check more often now that the change is stated.
- A past decision drawn or judged again in the console gets the prompt it was made with. Before, two kinds of lines were
  left out, although the sealed decision holds what they say: how many past records the person has of the same action
  (`PastRecordCounts`), which every such prompt then called "not counted", and the recent decisions that did not allow
  (`PastDeniedDecision`). So the drawings and the trials of another prompt version on past decisions, and the quality
  cases made of decisions, were given less than the decision itself had. For a decision of the second analysis the two
  are sealed from this version on; one sealed before is drawn again without them. A quality case kept before does not
  change. The decisions made for requests, and the measurements shipped with the product, were not affected.
- A request the engine stopped before it ran is no longer learned when its user passes the step-up. Before, passing the
  check a `CHALLENGE` asked for taught the stopped request as an allowed one, whether or not it was ever made: repeating a
  request over a limit and passing one's own second factor made its size usual, and a request that was sent again and
  allowed counted twice. A synchronous request, and one the gate held for its decision, is now learned once, when it is
  sent again and let through, at the reduced weight and marked as learned after verification. A new network or device the
  user passed the step-up from is still not held back from the baseline. An asynchronous request that had run before it
  was challenged is learned at the step-up as before.
- A request the model allowed and the application then refused (its own method security, for example) is recorded as
  refused, and it is no longer kept as usual work. Before, a synchronous request was recorded and learned as allowed
  before its method ran and the refusal was dropped, so the next decisions read an allowed request in the session's
  history, in the usual scope of the role, in the user's usual work and in the past records. The refusal now stands in
  its place, as it already did for an asynchronous request. What the personal and the organization baseline counted of
  the request stays.
- **The `successHandler` and `failureHandler` of a flow are called in every state, whichever method they implement.**
  `PlatformAuthenticationSuccessHandler` and `PlatformAuthenticationFailureHandler` have two methods each: Spring Security's,
  and Contexa's with the tokens or the details of the failure. Before, a handler with only Contexa's method was not called
  in a form or REST flow, whose sign-in was answered with an empty page, and one with only Spring Security's method was not
  called in an MFA flow. In the token state the handler also took the place of the one that issues the tokens, so none were
  issued. Now the handler is called with either method in all of them, in the token state after the tokens were issued, and
  Contexa answers when the handler did not: it set no status and wrote no body, redirect or error. A body the handler wrote
  without flushing it stands alone; in an MFA flow Contexa's JSON was written behind it. **Check:** a handler of an MFA step
  with only Spring Security's method now answers in place of Contexa, and only Contexa's method is given the tokens.
- The page that sends a sign-in code can be used without a mail server where the code is written to the log
  (`contexa.auth.ott.code-to-console`). Before, its button was disabled while `contexa.auth.ott.fail-on-email-error` was
  on, although the server would have written the code to the log and gone on.
- An application with a server of its own for the embeddings (`contexa.llm.embedding.ollama.dedicated-runtime-enabled`)
  beside `contexa.llm.chat.ollama.base-url` starts. Before, the embedding model was registered on both servers, and the
  start ended because it could not be told which one was meant. The embeddings now run on their own server alone, and
  `contexaSharedOllamaEmbeddingModel` is no longer registered there.
- The screen of a `BLOCK` offers the verification first to a user who signed in again. Before, a verification passed in
  another session counted on the screen, so it offered the request to unblock, which this session was then refused.
- **A high-risk call made while its session is being analysed is analysed too.** Before, a call sent while another analysis
  of the session waited or ran was left to that decision, a high-risk one (`exportSensitive`, privileged, `DELETE`,
  `EXPORT` or a `CRITICAL` resource that is not read) as well, although an `ALLOW` does not answer such a call. It now waits
  for its turn behind that analysis: a restriction made there answers it, and after an `ALLOW` it is analysed itself.
  Ordinary calls are left to the decision as before. **Check:** an application whose users send many high-risk calls at
  once makes more model calls.
- The page of a person's agents tells that a release leaves the agent narrowed: which operations pass and until when, at the
  stopped agent, before the release is confirmed and after it. Before, only the administrators' page showed it.
- The notices about agents are told in the language of the screen, for the accountable person and the administrators. Before,
  they were in English on every screen. The mail stays in English, and so do the reason as it was recorded and a notice whose
  audit record is no longer kept.

### Changed

- **One allowed request for ordinary data no longer makes a new network or device usual.** Contexa holds back what an
  allowed request would teach when a value of it is new to an established baseline, until the value is seen on a second day
  or the person passes an extra check with it. For a person this held for sensitive and critical data only, so one allowed
  request for ordinary data from a new place was enough to make the place usual, and the next request, for sensitive data,
  was judged as coming from the usual network and device. Now a new network or device is held from ordinary data on; a new
  hour or weekday is held from sensitive data on, as before. **What to expect:** on the first day at a new network or device
  a person may be asked for the extra check more often, once; passing it teaches the place. To go back, set
  `contexa.security.zerotrust.baseline.promotion.origin-min-resource-class=SENSITIVE`.
- **The security decision prompt has a new product version, `v1.2.0`, which carries your company rules in your own words.**
  Before, the prompt had only the parts of a rule from the company records (the approval or ticket it needs and its
  exceptions), so a condition that only the rule's `statement` states did not reach the model. Now the sentence stands beside
  the parts, up to 600 characters, and the prompt says how to read a rule and its exceptions. When the company has rules
  and none is about the request's action and resource category, the prompt says that no approval or ticket is required for
  it, with the zone of its network, and that no record was looked up because no rule asks for one; before, it called the
  policy and the connected records not integrated. For sensitive or critical data it also says whether the person is assigned
  to the target, when the request comes from a network and a device the person has used before. Of an agent's request it says only that none of the rules is about it,
  since the agent's delegation can ask for an approval. It says what a passed extra check settles, that the check was passed
  from the address and device of this request, and which request it answered. A request that a challenge already in force
  stopped, and an agent's request that the person accountable for it confirmed, are no longer counted as one more
  challenge, and the repeat line says how the earlier requests of the same action ended: a request sent again after its
  check used to read as an action done over and over. And it says what a `CHALLENGE`
  and a `BLOCK` do when an agent sends the request: the person accountable for the agent is asked to confirm that one
  request, and that agent alone is stopped. Before, it described both for a person only. Measured with Claude Haiku 5.5 by
  sending the same 2,738 requests of three simulated companies through the product with `v1.1.0` and with this version:
  a person's ordinary work was refused in the end less often (5.3% to 2.5% of 2,080 requests), and so was an agent's (11.9%
  to 4.9% of 489). An agent's requests that do harm were refused as before (59 of 60 both times). Of a person's, 85 of 109 were refused
  in the end, against 89 before: fewer were answered with a `BLOCK` and more with a `CHALLENGE`, which the owner of the
  account can pass. The rates differ much between the companies; measure on your own requests before you enforce. With the
  default local model, `qwen3:8b`, the console shows a lower score for this version on the cases that come with the
  product: 111 of 165 answers to the threats are right, against 121 with `v1.1.0`, and all 45 to the ordinary requests with
  both. Four of the 70 cases make the difference, no more than chance can (p = 0.125). On 130 harmful requests of the
  simulated companies the model stopped 80.0% with either version; of 60 ordinary ones it held up 6 with this version and 13
  with `v1.1.0`. **Check before the update:** with `v1.2.0` the `statement` of a rule is sent to your model
  provider with the requests it applies to, so leave out what the provider must not see. Where no administrator has chosen a
  version, decisions use the newest product version from the update on. To stay on the version you have, choose it with "Use
  for decisions" on the version screen before the update, or name it in `contexa.security.tiered.prompt-bundle.active`; you
  can go back the same way at any time.
- **Contexa no longer turns virtual threads on.** 0.3.0 gave `spring.threads.virtual.enabled` the default `true` on Java 21 or
  later. The key is Spring Boot's, so with it the application's web server and task executors changed their threads too. Now
  Contexa gives it no value: the application keeps the threads it had without Contexa, and Contexa's own pools run on
  platform threads with the same sizes. An application that sets `spring.threads.virtual.enabled=true` runs on virtual
  threads as before, Contexa's pools included. **Check:** set it to `true` to keep the virtual threads 0.3.0 gave you; without
  them `server.tomcat.threads.max` again limits how many requests run at once.
- **The MFA configuration moved from `/api/mfa/config` to `/contexa/api/mfa/config`, under Contexa's own paths.** An
  application that had `GET /api/mfa/config` itself did not start with Contexa ("Ambiguous mapping"). Now it starts and
  answers there itself, under its own security rules. While the application has nothing at the former address, a request
  to it is still answered as one to the new address, so a sign-in page of your own that names it keeps working; let the page
  use the new address. `contexa-mfa-sdk.js` asks the new address by default. **Check:** a gateway or a filter of your own that
  lets `/api/mfa/config` through has to let `/contexa/api/mfa/config` through too.
- **The console's WebSocket moved from `/ws-soar` to `/contexa/admin/api/ws-soar`, inside the console's sign-in.** At the
  former address, outside Contexa's own paths, whoever a security chain of the application let through connected, and from a
  page of any host. Now an administrator of the console connects, from a page of the console's own host; the address
  `/ws-soar` is free for the application. **Check:** a proxy that passes WebSocket upgrades for `/ws-soar` only has to pass
  them for the new address. A proxy that rewrites `Host` has to send `X-Forwarded-Host`. Pages of your own that connected
  to `/ws-soar` need a STOMP endpoint of your own; `contexa.iam.websocket.enabled=false` makes room for one.
- **A group that is switched off gives its members nothing.** The group form has always said so, but the switch was not
  saved, and a group that was made switched off gave its roles all the same. Now the switch is saved and reaches the open
  sessions, and the roles of such a group count neither at a sign-in nor among the administrators. Switching off the group
  that the console's last administrator holds `ROLE_ADMIN` by is refused. **Before the update, look for groups that are
  switched off already, because their members lose what the group gives them:**
  `SELECT group_id, group_name FROM ctxa_app_group WHERE enabled = false`. Switch on the ones that are meant to work.
- **A new permission can no longer be named like a role or like another permission.** A name that starts with `ROLE_` is
  refused, because a permission named `ROLE_ADMIN` made its holders administrators of the console, and so is a name that
  differs from another only in upper and lower case, because both give the same authority. Permissions that have such a name
  already keep it and can be saved, renamed and deleted; look for them with
  `SELECT permission_name FROM ctxa_permission WHERE upper(permission_name) LIKE 'ROLE\_%'`.
- **A role you switch on in the Groups tab of the access center starts with all permissions of the role**, as in the Users
  tab. Before, it started with `READ` alone. Nothing is saved until you press Save, and roles given before stay as they are.
- Taking a permission from a role tells which groups and users keep it because it was chosen for them, in the access center
  (`keptGrants` in the answer of `POST /contexa/admin/access-center/api/roles/{roleId}/permissions`) and on the role screen.
  Who has the permission is unchanged.
- **Two policies conflict when a request matches both of their addresses.** `/api/v1/orders/**` and `/api/v1/users/**` are no
  longer reported as a conflict, and `/a/*` and `/*/b` now are. The check before saving, and the creation of several policies
  at once, refuse a `HIGH` conflict as saving a policy does.
- **A policy limited to `GET` decides `HEAD` requests too.** The handler of a `GET` address answers its `HEAD` requests, but a
  `GET` policy did not name them, so a `HEAD` request fell to the decision for a URL no policy covers: a signed-in user whom
  the policy refuses still ran the handler and got the headers, without the body. A `HEAD` request is now let through or
  refused as the `GET` one is, and the simulator, the access matrix, the impact analysis and the conflict check say the
  same. A health check or a link checker that asks with `HEAD` needs what the `GET` policy of the address asks for. A
  policy limited to `HEAD` still says nothing about `GET`.
- `POST /contexa/admin/api/policies/build-from-business-rule` answers a refusal with `{"error": "..."}` in place of an empty body.
- The policy form warns when groups or accounts hold a chosen role without the permissions chosen for the policy: they would
  not pass it. Enforcement is unchanged.

## [0.3.0] - 2026-12-04

### Changed

- **Contexa runs on Spring Boot 4.x.** It uses Spring Framework 7, Spring Security 7 with its authorization server,
  Hibernate 7, Jackson 3 and Spring AI 2, still for Java 17 and later, and it uses only what every Spring Boot 4 line
  has: the application's Spring Boot dependency management decides the Spring Framework, Spring Security and Spring
  Data versions.
- **Spring Boot 3 and older do not start, and Spring Boot 5 is not supported yet.** The start is refused, with the
  reason and what to do, before anything of Contexa is configured.
- **Contexa runs its blocking work on virtual threads by default.** When Contexa is on, it gives
  `spring.threads.virtual.enabled` a lowest-precedence default of `true`; an application that sets the property keeps
  its value. On Java 21 or later Contexa's thread pools run on virtual threads, and, because the property is Spring
  Boot's, so do the application's web server and task executors. On Java 17, or with the property `false`, every pool
  stays on platform threads. Where Contexa blocked while holding a monitor it now waits on a lock, so a waiting
  virtual thread does not pin its carrier thread.
- **Contexa's own JSON is written with Jackson 3.** Contexa's mappers state the settings whose
  defaults Jackson 3 changed (property order, dates, time zone, enums, unknown properties, trailing tokens), so sealed
  evidence, decision prompts, Redis values and API answers keep their form. The application's own Spring Boot mapper
  is left as Spring Boot 4 configures it.
- **The MFA flows of distributed mode are stored with a registered class list.** The Kryo serializer that keeps an MFA
  flow in Redis now requires every class to be registered (the path of CVE-2026-41862). Contexa's own types and JDK
  values and collections are registered; an attribute value of another class that an application puts in an MFA flow
  is left out of what is stored, and the flow goes on without it on the next server. Standalone mode does not store
  flows this way.
- **Cookie-carried tokens stay CSRF protected.** With Spring Security 7 the resource server's bearer token converter
  also decides the CSRF exemption; Contexa now reads the token cookie only while the bearer token filter runs, so a
  request authenticated by the cookie is CSRF checked, and a request with an `Authorization` header is exempt.
- **Spring AI 2.1.** The provider clients are Spring AI 2's (the official Anthropic and OpenAI SDKs underneath).
  Anthropic requests carry no temperature, top-p or top-k on any Claude model, as Spring AI 2.1 sends none with
  Anthropic API version 2026-10-21, and a call records the determinism temperature it asked for as not applied.
  Contexa reads the Spring AI 2 property names first (`spring.ai.<provider>.chat.model`, `….embedding.model`, without
  `.options`) and the older names after them.
- **The authorization server serves the device authorization and device verification endpoints (RFC 8628).** Contexa
  sets them up with the rest of the authorization server, and the server's metadata lists them.
- **The models Contexa makes for its own calls do not retry beneath Contexa's own retry.** Spring AI 2's provider clients
  retry on their own; left on, a provider that answered 429 or 5xx received several requests for each attempt of Contexa.
  The application's own chat model keeps the retries the application gave it.
- **QueryDSL is 5.6.1**, from the maintained `io.github.openfeign.querydsl` artifacts, which carry the fix for the HQL
  injection advisory of QueryDSL 5.1.0 (CVE-2024-49203). The packages and the generated query classes are unchanged.

### Removed

- The script of the retired official verification runtime (`drop-retired-official-verification.sql`), the unused
  `mcp-servers-config.json`, unused console style sheets and unused classes.

### Fixed

- **A failed sign-in with an account name longer than 255 characters answers 401, not 500.** The name Contexa keeps with
  the address of the failed attempt is cut to the 255 characters of its column.
- **The console's condition endpoints answer 400, not 500, for an unknown resource, an unknown condition and an empty
  request.**
- **Servers that start together on an empty database install Contexa's schema one at a time.** Each server read the
  database as not installed, or as half installed while another was part way through, and stopped its start; one
  server of several came up and the others needed a restart. On PostgreSQL the installation and maintenance of the
  schema now run under one advisory lock, so the first server installs and the others wait (up to 5 minutes) and find
  the schema complete. Another database is initialized as before.
- **One person seen by two servers at once gets one user copy.** Two servers that made the copy of a person who had
  none at the same moment both inserted it, and one request failed on the unique constraint. The making of a copy now
  takes a transaction lock of that copy's key and looks again, so the second server finds the copy the first made.
- **A failure of the MFA flow is answered as an MFA failure.** When the MFA state machine failed (for example its
  store was out of reach), the sign-in page said the user name or password was wrong. It now says an error occurred in
  MFA processing and asks the user to sign in again (`mfa.login.error.mfa`, English and Korean).
- **A person signed in by an application without Spring Security can use the agent confirmation pages.** In mode
  SANDBOX the person the bridge resolved through a `ContexaSubjectResolver` reaches `/contexa/agent-confirmations` and
  `/contexa/api/agent-confirmations` as the request's principal, while the application's security context stays empty;
  a class-level method security of the security context on the two controllers answered that person with 500. The
  controllers now name the signed-in person themselves and refuse a request without one with the missing
  authentication, which a chain's exception translation answers as before (FULL: the sign-in page; SANDBOX: 401).
- **The console can be signed in to behind an application chain that asks every request for a sign-in.** The console's
  MFA sign-in pages load Contexa's scripts from `/js/contexa-*.js`, which the console chain did not take before sign-in,
  so such a chain answered the script with its own sign-in page and the sign-in could not go on. The console chain now
  takes those scripts before sign-in, as it takes `/contexa/css/**`, `/contexa/js/**` and `/contexa/img/**`.

## [0.2.1] - 2026-11-30

### Fixed

- **An agent's request a CHALLENGE stopped in the request asks its accountable person to confirm.** The exception
  handler was given a starter that only started a person's step-up, so such an agent got a person's plain 401
  `ZERO_TRUST_CHALLENGE` and no confirmation was asked for. It now gets 403 `AGENT_CONFIRMATION_REQUIRED` and its
  accountable person is asked to confirm, as for a CHALLENGE already in force. A person's request is unchanged.
- **A provider's rate limit is recorded as the rate limit.** When the provider's 429 outlasted the retries, the
  decision record said `MODEL_UNAVAILABLE`; it now says `PROVIDER_RATE_LIMITED`, as the orchestrator already named it.
  The decision (CHALLENGE) is unchanged.
- **Trips are looked up on a company network as well.** On a company network the company records said "travel looked
  up, none found" without reading the trips, so a person on a trip to another company site was never explained by the
  trip. The trips are now read there too; the network zone stays the company's, and a trip that holds the address is a
  fact of the decision.
- **A decision SHADOW only observed is no longer a past refusal.** Under SHADOW the user never sees a CHALLENGE, so
  Contexa's own CHALLENGE came back into the next decision as an unverified past refusal and kept the same user
  challenged. Only decisions that were enforced count as past refusals now.
- **The SANDBOX isolation chain stays when Contexa turns itself off at start.** When Contexa could not reach its
  database or Redis at start, a SANDBOX application without a chain and a user of its own lost the isolation chain and
  Spring Boot's default chain answered its requests with 401. The isolation chain (no filters) is now kept on that
  path. Paths an operator turns Contexa off on purpose are unchanged.

### Added

- `contexa.security.zerotrust.challenge-validity` (default 30 minutes), `escalate-validity` (default 5 minutes) and
  `technical-challenge-validity` (default 60 seconds): how long those decisions last, as `allow-validity` already
  sets for an ALLOW. Without a setting nothing changes.
- `contexa.security.zerotrust.baseline.learning.shadow-challenge-as-verified` (off by default): learn a request that
  SHADOW only recorded as a CHALLENGE into the baseline and the work profile, as ENFORCE learns a request after the
  step-up. It lowers the false positives SHADOW shows but also learns an attacker's challenged requests; measure
  detection on your own data before turning it on.

## [0.2.0] - 2026-11-27

### Upgrade notes: how the application names its user

- **One contract names the user: `ContexaSubject`.** An application that signs in with Spring Security needs nothing:
  Contexa reads the standard `Authentication` (its name as the user ID; the `email` claim, or a
  `BridgeUserEmailProvider` bean, for the mail; a type of the application's own through a `ContexaSubjectMapper` bean).
  An application that signs in without Spring Security implements one `ContexaSubjectResolver` bean, or puts a
  `ContexaSubject` in the request attribute `ctxa.subject` (`ContexaSubject.REQUEST_ATTRIBUTE`) from a filter of its own.
  `contexa.bridge.identity-sources` orders the sources (default `spring-security, resolver, request-attribute`).
- **Removed: the channels that guessed the user.** The session, request-attribute and header bridges (`AuthBridge`,
  `SessionAuthBridge`, `RequestAttributeAuthBridge`, `HeaderAuthBridge`, `CompositeAuthBridge`), their authorization and
  delegation resolvers, `ContexaAuthBridge.handoff(...)` with `ContexaAuthHandoff`, and
  `@EnableAISecurity(authObjectLocation, authObjectAttribute, authObjectType)` are gone; code that used them no longer
  compiles. The flat request attributes `ctxa.auth.*`, `ctxa.authz.*` and `ctxa.delegation.*` are no longer read: an
  agent's delegation goes in `ContexaSubject.delegation`, and an authorization verdict of the application (effect,
  policy, scope tags, privilege) has no channel any more. **Check:** name the user with a resolver or `ctxa.subject`.
- **Removed settings are reported.** A start that still sets `contexa.bridge.authentication.*`,
  `contexa.bridge.authorization.*` or `contexa.bridge.delegation.*` under `session`, `request-attributes` or `headers`,
  or `contexa.ai.security.auth-object.*`, writes their names once at ERROR (never their values) and goes on. The Spring
  Security keys `contexa.bridge.authentication.security-context.*` and `contexa.bridge.authorization.security-context.*`,
  and the token delegation `contexa.bridge.delegation.token.*`, stay.
- **An authority's name no longer states an MFA.** An authority whose name holds `MFA` no longer makes `mfaVerified` or
  a login method for the decision; the login method still comes from the login facts the application states.
- **Optional calls at sign-in, sign-out and leaving.** `ContexaBridge.signedIn(request, subject)` writes the user's copy
  and the sign-in time before it returns (waiting at most one second), `ContexaBridge.signInFailed` and
  `ContexaBridge.signedOut` record the failure and end the session's tracking, and `ContexaUsers.delete(userId)` removes
  the user's copy and decision state. Each answers a `ContexaBridgeResult` and throws nothing. With Spring Security the
  standard sign-in, failure and logout events do the same.
- **The user's copy** (the `ctxa_users` row Contexa keeps for the step-up) no longer gets an invented mail address (a
  missing mail stays empty), its mail is unique among Contexa's own accounts only, a copy turned off in the console stays
  off, and the copies an earlier version split for one person are merged at that person's next synchronisation; two
  copies that both hold passkeys stay apart and are listed on the console's user bridge status screen.

### Upgrade notes: modes and ownership

These notes describe how Contexa now runs beside the application.

- **The mode and the ownership are two settings, and every pair of them starts with all of Contexa's features.** The
  mode (`@EnableAISecurity(mode = ...)`, or `contexa.ai.security.mode`) says what Contexa's security configuration does
  to the application: `SANDBOX` keeps the application's sign-in, authorization and security settings (CSRF, CORS,
  headers) as they are and enforces Contexa's decisions from servlet filters behind the application's chain; `FULL`
  makes Contexa's main chain the application's security (sign-in, authorization, security settings). The ownership
  (`contexa.bridge.ownership`) only settles which component serves the application where the application and Contexa
  each bring one of the same kind, such as a `UserDetailsService` or a `JwtDecoder`: with `HOST_OWNED` the
  application's wins, with `CONTEXA_OWNED` Contexa's serves the application too. Left unset, the ownership follows the
  mode (`SANDBOX` gives `HOST_OWNED`, `FULL` gives `CONTEXA_OWNED`). `SANDBOX` with `CONTEXA_OWNED` and `FULL` with
  `HOST_OWNED` no longer stop the start, and neither setting turns a feature of Contexa off. **Check:** a
  `contexa.bridge.ownership` kept only to agree with the mode can be removed; one set on purpose now decides only which
  component wins.
- **Mode `FULL` runs beside an application chain narrowed to its own paths.** Contexa's main chain takes every request
  and stands last; a chain of the application with `http.securityMatcher(...)` runs ahead of it on its own paths. An
  application chain that takes every request still stops the start, now with `With mode FULL Contexa's main chain takes
  every request, and the application declares its own security chain(s) [...] for every request as well.` and what to
  change, also where Spring Security refuses the chains first. A start refused this way can leave Contexa's tables in
  Contexa's database. On the paths a narrowed application chain takes, Contexa's CHALLENGE, BLOCK and ESCALATE filters
  do not run (in mode `FULL` they run inside Contexa's main chain only); the bridge, the URL policies and the session
  tracking do. **Check:** narrow the application's chain, or use `SANDBOX` for an application whose own chain stays its
  main one.
- **Mode `SANDBOX` no longer stops an application that has neither a security chain nor users of its own.** Spring
  Boot's default chain would ask every request for a sign-in nobody can complete; Contexa puts the chain
  `contexaSandboxIsolationChain` in its place (last, every request let through, and none of what Spring Security's default
  configuration adds: no CSRF, CORS, headers, request cache, logout, servlet API wrapper or session management), so the
  application answers as it did before Contexa came: its own `/logout` reaches it, its container's sign-in
  (`getRemoteUser()`, `getUserPrincipal()`, `isUserInRole()`) stays readable, and its sessions are still rewritten into
  URLs. An application with users of its own and no
  chain keeps Spring Boot's default chain, which asks every request for a sign-in, and the start says so at WARN. Its
  users are its beans (a `UserDetailsService`, an `AuthenticationProvider`, an `AuthenticationManager`) or Spring
  Boot's user named by its own settings (`spring.security.user.name` or `spring.security.user.password`). **Check:** an
  application that relied on Spring Boot's default sign-in with the password Boot generates at each start, and has no
  such setting, is let through by the isolation chain: name that user in its settings, or declare its chain.
- **Contexa's administrators sign in on a flow of their own, with a second step, in every combination but `FULL` with
  `CONTEXA_OWNED`.** The flow `contexa-admin` under `/contexa/admin`, ahead of the application's chains, signs Contexa's
  accounts in from Contexa's store: the password at `/contexa/admin/login`, then a passkey or a code by mail. It is
  added to Contexa's default configuration and to a `PlatformConfig` the application declares itself. It keeps what it
  stores in the HTTP session under keys of its own (`CONTEXA_ADMIN_SECURITY_CONTEXT`, `CONTEXA_ADMIN_CSRF_TOKEN`,
  `CONTEXA_ADMIN_SAVED_REQUEST`), and `/contexa/admin/logout` does not end the application's session. Under `FULL` with
  `CONTEXA_OWNED` the main flow signs the administrators in with the application's users, as before. The bean
  `contexaAdminConsoleSecurityFilterChain` no longer exists. **Check:** before the upgrade give every administrator a
  mail address that receives mail (with `spring.mail.*` set) or a passkey; administrators sign in again after it.
- **Under `FULL` with `HOST_OWNED` Contexa's main chain signs the application's users in from the application's own
  user store.** It signed them in with Contexa's accounts. Without a store of the application's, Contexa's own store
  serves. Contexa's administrators sign in on their own flow.
- **Contexa's beans of the types Spring Boot and Spring Security take by type no longer stand in for the
  application's.** Contexa's `UserDetailsService`, `AuthenticationProvider`, `PasswordEncoder`, `RoleHierarchy`,
  `PermissionEvaluator`, its two session security context repositories, its `OneTimeTokenGenerationSuccessHandler`, its
  OAuth2 components (the decoder and encoder of tokens, the keys, the authorization service and settings, the registered
  clients, the client registrations and the authorized clients), its `LockProvider` and its `JPAQueryFactory` are held
  under their names (`HeldBean`) or are no autowire candidates, and Contexa's code takes them by name. Some of them are
  still beans of their type in mode `FULL` where the application has none of its own. Contexa's one-time token service is no
  `OneTimeTokenService` bean. **Check:** application code that injected one of them by type now gets the application's
  or Spring Boot's bean, or fails with `NoSuchBeanDefinitionException`.
- **Contexa's OAuth2 plane is there in mode `FULL`, with either ownership.** Its authorization server, resource server
  and in-process token client now exist under `FULL` with `HOST_OWNED` too, and no longer under `SANDBOX` with
  `CONTEXA_OWNED`. In mode `SANDBOX` Contexa issues no tokens: an agent's requests are judged from the claims of the
  application's own tokens, and the console offers no registration of agents. Where the application sets
  `spring.security.oauth2.*`, Spring Boot builds those components from the application's settings.
- **Contexa no longer configures the application's `HttpSecurity`.** A configurer registered for every `HttpSecurity`
  in `spring.factories` added `oauth2ResourceServer(jwt())` to any chain that switched the resource server on without
  naming JWT, opaque tokens or a resolver, where a `JwtDecoder` bean existed. **Check:** such an application chain
  calls `.oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))` itself.
- **Contexa locks its own scheduled work only.** Every `@SchedulerLock` method of Contexa's classes takes its lock in
  `ctxa_shedlock` on Contexa's data source, through Contexa's lock provider, held as `contexaShedLockProvider` so that
  the application's lookups of a `LockProvider` by type never find it. Contexa no longer turns ShedLock on for the
  application: an `@SchedulerLock` method of the application is locked only where the application enables ShedLock
  itself, and an application with `@EnableSchedulerLock` alone does not get Contexa's provider. Where the application
  enables ShedLock itself, Contexa's lock is taken first, in Contexa's table, and ShedLock does not take a lock its
  thread already holds again. `contexa.scheduler.lock.default-lock-at-most-for` is not read: a lock whose annotation
  names no bound is held at most five minutes. **Check:** a deployment whose Contexa locks were in the application's
  lock table finds them in `ctxa_shedlock` after the upgrade, so during a rolling upgrade one run of the same task can
  overlap; Contexa's provider is replaced with a bean named `contexaShedLockProvider` (a `LockProvider` or a `HeldBean`
  of one).
- **Contexa no longer changes the options of the application's OpenAI and Anthropic chat models.** It sets the
  default options its calls need on instances of its own, copied from the application's beans; the beans keep the
  options the application gave them (an earlier version took the sampling values, Spring AI's default temperature among
  them, out of an Anthropic model's defaults for the Claude models that refuse them). A chat model Contexa cannot copy is
  called as it is, its default options untouched, and an ERROR names, once, the defaults of it the model does not take.
- **Standalone mode keeps Spring Boot's, Redisson's and Spring Kafka's Redis and Kafka auto-configurations.** Only
  Contexa's own (`io.contexa.*`) Redis and Kafka auto-configurations are left out in standalone mode. **Check:** an
  application that relied on Contexa to leave Spring Boot's Redis or Kafka configuration out excludes it itself.
- **Contexa's screens are written by a Thymeleaf engine of their own.** Spring Boot's Thymeleaf auto-configuration is
  left out of an application that does not use Thymeleaf itself: Contexa brought Thymeleaf to its class path, and the
  view resolver Spring Boot then configured took every view name before JSP. Contexa's engine is no bean, reads
  Contexa's `contexa/...` views only, always caches its templates and does not follow the application's
  `spring.thymeleaf.*`. The bean `contexaSeedTextDialect` no longer exists, and the console's dialects are no longer
  added to the application's Thymeleaf.
- **The bridge writes what it resolved under `ctxa.bridge.*` only.** It no longer writes into request attributes the
  application reads. **Check:** code that read Contexa's resolution reads the `ctxa.bridge.*` attributes
  (`BridgeRequestAttributes`).
- **The bridge keys a person's copy by the person's subject alone.** The key is `brg_` and the SHA-256 of
  `SUBJECT|<organization>|<subject>`; the way the bridge read the person is no longer part of it. A copy made under the
  former key is found by its subject and kept, so no further copy is made. Copies an earlier version split for one
  person are merged into the oldest at that person's next synchronisation (see the notes on how the application names
  its user).
- **The bridge reads the times the application states in one way.** A number or a text of digits is seconds since the
  epoch below 100,000,000,000 and milliseconds from it; ISO-8601 instants are read as well; the same for the security
  context and a token claim. An authentication time more than 60
  seconds ahead of the server's clock is left out of the decision and kept apart in the stamp
  (`ignoredFutureAuthenticationTime`). **Check:** an application that states times as `yyyyMMddHHmmss` digits converts
  them: read as milliseconds they lie in the 27th century, so such an authentication time is left out and such a
  delegation expiry never comes.
- **URL policies reach the application's paths in every combination.** A servlet filter behind the application's
  chain applies the URL policies to the requests a chain of the application takes, or no chain takes: a request no
  policy decides keeps the decision of the chain that took it, and a refusal answers 401 without a signed-in user and 403
  with one. The application's chain no longer needs `.access(customDynamicAuthorizationManager)`; a request that manager
  already decided is not decided again. The "Decision when no URL policy applies" of the system settings decides only
  the requests Contexa's own chains take, such as its main chain in mode `FULL`. **Check:** under `SANDBOX`, URL policies that refuse application paths now
  answer those paths with 401 or 403.
- **The address control covers every path by default.** The new setting `contexa.iam.admin.ip-access.url-patterns`
  (default `/*`) names its paths in every combination, and the control runs ahead of every security chain. Without rules
  it lets every request through; with an ALLOW rule in force only the addresses the allow list holds reach the paths it
  covers. Under `HOST_OWNED` it covered `/contexa/*` only. **Check:** set
  `contexa.iam.admin.ip-access.url-patterns=/contexa/*` to keep the former range.
- **Session tracking runs in every combination and writes nothing into the application's session.** The sessions of
  the application's users under `SANDBOX` are listed in the console and can be ended there. A request of a session the
  console ended: the console's own goes to `/contexa/admin/login`, a page of the application (a GET or HEAD that is no
  API call) is asked again at the same address, and anything else gets 401. The session attributes
  `_sessionExpireCheck` and `_sessionTrackTime` are no longer written.
- **The application's failed sign-ins no longer count against Contexa's accounts.** In every combination the sign-in
  attempt policy hears the application's sign-ins: a failed one is kept for the decisions and counted against its
  address, and touches no account of Contexa's of the same name, so an application user of an administrator's name no
  longer locks the administrator out. The sign-ins of Contexa's accounts (the console, and every sign-in under `FULL`
  with `CONTEXA_OWNED`) follow the account policy.
- **What the mode now decides, where the ownership decided it.** The verification-only step-up (`/contexa/step-up`) is
  there in `SANDBOX` only, with either ownership: it is gone from `FULL` with `HOST_OWNED` and new in `SANDBOX` with
  `CONTEXA_OWNED`. Contexa's `@PreAuthorize` on its own classes is evaluated in every combination, and the
  application's method security is not touched. Static resources stay outside every security chain in `FULL` only. With
  Contexa's database or Redis unreachable at the start, or `contexa.autonomous.enabled` not `true`, `SANDBOX` starts
  without Contexa and says why at ERROR, and `FULL` refuses to start. Contexa's database stays out of the application's
  health unless it is the application's database too, as `contexa.datasource.isolation.contexa-owned-application`
  says; left unset, that setting is `true` only in `FULL` where the application names no database of its own or the same
  one as Contexa.
- **Mail and one-time codes follow one rule in every combination.** Contexa mails through the application's
  `JavaMailSender` where it has exactly one, else through a sender it builds from `spring.mail.*` for itself, which is no
  bean. The magic-link handler exists in `FULL` only. A code goes to the address of a Contexa account for a request of
  the console and for every request under `FULL` with `CONTEXA_OWNED`, and to the application's user otherwise.
- **Contexa's servlet filters behind the security chain run in one slot.** One registration,
  `contexaFilterSlotRegistration` (filter name `contexaFilterSlot`), is mapped after every other filter of the servlet
  context, whatever their order (the servlet API's "match after"; its order is `Ordered.LOWEST_PRECEDENCE`), and runs
  them in a fixed order: the bridge, the CHALLENGE, the BLOCK and ESCALATE, the guard of Contexa's pages for the
  signed-in user, the URL policies, the session tracking. The application's filters, its own sign-in among them, have
  all run when Contexa decides, so a user the application makes known in a filter of its own is seen on every path,
  whatever order that filter has. The CHALLENGE, BLOCK and ESCALATE filters and the guard run there in `SANDBOX` only;
  the others in every combination. Each keeps a registration bean of its own, which the servlet container does not map;
  `setEnabled(false)` on it still switches the filter off. Ahead of the security chain stay the address control (order
  − 2), the answer to a refused `@Protectable` call (order − 1) and the clean-up of the sign-in attempts
  (`Ordered.HIGHEST_PRECEDENCE`). **Check:** a servlet filter of the application that ran after Contexa's former
  filters now runs before all of them; a filter of the application that answers a request itself without calling the
  rest of the chain answers it before Contexa decides on it. A filter of the application mapped with "match after" too
  runs before or after the slot in the order of registration.
- **Start-up and runtime messages changed.** `[Contexa] HOST_OWNED mode: no SecurityFilterChain is declared by the
  application, ...` is now `[Contexa] SANDBOX mode: the application declares users of its own and no
  SecurityFilterChain, ...`. `[Contexa] CONTEXA_OWNED: the application declares the user store(s) ...` is now
  `[Contexa] FULL mode with CONTEXA_OWNED: ...` and appears in that combination only. `[Contexa] HOST_OWNED: the
  application sets the signed-in user after Spring Security's filters ...` is now `[Contexa] SANDBOX mode: ...`. The
  refusal of a mode and an ownership that disagree is gone, and the refusal of an application chain under `FULL` reads
  as above. **Check:** update log alerts that match the former texts.
- **Classes and beans named after the former meaning of the ownership are renamed.** Only
  `HostOwnedSecurityChainDiagnostics` (bean `hostOwnedSecurityChainDiagnostics`) was in 0.1.1; the other former names
  were in development builds of `main` only. `ContexaOwnedDataSourceAutoConfiguration` keeps its name, as does the
  setting `contexa-owned-application` it goes with. **Check:** replace the former names in `spring.autoconfigure.exclude`,
  in beans that replace Contexa's by name, and in code that refers to the classes.

  | Former name | New name |
  |---|---|
  | `io.contexa.autoconfigure.identity.HostOwnedStepUpAutoConfiguration` (auto-configuration) | `io.contexa.autoconfigure.identity.SandboxStepUpAutoConfiguration` |
  | `io.contexa.autoconfigure.iam.admin.HostOwnedAdminConsoleAutoConfiguration` (auto-configuration) | `io.contexa.autoconfigure.iam.admin.IamAdminRealmAutoConfiguration` |
  | `io.contexa.autoconfigure.ai.HostOwnedDiagnosticsConfiguration` | `io.contexa.autoconfigure.ai.SandboxDiagnosticsConfiguration` |
  | `io.contexa.autoconfigure.ai.HostOwnedHealthConfiguration` | `io.contexa.autoconfigure.ai.HostHealthConfiguration` |
  | `io.contexa.autoconfigure.ai.HostOwnedEnforcementOrder` | `io.contexa.autoconfigure.ai.ContexaServletFilterOrder` |
  | `io.contexa.autoconfigure.ai.HostOwnedSecurityChainDiagnostics` | `io.contexa.autoconfigure.ai.SandboxSecurityChainDiagnostics` |
  | `io.contexa.autoconfigure.iam.IamInfrastructureContexaOwnedConfiguration` | `io.contexa.autoconfigure.iam.IamFullModeInfrastructureConfiguration` |
  | `io.contexa.autoconfigure.iam.IamSecurityCoreContexaOwnedConfiguration` | `io.contexa.autoconfigure.iam.IamSignInAttemptConfiguration` |
  | `io.contexa.autoconfigure.iam.IamSecurityAutoConfiguration.ContexaOwnedMethodSecurityConfiguration` | `io.contexa.autoconfigure.iam.IamSecurityAutoConfiguration.ContexaScopedMethodSecurityConfiguration` |
  | `io.contexa.autoconfigure.iam.admin.IamAdminSessionContexaOwnedConfiguration` | `io.contexa.autoconfigure.iam.admin.IamAdminSessionTrackingConfiguration` |
  | `io.contexa.autoconfigure.iam.admin.HostOwnedConsoleModelAdvice` | `io.contexa.autoconfigure.iam.admin.ConsoleLogoutModelAdvice` |
  | `io.contexa.autoconfigure.identity.IdentitySecurityCoreContexaOwnedConfiguration` | `io.contexa.autoconfigure.identity.IdentitySignInConfiguration` |
  | `io.contexa.autoconfigure.identity.IdentityServiceContexaOwnedConfiguration` | `io.contexa.autoconfigure.identity.IdentityMfaServiceConfiguration` |
  | `io.contexa.contexacommon.security.HostOwnedIdentityNotice` | `io.contexa.contexacommon.security.SandboxIdentityNotice` |
  | `io.contexa.contexaidentity.security.zerotrust.HostOwnedStepUp` | `io.contexa.contexaidentity.security.zerotrust.SandboxStepUp` |
  | `io.contexa.contexaidentity.security.zerotrust.HostOwnedUserPathGuard` | `io.contexa.contexaidentity.security.zerotrust.SandboxUserPathGuard` |
  | `io.contexa.contexaidentity.security.zerotrust.HostOwnedSignInListener` | `io.contexa.contexaidentity.security.zerotrust.SandboxSignInListener` |
  | `io.contexa.contexaidentity.security.zerotrust.HostOwnedSignInFailureListener` | `io.contexa.contexaidentity.security.zerotrust.SandboxSignInFailureListener` |
  | `io.contexa.contexaidentity.security.zerotrust.ContexaOwnedSignInListener` | `io.contexa.contexaidentity.security.zerotrust.MainChainSignInListener` |
  | `io.contexa.contexaidentity.security.zerotrust.stepup.HostOwnedStepUpService` | `io.contexa.contexaidentity.security.zerotrust.stepup.SandboxStepUpService` |
  | `io.contexa.contexaidentity.security.zerotrust.stepup.HostOwnedStepUpController` | `io.contexa.contexaidentity.security.zerotrust.stepup.SandboxStepUpController` |
  | `LoginController.HOST_OWNED_LOGIN_PROCESSING_URL` | `LoginController.ADMIN_FLOW_LOGIN_PROCESSING_URL` |
  | `ZeroTrustChallengeFilter.setHostOwnedStepUp`, `ZeroTrustAccessControlFilter.setHostOwnedStepUp` | `setSandboxStepUp` |
  | bean `hostOwnedSecurityChainDiagnostics` (0.1.1), `contexaHostOwnedSecurityChainDiagnostics` | bean `contexaSandboxSecurityChainDiagnostics` |
  | bean `contexaHostOwnedStepUpService` | bean `contexaSandboxStepUpService` |
  | bean `contexaHostOwnedStepUpController` | bean `contexaSandboxStepUpController` |
  | bean `contexaHostOwnedSignInListener` | bean `contexaSandboxSignInListener` |
  | bean `contexaHostOwnedSignInFailureListener` | bean `contexaSandboxSignInFailureListener` |
  | bean `contexaHostOwnedUserPathGuardRegistration`, filter `contexaHostOwnedUserPathGuard` | bean `contexaSandboxUserPathGuardRegistration`, filter `contexaSandboxUserPathGuard` |
  | bean `contexaHostOwnedConsoleModelAdvice` | bean `contexaConsoleLogoutModelAdvice` |
  | bean `contexaOwnedSignInListener` | bean `contexaMainChainSignInListener` |

### Security

- **An answered CHALLENGE no longer shortens what a model's CHALLENGE holds for the other sessions.** When one session
  answered the second step while a short CHALLENGE no model decided (the technical fallback of 60 seconds) was in force,
  the hold that keeps the sessions which did not answer stopped was replaced by that short one: about a minute later a
  session that never answered, or a new sign-in, was served while the model's CHALLENGE still had most of its 30 minutes.
  An earlier hold that outlasts the CHALLENGE in force is now kept, and the answering session is added to it (in memory
  and in Redis).

- **Where Contexa owns the sign-in (FULL), Contexa's sign-in reads Contexa's own user store, whatever user stores the
  application declares.** With exactly one store of the application's (or one marked `@Primary`) the form, code, passkey
  and REST sign-ins read that store: its user with the right password got HTTP 500 and Contexa's administrator, who is
  not in it, got 401 and could not reach the console. The application's users are now refused as any name nobody holds
  is, and the administrator signs in; the application's beans and its own sign-in are not touched. **Check:** users the
  application meant to sign in to Contexa's screens through its own store must be accounts of Contexa.
- **A Redis that is emptied while the application runs no longer lets a blocked user through.** In the distributed mode a Redis restarted without its data, flushed or replaced lost every BLOCK flag, and the blocked users' calls passed until a model decided on them again. The restorer that writes the blocks the database holds in force back into the store (`ctxa_blocked_user`) ran only when the application started; it now also looks again every 15 seconds while decisions are enforced, and at once when Redis answers again after an outage a request met. It writes only the flags that are absent, takes back a flag whose block an administrator released while it was being written, and makes no look in standalone (the memory of the server ends with it) or where decisions are not enforced. The list of blocks in force is now read in one statement instead of one statement for each user. A CHALLENGE and a learning quarantine have no record and are not restored: a user whose CHALLENGE was in the emptied Redis is not challenged until a model decides on them again, and stays unchallenged when that decision allows them.

- **Contexa's Kafka topics are named for the application.** In the distributed mode every topic Contexa makes, writes and reads is now `ctxa.<spring.application.name>.` and the name it had (`order-service`: `ctxa.order-service.security.events.authentication.success`, `ctxa.order-service.security-events-dlq`; without a name `ctxa.security.events.authentication.success`), so no topic of Contexa has a name another application on the cluster may use (`security-events`, `network-events`, `threat-indicators`, and the consumer's subscription to every `security.events.*`), and applications with different names share none, while the servers of one application share theirs; in a topic a character of the name other than `a-z`, `0-9` and `-` is written as `_` and the hex of its bytes (`my_app` gives `ctxa.my_5fapp.`). A name set in `contexa.security.kafka.topic.*` is used exactly as it is set, and the topic made at start now has that name.
  **Check:** the topics change name on upgrade and what was not yet read on the old ones is not moved to the new ones; to keep a name, set it, for example `contexa.security.kafka.topic.dlq=security-events-dlq`. The event topics (`security.events.<category>.<type>`) have no setting of their name.

- **Contexa makes only the Kafka topics it uses.** In the distributed mode, the ten topics that nothing wrote to or read (`auth-events-critical`, `auth-events-contextual`, `auth-events-general`, `security-authorization-events`, `security-incident-events`, `security-audit-events`, `security-events`, `threat-indicators`, `network-events`, `soar-action-events`) are no longer made at start, so they no longer stay on a cluster other applications share; the topics of the security events and the dead letters are made as before, and the dead letters have the name set in `contexa.security.kafka.topic.dlq` as it is set. A name set for one of the other topics makes no topic. The `kafka-init` service of `docker-compose.yml`, which made topics Contexa does not use, is removed. **Check:** `kafka-topics --list` on a new installation shows the three `ctxa.<application>.security.events.*` topics and the dead letters only; topics made by an earlier version stay until you delete them.

- **Where Contexa owns the sign-in (FULL), a path no URL policy names now needs a signed-in user** (before, everyone
  passed); Contexa's own sign-in stays open. An existing installation keeps the decision its settings row holds (PERMIT,
  the former default, unless an operator changed it); the system settings screen chooses either.

- **The decision for a path no URL policy names is stored only when an operator chooses it.** A new installation holds
  none, so `contexa.policy.no-matching-url-policy-decision` applies to it (a settings row the seed wrote used to override
  the setting) and a signed-in user is the default. **Check:** an existing installation keeps the value its row holds, and
  an upgrade changes none, because a stored PERMIT may be the former default of the column and not a choice. Where
  Contexa owns the sign-in (FULL) such an installation stays open for those paths and says so at start; to close them,
  choose "Decision when no URL policy applies" on the system settings screen.

- **A REST sign-in kept in the session gets a new session id, and the limit of sessions counts it.** A `rest(...)`
  flow with the session state signs in through Contexa's own filter, and that filter did not apply the session strategy
  of its chain as Spring Security's sign-in filters do. The session kept the id the browser came with, so a session
  someone had planted in that browser was signed in with the user's (session fixation), and
  `sessionManagement(session -> session.maximumSessions(n))` did not count the sign-in. The filter now applies the
  strategy before the sign-in is kept: a new session id, the limit of sessions, and a new CSRF token as after a form
  sign-in, so a page reads its token again after the sign-in. A sign-in the limit refuses
  (`maxSessionsPreventsLogin(true)`) is answered 401 and is not counted as a wrong password. A flow with the token
  state keeps no sign-in in the session and is unchanged. **Check:** on a `rest(...)` flow with `.session(...)`, the
  `JSESSIONID` after `POST /api/login` differs from the one before; with `maximumSessions(1)` the first browser reads
  "This session has been expired" after the same account signs in from a second.
- **An MFA sign-in that ends at the first step gets a new session id, and the limit of sessions counts it.** When no
  second factor is asked (the user's MFA is off, an agent account, a decision of the flow's policy provider), the first
  step completes the sign-in, and no filter of Spring Security handles it: with the session state it kept the session
  id the browser came with and was not counted by `maximumSessions`. A sign-in that goes on to a factor was not
  affected, since the filter of its last factor applies the strategy. The first step now applies the session strategy
  of its chain when it completes the sign-in, and a refusal of the limit is answered as a failed sign-in (401) and not
  counted as a wrong password. **Check:** with the session state and a user who needs no second factor, the
  `JSESSIONID` after `POST /mfa/login` differs from the one before.
- **A passkey sign-in kept in the session gets a new session id, and the limit of sessions counts it.** Spring
  Security's passkey configurer builds its sign-in filter without the session strategy its other sign-in filters get.
  A sign-in by passkey, alone or as the factor of an MFA flow, kept the session id the browser came with, and
  `maximumSessions` never counted it: the principal of a passkey sign-in is another object at every sign-in, so the
  registry of sessions could not tell that two sessions are one person's. A flow with the session state now gives the
  filter the strategy of its chain, and the strategy receives the sign-in under the person's entry of the user store,
  as the other sign-ins of the chain carry it. **Check:** with the session state, the `JSESSIONID` after a passkey
  sign-in differs from the one before; with `maximumSessions(1)` the first browser's session ends when the same
  account signs in by passkey from a second.
- **A form login of Spring Security no longer stands beside an MFA flow.** `http.formLogin(...)` written in the global
  customizer, or in a `rawHttp` of the flow, stayed in the chain of an MFA flow as a second password sign-in: a POST
  of the password to its address (`/login`, or the `loginPage` it names) signed the user in without the factors.
  A single form flow already put its own in its place. It is now taken out of an MFA chain before the chain is built,
  and the start logs a warning that says where its settings belong:
  `mfa(mfa -> mfa.primaryAuthentication(auth -> auth.formLogin(form -> form.loginPage(...))))`. Other sign-ins an
  application adds in the global customizer, such as `httpBasic()`, stay as the application wrote them and sign in
  as Spring Security defines them, in an MFA chain too. **Check:** with `http.formLogin(form -> form.loginPage("/signin"))`
  in `global(...)` and an MFA flow, `POST /signin` with a right password does not sign in, and the log of the start
  has one warning that names the flow.
- **A session signed in with a passkey alone stays the user's for what Contexa keeps by name.** On every request of a
  session Contexa may replace the authentication with one whose authorities follow the decision in force, and that
  replacement worked the user's name out from the principal alone. The principal of a sign-in by passkey alone is a
  user entity that is no `UserDetails`, so the name became that object's string
  (`ImmutablePublicKeyCredentialUserEntity@58f01ced`), different at every sign-in, and from the second request on the
  session was read under it: a decision reached for the user after the sign-in (BLOCK, CHALLENGE), the tracking of the
  user's sessions and a forced sign-out no longer met that session, and `Authentication.getName()` gave the
  application that string. The replacement now keeps the name of the authentication it stands in for. Form, MFA and
  OAuth2 sign-ins were not affected, and the token state already kept the name. **Check:** after a sign-in by passkey
  alone with the session state, a page of the application that prints `Authentication.getName()` prints the user's
  name on every request.

- **A limit of sessions per user is enforced for Contexa's accounts.** `sessionManagement(session ->
  session.maximumSessions(1))` set no limit: Spring Security counts the sessions of a user by its principal, each
  sign-in reads the account anew, and the principal of a Contexa account had no `equals` and `hashCode`, so every
  sign-in was a user of its own and no second session was ever found to end. Two principals of one account are now
  the same principal (as with Spring Security's `User`). The classes kept in a session keep their serial version, so a
  session stored by an earlier version is still read. **Check:** with a limit of one, the same account signs in from a
  second browser and the first browser's next request is answered "This session has been expired", in a form flow and
  in an MFA flow with the session state; before, both browsers stayed signed in.

- **A mail code signs in once, also when requests present it together, and a person's sign-ins that arrive together end
  each other as the limit says.** Two faults that showed only under concurrency, found by starting an application and
  signing one account in from many clients at once. The mail code was read and then deleted without asking whether the
  delete had removed anything, so every request that read it before the first delete passed: one code signed in 2 of 2,
  20 of 20 and 68 of 1000 clients of one account. The delete now decides, and the request whose delete removed the row is
  the only one that has the code. And a new sign-in read the person's earlier sign-ins, ended them and stored itself
  without anything holding the three steps together, so sign-ins of one person that completed together each found
  nothing to end and all stayed: with one sign-in allowed (`contexa.auth.allow-multiple-logins=false`, the default), 13 or
  14 of 20 stayed signed in. A new sign-in now takes a lock of the database on the person
  (`pg_advisory_xact_lock`) for the transaction that ends the earlier ones and stores it, so the next sign-in of that
  person waits and finds this one; sign-ins of different people do not wait for each other. **Check:** one account,
  20 clients past the password, the one code sent by all at once: one is signed in and 19 get 401; 20 sessions of one
  account each with a code of its own, sent at once: 20 complete and one stays signed in; 1000 different accounts at
  once all complete.

- **A call from a changed context waits for no verdict, and a sensitive resource is not let out to it before one.** A call
  from another session, address or browser than the one the user's decision was reached for goes on while it is analysed,
  as a protected call is meant to; the decision applies from the next request. What bounds the cost of this is the limit of
  new contexts: a person may ask for six decisions of a new context in a minute (`contexa.security.zerotrust.analysis.new-context-limit.decisions`, 0 sets no limit),
  and past them the call is refused with a CHALLENGE of its own and the model is not asked. A context takes one place for
  one question, which is that context against the decision on record when it was asked: the calls of one context at once
  take one place, and two contexts used turn about take a place at each switch, because a verdict that lands is another
  decision. A call for a resource declared `SENSITIVE` from a changed context that has no decision yet is the case that
  must not go on: a stolen session used from elsewhere is this call, and a verdict after the response comes after its
  data. It is turned away at once with "analysing, come back in a few seconds" (429 and `Retry-After: 5`, as for every request the engine had no time to analyse; a browser gets
  the analysis page), no thread waits for the model, and the analysis of that context is started once however many calls
  are turned away. The call after the verdict is answered by it: ALLOW lets it through, a BLOCK or a CHALLENGE stops it.
  A general resource, a sensitive resource from the context on record, and a user with nothing on record are not held.
  **Check:** a moved cookie asking for a sensitive resource gets 429 in well under a second with the model down or slow,
  and 200 after an ALLOW for its context; the same cookie asking for a general resource is let through at once; a person
  who switches between two browsers more than six times in a minute is challenged, and the model is asked no more.

- **An OAuth2 token generator of your own no longer takes Contexa's token checks away.** The authorization server asks a
  token customizer only from the generator it builds itself, so an application that declared an `OAuth2TokenGenerator`
  bean issued its tokens without any of Contexa's checks, and without a word at the start: a suspended agent got its
  token, the renewal of a person's token was not checked against the account, and a token exchange could outlive the
  token it exchanged. Contexa's checks now run in front of the application's generator, on the token about to be
  issued, so a refusal ends the issuance before the generator does anything. A JWT the generator signed with a key of the
  authorization server gets the claims the checks write where it has none of its own (`client_id`, `roles`, the login
  facts, the delegation), and an exchanged token ends no later than the token it exchanges; such a token is signed again,
  once, with the authorization server's encoder, only when its claims or lifetime had to change, and when that fails the
  token is not issued. Whether a token is the server's is told by its signature, checked as the resource server checks it,
  and not by whether its header names a key. A generator that signs with a key of its own, one the authorization server
  does not hold, gets its tokens back as it issued them, byte for byte: Contexa's resource server cannot verify such a
  token and does not accept it, and the claims Contexa writes and the limit on the lifetime of an exchanged token are not
  put on it; Contexa's refusals still come before the generator, and the log carries one warning, once in the process, at
  the first such token. The start also logs one INFO line naming the generator. Where Contexa's checks are not
  there to put in front (the application took the place of Contexa's token customizer with a bean named
  `contexaTokenCustomizer`), the generator is used as it is and the start logs a warning that nothing checks its tokens.
  **Check:** tokens of an application's own generator are now refused for a suspended agent (`unauthorized_client`) and
  while the agent registry cannot be read (`temporarily_unavailable`); its JWTs signed with a key of the authorization
  server carry `client_id` and the other claims Contexa writes; a token signed with a key of the generator's own, and a
  token that is no JWT (a reference token), are checked but get no claims added.
- **A token customizer of your own can no longer lengthen an exchanged token beyond the token it exchanges.** Contexa
  ends an exchanged token no later than the token it exchanges, but it did so before the application's customizers ran,
  so a customizer that set a later expiry took the limit away. The limit now holds after the application's customizers:
  they may shorten the token, or lengthen it up to the end of the token exchanged. Tokens of any other grant keep the
  lifetime the application gave them.
- **A failing agent registry no longer lets an agent's token exchange skip the delegation a person revoked.** The lookup
  of an agent by its client and the lookup of the tenant of its client ended as "no agent" and "no tenant" when the
  registry failed or did not answer in time, so an exchange read the client as no agent and skipped the check for a
  delegation the person had revoked, or looked the agent up in the wrong tenant, also when the suspension of the client
  had been read a moment before. Both lookups now end as "cannot be read": the token endpoint answers
  `temporarily_unavailable` (also in the report-only mode, which lets a revoked delegation through but not a registry
  that cannot be read), and the resource server answers 401 to a client's own token whose agent it cannot read, with one
  error line per client a minute and nothing of the cause in the answer. A person's sign-in and tokens issued to the
  internal client never ask the registry. **Check:** an `AgentClientDirectory` of your own throws
  `AgentClientStatusUnavailableException` from `activeAgentForClient`, `activeAgentForAccount` and `tenantOfClient`
  when it cannot answer, instead of returning an empty answer. The stamp the bridge reads from a request that already
  passed is unchanged: it leaves a client the registry cannot answer about unnamed and does not fail the request.
- **A token customizer of your own no longer takes Contexa's token checks away.** The authorization server takes exactly
  one `OAuth2TokenCustomizer<JwtEncodingContext>` bean and Contexa registered its own only when the application had no
  customizer (of any token type), so an application that declared one lost the refusal of a suspended agent's token,
  the account check at the renewal of a person's token and the rules of a token exchange (scope, lifetime, no exchange of
  an exchanged token), without a word. Contexa's checks now always run first, and the application's customizers (any
  number, in their `@Order`) run after them: what they add to the claims is kept, a refusal of Contexa's ends the issuance
  before they run, and one INFO line at the start says that they were composed. **Check:** the application's customizer
  beans keep their names but are no longer beans of that type (the server finds only Contexa's composed one), so code that
  injects one of them by that type gets the composed customizer; a bean you name `contexaTokenCustomizer` still replaces
  Contexa's whole, checks included, as before.
- **A failing agent registry no longer lifts the suspension of an agent.** When the registry could not be read (its store
  failed, did not answer in time, or all workers of the request path were held), the lookup of a suspension ended as "not
  suspended", so the tokens of a suspended agent were issued and accepted for as long as the outage lasted. The lookup now
  ends as "cannot be read", and the token endpoint answers a client's token request (its own, an exchange, a refresh) with
  `temporarily_unavailable` and the resource server answers a bearer token issued to that client with 401, without a word
  of the cause; the registry says why in one error line per client a minute, naming the client. A person's token issued to
  the internal client (Contexa's own sign-in) never asks the registry, so an outage does not touch it. **Check:** an
  `AgentClientDirectory` of your own throws `AgentClientStatusUnavailableException` from `suspendedAgentClient` when it
  cannot answer, instead of returning `false`; tokens of other registered clients are refused with the same answers until
  the registry answers again.
- **An MFA sign-in or request that fails inside no longer tells the client what failed.** When the processing after a
  successful MFA sign-in failed, the API answer carried the person's name, the failing step, the exception's class and
  message and the MFA session's identifier, and a request of the MFA flow that failed while it was processed carried
  the exception's type and message. Both now answer in general words that the sign-in or the request could not be
  completed; the details are in the log, and the log line of the failed sign-in now also names the MFA session and its
  state. The status codes and the `error` codes (`MFA_POST_SUCCESS_PIPELINE_FAILED`, `REQUEST_PROCESSING_ERROR`,
  `MFA_PROCESSING_ERROR`) are as they were. **Check:** a client that read `userId`, `causeType`, `causeMessage`,
  `mfaSessionId`, `mfaState` or `failedStage` from the answer of a failed MFA sign-in, or `errorType` or
  `errorMessage` from the answer of a failed MFA request, no longer gets them, and the `message` of a failed MFA
  sign-in no longer names the failing step; read the log instead.

- **The answers of the MFA flow to a state or a request it has no step for no longer name them.** A verified factor
  that left the flow in a state no step follows was answered with `Unexpected state: ` and the state's name, a flow
  found in a terminal state that has no answer with `Unknown terminal state: ` and the state, and a request of a kind the
  flow does not take with `Unsupported request type: ` and the kind's description. They now answer in general words;
  the state or the kind, the person and the MFA session are in the log. The status codes, the `error` codes
  (`MFA_PROCESSING_ERROR`, `UNKNOWN_STATE`, `UNSUPPORTED_REQUEST`) and the fields of the answers are as they were.
  **Check:** a client that matched on the text of the `message` of these answers must match on the `error` code.

- **The console's API no longer answers a fault of the server with the exception's text.** Resolving or deleting a
  block record, an agent learning action and the three generations of condition templates answered 500 with the
  exception's message (in the `error` field), which can name a connection, a statement or a class. They now answer that
  the action could not be completed and to see the server log, where the exception is kept as before. The status codes
  and the fields of the answers are as they were, and so are the answers to what the application refuses on purpose (a
  record that is not there or is in force, an administrator who may not do it, a form left incomplete). **Check:** a
  client that read the cause from the `error` of one of these 500 answers must read the server log instead.

- **The console no longer shows an administrator the text of a fault of the server.** When a save, a delete or a refresh
  failed inside, many pages and answers of the console carried the exception's own text, which can name a statement,
  a constraint or a class: a role that an account still holds was refused with the foreign key of the database, for
  example. This held for the users, groups, roles, permissions and role hierarchies, the policies and the policy center,
  the resources, the access center, the block list, the IP rules, the sessions, the agents, the password policy and the
  system settings. What the console refuses on purpose (a name taken, a record that is not there, a state that does not
  allow it, the last administrator, the policies a new one conflicts with, an agent that is not known) is told in its own
  words as before. Any other exception is told as "The action could not be completed. See the server log." and kept
  with its stack in the log. The status of each answer and the attribute or field that carries the text are as they
  were. **Check:** a script or a person that read the cause from one of these pages or answers reads the server log
  instead; where a page puts the text after a sentence of its own ("Failed to delete: ..."), the sentence stays and the
  general sentence follows it.

- **The policy center, the resource workbench and a value no enum has follow the same rule.** The answers of the
  creation of a policy from the center, of a quick policy, of a batch of policies, of the migration and the cleanup of
  policy expressions, of the rollback of a policy and of the batch definition of resources put the exception's own text
  in the answer; they now tell an action that could not be completed unless the services refused on purpose, and the
  exception is in the log. A filter or form value that is no constant of an enum (a status or an effect `BOGUS`) was
  answered with the JDK's "No enum constant" and the enum's class, on the console's pages and in the 400 of its API; it
  is now an invalid request parameter, with the 400 and the fields it had, or on the pages and answers named above an
  action that could not be completed, and the operators read the text in the log.

- **A session an older node tracked after the references were introduced is turned into its reference when the
  console reads the sessions.** The tracked sessions that a database kept under the value their cookie carries were
  moved to their references once, when the application started. In a rolling upgrade a node not yet upgraded goes on
  writing the cookie's value after that, so such a row stayed until the next start: it was listed under its
  reference, but ending it from the console did nothing, because the console looks the session up by the reference
  and the row was stored by the raw value. The list, the export and the ending of a session now first turn the rows of
  the raw value into references (a row forced out stays forced out, and two nodes doing it at once leave one row),
  and a move that fails stops none of them. The list and the export never showed the raw value and still do not. No
  setting is added. **Check:** a session served by a node that is not yet upgraded is ended on that node only once it
  is upgraded, since that node looks the session up by the raw value the console no longer keeps.
- **Requests of one agent that arrive together mail the person once.** The person accountable for an agent is mailed
  once while one of the agent's confirmations waits, and the agent's other requests are told on the console only; but
  the store was asked whether another confirmation waited and then saved the new one as two steps, so the first
  requests of an agent that arrived together each found the agent alone and each mailed the person (an agent could
  send as many mails as it could send requests at once). The store now saves the confirmation and answers whether
  another waited in one step, in memory and in the database alike (the database puts the saves of one agent's
  confirmations in an order with a lock of its own, taken inside the transaction of the save): of requests that arrive
  together exactly one is mailed and the others reach the console. A store written for the application keeps working
  with the old two steps unless it overrides `AgentConfirmationStore.saveNotingWaiting`. No setting is added.
- **Two administrators can no longer take each other's role at the same moment.** The console kept its last
  administrator by reading whether another one remained, so two administrators who each took the other's
  `ROLE_ADMIN` (in the user's page, in the access center, or by deleting each other) in the same moment each read the
  other as still there, both changes went through and the console was left with none. Every change of who administers
  the console now takes one lock first, the rows of the roles, held to the end of its transaction, and reads the
  administrators only after the change before it: the second change waits, then is refused with 409 like a change of
  the only administrator. No setting is added.
- **A role, a group or the role hierarchy can no longer be edited to take the console's last administrator.** Renaming
  or deleting the role that gives `ROLE_ADMIN` (or the role a hierarchy line places over it), taking that role from a
  group in the group's page or in the access center, deleting the group, and rewriting, deleting or switching off the
  hierarchy line all took `ROLE_ADMIN` from the last administrator without a word, as a change of the user already was
  refused. Each is now refused with 409 and the accounts that would lose the role named, on the page the edit came from
  (the access center answers `success: false` with the reason), and nothing of it is kept; a changed hierarchy is read
  as it would stand, before the console runs on it. An edit that leaves another administrator, and an edit of what the
  administrator does not hold, go through as before. **Check:** before renaming or removing the administrators' role,
  give `ROLE_ADMIN` to a second account.
- **Applications that share one Redis and one Kafka no longer read each other's state.** Redis keys carried no application, and every Contexa consumer joined the one consumer group `security-plane-consumer`. A BLOCK that one application put on a user was read by another application as its own (`403 ACCOUNT_BLOCKED` for a user it never blocked), and the consumers of the two applications shared the partitions of the security-event topics, so the events of one application were analysed by the other's consumer, model and database. An application with a `spring.application.name` now keeps everything Contexa writes to Redis (keys, the patterns it scans, locks, the channels of the block signal, the policy reload, the cache and the approvals, and the stored MFA flows) under `ctxa:<name>:` before the key it always had. Its consumer group is `security-plane-consumer.<name>`, every event it publishes carries the header `ctxa-app` with its name, and its consumer analyses only the events that carry its own name; the offset of an event of another application moves on at once, and the events skipped are counted (`other_application_events_skipped`). The servers of one application (the same name) share all of it as before. The name is lower case; a character other than `a-z`, `0-9`, `.`, `_` and `-` is written as `~` and the hex of its bytes, and a name longer than 48 characters is cut and ends in a digest. An application without a name keeps the keys and the group it had, and in the distributed mode it is told at the start, at INFO, to set `spring.application.name` when its Redis or Kafka is shared. **Check:** give each application that shares a Redis or a Kafka its own `spring.application.name`. An application that has one reads and writes new keys after the upgrade: its decisions, sessions, step-up codes and MFA flows start anew (the old keys expire or stay unread), and each learned baseline is copied from the old key to the new one the first time it is read (the old key is left, and removing a user's data removes both). A BLOCK and a learning quarantine have no expiry, so they are not left behind under the old keys, which another application sharing the Redis may have written: when an application that has a name starts, before the web server takes a request, it writes every block its own database holds in force (every recorded block that is not resolved) again as a BLOCK under its new keys, where there is none, and adds the scopes quarantined under the old key to its own, once (a scope an operator releases afterwards stays released). Nothing is copied from the old BLOCK keys. If the database or the Redis cannot be reached at that start, the application starts all the same, `Restrictions could not be restored` is logged at ERROR, and the write is tried again for about four minutes and then reported once more: until it succeeds a user whose block is only in the database is not stopped, so look for that line in the log of the first start. The BLOCK of an agent has no record in the database to write it from and is not written again. The consumer group changes its name, so the new group starts at the beginning of the topics, and events published before the upgrade carry no name and are skipped by an application that has one. Servers of one application that run different versions during the upgrade do not see each other's state.
- **A restart no longer lifts a BLOCK that the database holds in force.** A BLOCK has no expiry, but the store that holds
  it can lose it: the memory of a standalone server ends with the server, and a Redis that was emptied or replaced has no
  flags. The block was then only in the database (`ctxa_blocked_user`) and the user went on. Every application, in
  standalone or distributed mode and with or without a `spring.application.name`, now writes again at its start, before
  the web server takes a request, each block its own database holds in force (every recorded block that is not
  resolved) where the store has none. A block an administrator released is not written, a flag the store still has is
  left as it is, and without a record of blocks (no `contexa-iam`) nothing is written. If the database cannot be reached
  the application starts all the same, `Restrictions could not be restored` is logged at ERROR and the write is tried
  again for about four minutes. **Check:** in standalone a restart still ends a CHALLENGE, an ESCALATE and the ALLOW held
  for a user, the learning quarantine and the rest of what is kept in memory, and a BLOCK nothing recorded (an agent's,
  or any BLOCK without `contexa-iam`); the start says so at WARN. A user blocked before the restart is blocked after it
  when the line `Restrictions without an expiry were restored` is logged at INFO.
- **A role, permission or action name no longer changes the condition it is written into.** A policy condition wrote
  names into SpEL as they were, so a quote in a name ended its literal: `O'Neil` made a condition that broke the save
  (500), and `X') or true or hasAuthority('Y` made one that was always true. Every condition built from a role, a
  permission, a CRUD action, an AI action or a template value now writes the name as one literal, its quotes doubled,
  and asks for exactly that name; the policy matrix, impact analysis, duplicate check, editing of a policy and the
  affected-policy warnings read such a name back as it is. Stored conditions are not changed, and a name with no quote
  is written as before. **Check:** a CRUD action or a template value carrying SpEL is now saved as an inert value instead
  of being refused.
- **A locked or disabled account no longer signs in by e-mail code or with a passkey.** Spring's one-time token and passkey providers took the account the code or the key named as it was, so a locked or disabled account signed in by code alone (`.ott()`) and the sign-in's success then lifted the lock. Both now refuse such an account as the password does, alone and as a step of the MFA flow, and a refused attempt leaves the lock as it was. No code is made or mailed for such an account, and the answer to asking is the one any other name gets. A lock in force therefore also stops a step-up by code until it ends.
- **A sign-out that carries only the access token now ends it.** With the HEADER transport a `POST /logout` with the `Authorization` header alone was answered `LOGGED_OUT` while the access token and its refresh token went on working. The sign-out now ends the authorization the authorization service finds for that token, both of its tokens. A token that is no live one of the server ends nothing and is answered as before.
- **A person's token is exchanged by the rules of its renewal.** With token exchange on, an agent exchanged the token of a person under a BLOCK, CHALLENGE or ESCALATE, or of a locked or disabled account, and the exchanged token answered in the person's name. The exchange is now refused as the renewal is: `access_denied` while a decision in force stops the person (whatever it asks, since the agent cannot answer a challenge in the person's place), `invalid_grant` for an account that is gone, disabled or locked. In the report-only mode the decision does not refuse it, as it does not refuse the renewal.
- **An exchanged token gets no scope the exchanged token does not hold.** Spring checked the scopes an exchange asks for against the client only, so an agent holding `reports.write` exchanged a person's `read` token for `reports.write`. A scope beyond the scopes both the client and the exchanged token hold is now refused with `invalid_scope`. **Check:** a scope an agent asks for in a person's name must be one `contexa.auth.oauth2.scope` gives the person's tokens (it is `read` by default), and the internal client keeps the scopes of its first start.
- **A suspended agent registered in a tenant no longer gets tokens.** A token Contexa issues names no tenant, and the token endpoint and the resource server looked such a client up in the single-tenant deployment only, so an agent registered with a `tenantId` went on getting its own tokens and exchanged ones after it was stopped, and the delegation it held was not read at the exchange. A token that names no tenant is now refused when the client is suspended in any tenant, a token that names a tenant also when the single-tenant registration is suspended, and the token endpoint reads the agent and its delegations in the tenant that registered the client. The in-memory and database registries answer alike.
- **An exchanged token no longer outlives the person's sign-in.** An agent could exchange the token it got by exchange again, as often as it liked, and keep speaking in the person's name after the person signed out. A token issued by token exchange is now refused as the subject of another exchange (`invalid_grant`), an exchanged token ends no later than the token it was exchanged from, and a person's sign-out ends the tokens agents got by exchanging the person's tokens, unless a delegation the person gave that agent holds: the delegation then governs them, as it does every request of the agent. An agent that signs out its exchanged token ends that token only. A forced sign-out (a password change, a disabled account, a risk signal) ends every token of the person as before.
- **An agent holding an administrator's token can no longer use the console.** The console's pages and API under
  `/contexa/admin/**` now answer `403 AGENT_NOT_ALLOWED` to every request the bridge reads as an agent's, before any of
  them acts: the agents' stops and releases, the kill switch, agent registrations and their secrets, learning, users and
  policies answered such a request as they answer its administrator. A person's request with the same account is
  unchanged. **Check:** an integration that let an agent call the console's API calls it with a person's sign-in or with
  a client that is no agent.
- **A console session under a CHALLENGE or an ESCALATE of its own only reads the block list.** The block list and the
  agents' stops stay open to every console session so that a restriction can be lifted, and only a BLOCK kept a session
  to reading there: a session under a CHALLENGE or an ESCALATE of its own could lift someone else's BLOCK or CHALLENGE,
  release agents and use the kill switch. Such a session now reads and changes nothing, and the refusal is audited, until
  it passes the console's step-up (`/contexa/admin/blacklist/step-up`), which answers its CHALLENGE in that session only,
  or until the ESCALATE is decided. **Check:** an administrator under a CHALLENGE passes the step-up before changing
  anything there.
- **A change of a user no longer takes the console's last administrator.** Changing a user's groups or direct roles,
  disabling the user or deleting it, on the user's page or in the access center, is refused with 409 and nothing of it
  is kept when the user is the last enabled account of Contexa's own holding `ROLE_ADMIN` (directly, through a group or
  through the role hierarchy). Changes of roles, groups or the hierarchy themselves are not checked. **Check:** a console
  left without an administrator is recovered by setting `contexa.iam.seed.admin.password` with a
  `contexa.iam.seed.admin.username` and `contexa.iam.seed.admin.email` that no account has and restarting: the start
  creates that administrator in the administrators group and never changes an existing account.
- **The console no longer shows or keeps the value a session's cookie carries.** The tracked sessions
  (`ctxa_active_sessions`) kept each session under its raw identifier, and the session list showed it in full, wrote it
  to the CSV export and invalidated by it, so an administrator could take another person's session. A session is now
  kept, shown, exported and invalidated by its reference (`sid-` and 24 hexadecimal digits, as the audit names it). The
  rows of an existing database move to their references at the next start, and a session forced out before stays out.
  **Check:** the CSV column `Session ID` is now `Session Reference`; a call that invalidates a session by its raw
  identifier still works.
- **A waiting agent mails its person once.** While a confirmation of an agent waits for its accountable person, a further
  request of the same agent, stopped by the gate or asked by the agent itself, waits as before but reaches the person on
  the confirmations page and the console only, and so does its refusal when no one answers it in time. Within its call
  limits an agent could otherwise send a mail per request, up to 120 a minute for a delegation.
- The confirmation page and its list now say whether the agent's request has a body and how large it is, or that the
  agent named a body by its hash only; the body itself is never kept. The size is kept in
  `ctxa_agent_confirmation.body_bytes`, which an existing database gains at the next start. **Check:** a database whose
  Contexa schema is managed by its own migrations adds
  `alter table ctxa_agent_confirmation add column if not exists body_bytes bigint;`. A confirmation kept before shows its
  size as not recorded.
- **A blocked sign-in no longer says how close it came.** The `403 AUTHENTICATION_BLOCKED` answer carried the risk
  score, the reason, the user name and a contact address of no one (`security@example.com`); it now carries the status
  and a general sentence. The log line keeps the three, and the audit now records them (`AUTHENTICATION_FAILURE`,
  decision `BLOCK`, with the risk score). A failure of the MFA flow answers "An error occurred during MFA processing.
  Please sign in again." instead of the exception's own text, which stays in the log and the audit. **Check:** a client
  that read `riskScore`, `reason`, `username` or `supportContact` from that answer reads `status`, `blocked` and
  `message`.
- A confirmation is no longer asked for an agent whose tenant, user, agent or delegation identifier is longer than a confirmation keeps (255, 255, 255 and 64 characters): the database refused such a confirmation with an error while memory kept it. An identifier is never cut, since a cut one names another delegation or agent and a report would stop the wrong one, so both stores now ask no one: the gate answers `413 AGENT_CONFIRMATION_UNBINDABLE`, the agent's own ask 400.
- An agent's ask for a confirmation whose target carries, as written, a space, a control character, a line break or a character that turns the text around (no request line carries one) is answered 400, so an agent cannot write a sentence of its own where the person reads the request. Written escaped, the same characters are asked as before.
- A request of an agent whose path and query are longer than a confirmation keeps (2048 characters, as a person reads them) no longer asks its accountable person to confirm a request they would read cut: it is refused with `413 AGENT_CONFIRMATION_UNBINDABLE`, as a body too large to bind is. Decided in the request itself, it gets the plain answer to a CHALLENGE and asks no one either.
- What an agent asks a person to confirm keeps no secret of its target: a value that opens something is masked as it is when the gate stops a request, the path the application serves is shown masked too, and a target that would not fit once masked is refused.
- An agent's ask for a confirmation now names a standard HTTP method and a target of at most 2048 characters, else it is answered 400. A longer target was cut where it is kept, so the person approved a request they could not read in full, and a method past 16 characters was kept cut in the database and whole in memory; both stores now keep a value past its column alike.
- A person confirming an agent's request now also reads the path the application will serve when the agent spelled another (`/api/%65xport/x` is served as `/api/export/x`), on the confirmation page, the list and the mail. The target the agent sent is shown as before; what the decoding brings out that cannot be seen, breaks the line or turns the text around, a space included, stays escaped.
- The mail of a confirmation an agent asks for itself (`POST /contexa/api/agent-confirmations`) now links to `contexa.security.zerotrust.agent.confirmation-link-base-url` and the application's context path, as the mail of a request Contexa stopped does; it was a bare path. Neither link ever takes the host the agent sent, so without that setting the link stays a path: set it for the mail to open.
- The admin API of delegations no longer lists delegations to an agent holding an administrator's token (403), as the person's own delegation API lists none to it.
- **An agent holding an administrator's token no longer writes or takes back a person's delegation.** The admin API of delegations (`/contexa/admin/api/agent-delegations`) and the console's revocation (`/contexa/admin/agents/delegations/revoke`) now answer 403 to a request the bridge reads as an agent's, as the person's own delegation API already did. An administrator's own requests, and an integration whose client is no agent, work as before.
- **A first passkey is no longer registered on the strength of an MFA the application's principal only states.** Before
  a first passkey the step-up confirms the user, with a code mailed to the address on record or the application's own MFA
  sign-in moments before. That sign-in was read from the principal by the name of a value (`mfa`, `mfaVerified`, ...) and
  the time of the sign-in, so where a principal always carries `mfa=true` a password alone registered a passkey, which
  then answered CHALLENGEs. The application's sign-in now confirms the user for a passkey only when
  `contexa.bridge.step-up.reauthentication-url` is set, as for a CHALLENGE; elsewhere the mailed code does. **Check:** an
  application whose users registered their first passkey right after its own MFA sign-in sets
  `contexa.bridge.step-up.reauthentication-url`; without it a user whose copy has no real address registers no passkey,
  and the step-up page says to contact an administrator.
- **The application's own sign-in answers a CHALLENGE only where the application named its re-authentication.** A
  completed MFA was read from the principal by the name of a value (`mfa`, `mfaVerified`, ...) and the time of the
  sign-in, so a principal that always carries `mfa=true` released a CHALLENGE with a password sign-in alone. The
  application's sign-in now answers a CHALLENGE only when `contexa.bridge.step-up.reauthentication-url` is set; elsewhere
  Contexa's step-up does, by a mailed code or a passkey, and a user whose copy has no real address and no passkey finds
  no factor on the step-up page. **Check:** an application whose own MFA re-authentication released CHALLENGEs sets
  `contexa.bridge.step-up.reauthentication-url` to where it re-authenticates, or tells Contexa its users' addresses with a
  `BridgeUserEmailProvider`.
- **An address changed on the application's profile no longer gets the step-up's code.** The copy of a user took every
  address the application showed, so whoever held a session could change the profile's address and receive the code
  meant to stop them. A copy that holds a real address now keeps it: another address the application shows waits
  (`ctxa_bridge_user_profile.pending_email`). A user who proves the address on record, with its code or a passkey, has
  what waited for the proof answered and gets a code at the address waiting; the address takes its place only once that
  code is entered in the same session, so an address a thief left waiting is not taken at the owner's next proof. A code
  of the new address answers no CHALLENGE. The first real address of a copy that had a made-up one goes in at once, as
  before, and an address an administrator enters on the user's page of the console now stands. The column is added to an
  existing database at the next start. **Check:** a user who changed the address enters, after the step-up, the code
  that went to the new address; a user who can read neither the old mailbox nor answer with a passkey gets codes at the
  new address once an administrator enters it in the console.
- A value in a CSV export that a spreadsheet would run as a formula now stays text: users write the names and browsers in those files, and an administrator opens them. A cell that starts with `=`, `+`, `-` or `@` and is no plain number gets a leading quote.
- **The admin console shows a stored name as text, never as script.** A role, permission, user or policy name with a quote
  could end a click handler or an attribute in the policy center, the access center, the policy details, the delete dialog
  and the role hierarchy screen; names now reach handlers through data attributes and are escaped wherever they meet markup,
  the hierarchy diagram draws in strict mode with text labels, and a menu icon that opens with a tag has to be a plain SVG
  drawing of shapes: anything else is refused on save and shown as no icon. **Check:** a custom menu icon with other SVG
  elements, such as `g` or `text`, is no longer drawn; use a CSS class or a drawing of paths and basic shapes.
- **The sign-in pages write what the server answers as text.** The default form and REST sign-in pages and the shipped
  `contexa-login-page.js` put a sign-in message, an error or a support contact into the page as markup; they now write it
  as text, keeping the line break before the contact.
- **A menu address is a path inside the application.** The side menu links every administrator to the address of each
  menu, which took any value, `javascript:` and other sites included. Saving now refuses anything but a path that opens
  with a single `/`, and a stored address of another form is drawn with no link. **Check:** a custom menu that pointed to
  another site keeps its address on the menu screen but loses its link in the side menu until it is changed to a path.
- A role hierarchy whose diagram cannot be drawn lists its relations in the confirm dialog instead of stopping on a script
  error, and a policy version snapshot that fails to load says so.
- A one-time code asked for a name with no account leaves nothing in the log, and the mail shows a name as text, never as markup.
- **A sign-in by code no longer mails any address a stranger types.** Before a sign-in the name of a code request is what
  the form says, and a name of no account was mailed as an address: with `.ott()` anybody could have your mail server send a
  code, and the name itself in the text of the mail, to any mailbox. A code now goes to the address on record, or to the name
  of an account of the store the sign-in reads, the application's own included, so an application whose users sign in with
  their address goes on as before. Any other name is answered exactly as a mailed one, and nothing is made or sent. A store
  that cannot answer sends nothing and says so at ERROR. Such a code could sign in to nothing, so no working sign-in changes.
- **A risk signal that ends sessions now ends the tokens too.** A session revoked, a credential compromised and an account
  disabled or purged, sent by your identity provider, signed the subject out of its sessions and left its tokens running: a
  token client went on until the access token ran out, and then renewed it with the refresh token. These events now end the
  subject's access and refresh tokens as well, those an agent's client got for the subject by token exchange included, as a
  new password does. A restriction in force stays. A store that is down fails no event: what could not be ended keeps
  running and the log says so at ERROR.
- **A client named like a person no longer gets the person's rights.** A client's own token has the client's ID as its
  subject, and an account of that name was looked up first: a client registered as `alice` authenticated with everything
  the person `alice` holds, without being an approved agent or a listed service client. A client's own token now reads no
  account: it carries its scopes when the client is an approved agent or in `contexa.auth.oauth2.service-client-ids`, and is
  refused otherwise. Registering an agent's client under the name of an existing account is refused too. **Check:** a client
  that relied on an account of its own name gets its scopes only: give the scopes it needs to the client. A person named
  exactly as `contexa.auth.oauth2.client-id` can no longer sign in with a token, as that token now reads as the internal
  client's.
- **The refresh entry point no longer hands out what another client was issued.** `/api/refresh` asks for no client
  authentication, and a still valid access token never reached the token endpoint, which is what refuses a token of another
  client: whoever held a refresh token of an application you registered yourself got that application's access token back
  without its secret. The entry point now renews only what Contexa's internal client was issued, and answers any other token
  as one that is not there. That application goes on renewing its tokens at `/oauth2/token` with its secret.
- **A blocked address no longer locks an account through the password page.** `POST /contexa/password-change` refused a
  blocked address but still counted the attempt against the account it named, the right password too, so that address went
  on locking its owner out where a sign-in would have counted nothing. The attempt is now refused as before and counted
  against nobody.
- **The ALLOW of one sensitive record no longer answers the next one named in the query.** An agent's ALLOW answers one
  sensitive resource, and a resource was its path: after `GET /api/customers?id=1` an asynchronous `@Protectable` method
  answered `?id=2`, `?id=3` and on, up to the request limit, without a decision. For a sensitive resource the query now
  tells one resource from another, so each other query is decided again. The event carries a reference of the query
  (`queryReference`) that holds none of its values and reads differently in another process. **Check:** the pages of a
  sensitive list are now decided one by one, a model call each. A general resource stays its path: its queries count as
  one resource, up to the request limit.
- **An agent's asks for a confirmation now count against its call limits.** `POST /contexa/api/agent-confirmations` stayed
  out of the gate so that an agent can follow its confirmation, so one token could mail its accountable person once for
  every target it made up, without end. An ask now counts as any call of the agent does: past
  `contexa.security.zerotrust.agent.call-limit.*` it gets the gate's `429 AGENT_CALL_LIMIT` with `Retry-After`, nothing is
  kept and nobody is told. Polling a confirmation is not counted. The limit is that of calls, 120 a minute for a delegation
  by default, and an agent within it can still ask that often. A reason the agent wrote now reaches the mail after
  Contexa's own words and marked as the agent's, as the confirmation page shows it: it read as part of Contexa's sentence.
- **An agent no longer writes a delegation in the person's name.** The delegation API told an agent by the `act` claim, a
  client's own token and an agent's account. A token exchange without an `actor_token` is issued in the person's name with
  no `act`, so the agent it went to passed as the person at `/contexa/api/agent-delegations` and could give itself a
  delegation, read the person's and revoke them. The same went for a token of another authorization server that names
  the agent in `azp`, `agent_id` or a delegation marker. The API now answers `403` to whatever the bridge reads as an
  agent's request, as the confirmation pages do. Token exchange is off by default.
- **An agent narrowed to reading no longer writes through a path that sounds like reading.** The operation of a request was
  read from the words of its path before its method, and from the path as it was sent: `DELETE /api/lists/7` and
  `POST /api/search/x` passed as reads, and `GET /api/%65xport/x` reached the export as one. The words of a path, read as
  the application routes it, may now make a request graver than its method, never lighter: only `GET`, `HEAD` and `OPTIONS`
  read, and a word that says writing leaves a `DELETE` a deletion. The ALLOW of a read no longer answers these requests at
  an asynchronous `@Protectable` method either, unless the host declared the action or the method's name states it, and
  they no longer count as reads for `contexa.security.zerotrust.agent.flight.pass-families`. **Check:** a read served over
  `POST`, such as a search, is now a write: while an agent is narrowed it gets `403 AGENT_SCOPE_NARROWED` until the period
  ends or its accountable person confirms that request.
- **A blocked console session only reads.** The block list stays open to a console session under a BLOCK, and from there it
  could lift the BLOCK of anyone else, delete a record, release a CHALLENGE, and stop and resume the agents. It now reads
  the lists, its pages offer it nothing to change, and each of those is a 403 that stays in the audit, also after it passed
  a verification. Its own BLOCK is lifted as before: by another administrator, or by the session itself after it verifies at
  `/contexa/admin/blacklist/step-up`. Other administrators work as they did, and under SHADOW, OBSERVE or DISABLED a stored
  BLOCK stops nothing here either.
- **Killing the application no longer takes its decisions away.** A Kafka event was acknowledged the moment it was taken in,
  so everything still in analysis was lost with the process, and whoever could bring the application down escaped the decision
  on what they had just done. What is committed of a partition now stays below its first event the analysis is not done with.
  The consumer reads on as before, without a pause, and a node that dies leaves those events to be delivered again and decided
  by the next one; one decided already costs no second model call, so more may be delivered again than was lost. An event whose
  analysis does not end within the budget of one request (`event-timeout-ms` for each retry, and the margin) stops holding the
  commit and is reported. The standalone mode has no broker to deliver anything again: what it holds in memory dies with it.
- **An event left behind by a restarted container is decided.** An analysis cut short kept its claim for 30 minutes unless the
  process came back on the same host under another PID, and the event delivered again was dropped after retries spent in a
  moment. A process now says in Redis that it lives, every 5 seconds, and its claims pass to the next one within 15 seconds of
  its last word, whatever the host name and the PID. Tries on an event another owner holds are spread over half a minute.
- **A wrong password at the application now reaches the decision.** Under `HOST_OWNED` Contexa heard nothing of a failed
  sign-in, so the decisions on the calls after it read no failure. Contexa now listens to Spring Security's failure
  events and keeps a failure for the decisions alone: neither the lock of an account nor the limit
  of an address counts it, and the application's authentication is only read. An authentication manager that publishes no
  events, such as a `ProviderManager` built by hand, leaves the count unknown, and the prompt says so instead of zero. What
  a store keeps of failed sign-ins now has limits, the same in memory and in Redis: 10,000 names and addresses, the latest
  200 failures of each, names of up to 256 characters, all gone with their window. Past the first limit the keys written
  the longest ago go, and for a window a name without a record reads as unknown, not as no failures. Every spelling of a
  name counts as one person.
- **A sign-in no longer wipes the failures of its address.** A password that was right took the address's count back, so
  whoever held one account of their own could try any number of others from that address. The address now keeps its count
  until its window ends; the count of each account is reset as before. Behind a shared address a public NAT counts everyone's
  mistakes together: raise the address limit or shorten its window in the password policy if yours needs it.
- **A right taken away ends on the next request, for a token too.** A token's `roles` and `authorities` claims were added to
  what the account holds, so an administrator stripped of a group stayed one until the token expired, and a refresh kept
  it going for as long as the refresh token lasted. A token now carries what the account holds at each request and the
  token's scopes, and a refresh hands out a token naming the account as it is. A still valid access token is given back
  by a refresh as before, unless it names a right the account lost: that one is replaced. A refresh is refused with
  `invalid_grant` for an account that is gone, disabled or locked, at `/oauth2/token` as well, and the BLOCK, ESCALATE and
  CHALLENGE that stopped only the refresh entry point now stop `/oauth2/token` too. A disabled account's token ends at
  once; a locked one goes on until it expires, as a session does. **Check:** a role that lives only in the claims of your
  identity provider's token no longer counts for a user with an account here: give it to the account. A
  `OAuth2TokenCustomizer` of your own runs after Contexa's checks and keeps them; only a bean named
  `contexaTokenCustomizer` replaces Contexa's, and `/oauth2/token` then checks nothing at a refresh.
- **A new password ends what the old one opened.** A password changed on the password page, or by an administrator in the
  console, left the sessions and the tokens of the account running, so a thief stayed in after the owner changed it. Once
  the change has committed the sessions of the account end, the one that changed it too, and so do its tokens, those an
  agent's client got for the user by token exchange included: a disabled and a deleted account now end those as well. Both
  stores behave alike. A console session under `HOST_OWNED` ends on its next request and leaves the application's HTTP
  session alone. A store that is down does not fail the change: the password stands, what could not be ended keeps running
  and the log says so at ERROR. A password an administrator sets now dates the account (`password_changed_at`), which starts
  its age under the password policy anew.
- **A stolen password no longer changes the password.** `POST /contexa/password-change` asked for the current password and
  nothing else, of anybody: whoever held a stolen password passed the second step by and locked the owner out. It now
  serves two people. An account whose password expired, which cannot sign in, changes its password with the current one,
  and the owner signed in changes their own: a session of another user, a session that waits for its MFA and an agent
  acting for the user are neither. Under `ENFORCE` a stored CHALLENGE, BLOCK or ESCALATE stops a session, and a BLOCK or an
  ESCALATE stops an expired account; a disabled account changes nothing. Whatever refuses answers exactly as a wrong
  password does, and the right password refused is not counted as a failed sign-in, which would let whoever holds it lock
  the owner out.
- **A one-time code of the HOST_OWNED step-up now takes a limited number of answers.** The right code passed after any
  number of wrong ones. A session context now gets `contexa.auth.mfa.max-retry-attempts` answers (5, as Contexa's own MFA).
  The last one spent, the codes mailed for that context are discarded, and it answers nothing more, right or wrong, until
  a new code is mailed for it. The answers are counted for the session context, an address and browser included, and at
  once across nodes with the Redis store, so requests at once pass no limit. A stolen cookie is another context: its wrong
  answers use up its own and leave the owner's answers and any code the owner asked for. The response to an answer past
  the limit is the response to a wrong code, and the screen tells either to check the code or ask for a new one. The wait
  between two mails is lifted for the new code, once in the five minutes a code lives, so wrong answers do not fill the
  mailbox.
- **A user's name can no longer reach the decisions of a console session or an agent.** A console session keeps its
  decisions under `console::<user>` and an agent acting for a person under `<user>::agent::<agent id>`, and a user is kept
  under the name. A user named `console::admin` therefore shared the console administrator's key: a BLOCK of that user
  threw the administrator out of the console, and a delegated agent's decisions could reach a user named as its key in
  the same way. A name that reads as such a key, in any spelling, now has a key of its own (`ctxa-user::` and the name
  spelled out), in the decisions, the block flags and signals, the block records and the learning. So does a name that
  contains `agent::` or starts with `ctxa-user::`. Every other name keeps its key, so what is stored under it stays. What
  was stored for a user named so before this version cannot be told from what the console or the agent stored: it stays
  under that key and the user starts again. Deleting a user also no longer removes the learning of an agent whose id is
  the user's name.
- **A sign-in flow no longer mails a code in another user's name.** The name of a code request comes from the form, and it
  was compared with the flow only after the mail had gone: a user could send anyone a code from their own sign-in. A flow
  now asks for the code of its own user, and any other name is refused before a code is made.
- **An old BLOCK no longer turns into a second step at the sign-in.** A decision past
  `contexa.security.zerotrust.analysis.max-age-ms` was read as a CHALLENGE, a BLOCK and an ESCALATE too, so an hour after
  a BLOCK the password step asked for a code instead of refusing. A restriction now answers the sign-in however old it is.
- **A password alone no longer fills the user's mailbox.** Every request for a code mailed one, so twenty requests sent
  twenty mails. Contexa's own sign-in now mails an address once in `contexa.auth.mfa.email-resend-interval-seconds` (120
  seconds, a setting without effect until now), requests at once included, on every node with the Redis store. A request
  inside the interval is answered as any other and stays at the code: the code mailed before stays good, and nothing tells
  whether an account exists. A mail that failed starts no wait and a used code ends it. Zero or less keeps 120 seconds and
  logs an error at start. While the Redis store is down no code is mailed. A `OneTimeTokenGenerationSuccessHandler` of your
  own gets a token with an empty value for such a request.
- **A stored ALLOW no longer waives the second step of a new sign-in.** The decision was reached for another request and
  the sign-in read it by user alone, so a stolen password met no second step from any address or browser while the
  victim's ALLOW lasted. Under `CONTEXA_OWNED` a person's sign-in through an MFA flow now always meets the second step,
  after a sign-in moments before too. The ALLOW still answers the requests of its own context, a stored BLOCK, ESCALATE
  and CHALLENGE answer the password step as they did, and an approved agent's account keeps its own policy. A policy of
  your own can still waive MFA: see the evaluators and the provider you can replace.
- **The code the victim passes no longer frees the attacker's session.** A CHALLENGE is answered per session: the
  session that passed the code goes on, and every other session of the user stays stopped until it answers for itself
  or the CHALLENGE would have lapsed. A user on several devices verifies on each. An administrator's override ends it.
- **A stolen password no longer registers a passkey.** A passkey answers a CHALLENGE, so registering one now needs a
  confirmed user. Under `HOST_OWNED`: a code mailed to the user's own address, or the application's own MFA sign-in in
  the last five minutes. Under `CONTEXA_OWNED`: a session that completed MFA; any other verifies first and comes back.
  A CHALLENGE is answered first, and a BLOCK or an ESCALATE refuses it.
- **Logging out ends the sign-in it left waiting for a code.** With the Redis store the `MFA_SID` cookie and the code could
  finish it from another browser. A session that ends, by logout or otherwise, now ends the MFA flow it started, in both
  stores.
- **Every spelling of a name meets the decision of that name.** A BLOCK of `plain-k9` also stops `PLAIN-K9` and a
  full-width spelling. If names of your application differ by case alone, set
  `contexa.security.zerotrust.normalize-user-keys=false`: with it on, a restriction of one reaches the other. A BLOCK
  stored by an earlier version stays in force; other decisions under a name with capitals start again after the upgrade.

### Fixed

- **Contexa no longer makes an application's lazy `stringRedisTemplate`.** Contexa uses its own Redis template and takes
  the application's only when its own is missing, but asked for it up front, so an application with lazy initialisation
  had its `stringRedisTemplate` made at the start by Contexa. It is now read only when Contexa's own is missing.
- **A vector store or embedding service that keeps failing is logged once a minute, not at every decision.** With the
  embedding service down, every decision wrote the same failure with its stack three times (`UnifiedVectorService`,
  `VectorStoreCacheLayer`, `AbstractTieredStrategy`), about 3,000 lines for 13 decisions. Each place now logs it with its
  trace once a minute and with the count of the ones it left out, as the post-processor already did; the audit record of
  each failed search stays.
- **OBSERVE and DISABLED no longer report a missing model or decision plane as an error.** These modes call no model
  and make no decision, yet every start wrote `ContexaAutoConfigurationIntegrityVerifier ... status=INACTIVE_UNEXPECTED`
  for the LLM runtime and the autonomous decision plane, and `TieredLayerModelVerifier` wrote that the layer models
  cannot be used; in DISABLED the advice was to set the mode to DISABLED. Both now check only where requests are
  analysed (SHADOW, ENFORCE), and `contexa.capability.required.*` still decides where it is set.
- **Contexa no longer brings a YAML codec to the application.** Spring AI's chat client brought
  `jackson-dataformat-yaml` through its JSON schema validator, and Spring MVC then offered `application/yaml` to the
  application's clients. Contexa reads no YAML; the codec is excluded where Contexa's core takes Spring AI. An
  application that adds a Spring AI provider starter itself may bring it back.

- **Two of the application's AI models that run the same model no longer stop its start.** When two of the application's
  chat or embedding beans ran one model id (two clients of one provider with other keys, for example), Contexa stopped the
  start with `Duplicate chat runtime selector '<model>'`, although the application starts with them alone. The start goes
  on, and a bean name or a runtime id names either bean. Contexa stops, with the same reason, only when its own settings
  ask for that model id, since picking one of the two would be a guess. Names someone chose for a binding (bean names,
  runtime ids, aliases under `contexa.llm`) that collide still stop the start.

- **An analysis of an event that names no user is reported at INFO, not ERROR.** An application whose sign-in gives a
  principal with no name made Contexa write `userId missing - skipping ...` and `[SYSTEM_ERROR] userId is null -
  authentication system failure` at ERROR, once every five minutes: an alarm about the application's sign-in where there
  was no failure. The analysis skips the account's history by design, and the audit keeps the reason (`USER_ID_MISSING`).
  The lines are INFO now, at the same rate, and the second one no longer says that the sign-in failed.

- **A user whose name is longer than 50 characters gets the one-time codes of the sign-in.** The codes are stored under
  the user's name in `ctxa_one_time_tokens.username`, which kept Spring's 50 characters while Contexa's users may have
  names of 100 (`ctxa_users.username`), an e-mail address used as the name for one. Issuing the code failed for such a
  user, so the second step of a sign-in and the answer to a CHALLENGE could not be made. The column holds 100 characters
  now. **Check:** an existing installation keeps its column, since Contexa does not change column types at start; widen
  it once with `alter table ctxa_one_time_tokens alter column username type varchar(100);`.

- **The console asks for a user's e-mail address.** The address was optional on the console's form, but its column is
  `NOT NULL`, so creating or editing a user without one ended in a database error page. A blank address is now refused
  with its reason, as a blank name is; the one-time codes of the sign-in go to this address.

- **Where the application keeps its sign-in, Contexa no longer replaces its language resolver.** Contexa defined the
  `localeResolver` bean, so Spring Boot's own (`AcceptHeaderLocaleResolver`, or `FixedLocaleResolver` with
  `spring.web.locale-resolver=fixed`) was not created. The application's requests answered in the same language, but an
  application that took the bean as Boot's (to set its supported locales, for example) failed. Boot's resolver stays now;
  only a request for Contexa's screens, under `/contexa/`, uses the screens' language (the one chosen with `?lang=` for
  the session, before that the browser's when it is Korean or English, Korean otherwise), through an interceptor of that
  path. Where Contexa owns the sign-in it still resolves the language of the whole application.

- **An application with SAML no longer gets Spring Boot's default user from the starter.** The starter names Boot's
  default user (`spring.security.user.name=user`) so that an application secured by Boot's defaults keeps it, although the
  OAuth2 classes the starter brings make Boot give it up. An application that registers its SAML relying parties as beans,
  without `spring.security.saml2.*` settings, got that user and the line `Using generated security password` where it had
  none alone. Contexa brings no SAML, so SAML on the class path is the application's own sign-in: the user is not named
  there any more, as Boot alone decides.

- **OBSERVE and DISABLED no longer warn of what a restart loses in standalone.** The two start warnings of the standalone
  mode (the learned state and the decisions in force are kept in memory) were written in every mode. In OBSERVE and
  DISABLED Contexa learns nothing and holds no decision, so a restart loses nothing and they are not written there.
  SHADOW and ENFORCE write them as before.

- **The sign-in pages and the screens after them speak one language.** The pages Contexa writes for the sign-in ask the
  application's `LocaleResolver`, and say their language in `<html lang>`; before a choice the console follows the browser
  (Korean or English, Korean otherwise). A refused sign-in and an expired password are told in the page's language instead of
  the server's English text, and so are the rules a new password breaks.
- **A password change to the password in use is refused** when the policy keeps any history: it changed nothing but started
  the expiry again.
- **The console's new-user form starts with the account enabled.** Left off, the new user was refused as if the password
  were wrong.
- **A code asked for again inside the resend interval says so.** The button waits and the page says how many seconds are
  left; before, nothing was mailed and nothing was said.
- **The password change page lists the maximum length and the reuse rule** of the policy in force.
- **A console page is titled with the name of its menu entry.** The dashboard was "IAM Dashboard" on the Korean screen, the
  group, role and permission pages were "lists" of entries named "management", the four AI security monitor tabs shared one
  title, and the prompt-quality pages spelled their names differently from the menu.
- **The code of an MFA step is the six digits its page asks for.** It was a 36-character value under a page that asked for
  six digits. The six digits are stored under the step's user and looked up only with that user, so the same digits of two
  users do not meet and a code of another user is neither found nor spent; the step limits the attempts as before. A
  sign-in by a code alone (no user known when it is entered) keeps the long code.
- **Each sign-in is held to its own flow, step and address, and a sign-in setting that cannot work stops the start.** A login
  of one flow (a form flow, or an MFA flow that asks for fewer factors) no longer counts as a login of another MFA flow under
  the same state: the login names the flow that completed it, and an MFA chain takes only logins that meet its flow. The
  application's handlers and a step's default addresses are kept per flow and step instead of on shared beans, so the last
  flow registered no longer answers for every flow; a REST primary step completes at its own success address. A `urlPrefix`
  is checked as a path and compared at path boundaries (`/a` no longer covers `/api/...`); `/api/mfa/config` answers for the
  flow of the request (`?flow=`, or the only MFA flow); an expired password answers a script with `CREDENTIALS_EXPIRED`.
  **Check:** these now stop the start with the setting named: two address settings for different requests with one value,
  an address option without a leading slash, `formLogin` together with `restLogin`, a factor written twice, `rawFormLogin`
  on an MFA primary step, a token-state flow with `RESOURCE_SERVER`, `max-retry-attempts` below 1, a token lifetime of 0
  or less; `authorizeHttpRequests` in `rawHttp` says to use `global`.

- **Spring Security's passkey and code sign-in written in `global(...)` no longer sign a person in to an MFA chain whose
  flow lacks that factor.** `webAuthn()` and `oneTimeTokenLogin()` of the global customizer were added to every chain, so
  in an MFA chain without a passkey (or one-time code) factor they signed a person in with that one factor alone. They are
  taken out of such a chain before it is built, with a warning; where the flow has the factor, the factor configures them
  as before. **Check:** written in the `rawHttp` of an MFA step they stop the start. A sign-in completed with at least one
  factor now releases a CHALLENGE for the session it opens (the user's other sessions stay challenged; ESCALATE and BLOCK
  are left as they are), and where the application has no MFA flow a page request under a CHALLENGE goes to a notice that
  offers the sign-out instead of the JSON refusal (an API still gets 401).

- **A client that keeps no cookie no longer fills the heap with sessions on Contexa's sign-in chain.** Every anonymous
  request to a protected address was remembered for the return after sign-in, and remembering it opened a new HTTP
  session. A client without cookies (a script, a probe, a crawler of an API) left one session per request, each living
  until the session timeout; under steady anonymous traffic the application ran out of heap and stopped. The request
  is now remembered only for a client that already has a session or for a browser asking for a page (`Accept` names
  `text/html`), so sign-in still returns a person to the page they asked for. A `RequestCache` the application
  declares, or one of another kind, is left as it is. Anonymous traffic that sends a browser's `Accept` header still
  opens a session per request, as on any session-based sign-in.

- **Contexa's screens find their texts in an application whose only message source goes by another name.** With one
  `MessageSource` bean under a name other than `messageSource` and no `messages` bundle of its own, the application
  kept the context's empty source, Contexa's bundle was attached to nothing, and every text of Contexa's screens ended
  in `NoSuchMessageException` (creating a user in the console showed a failure after the user had been stored).
  Contexa's bundle now stands behind the context's own source in that case too. No `MessageSource` bean is added and
  the application's own source is not touched; the sign-in, MFA and passkey registration pages take their texts from
  the application context rather than from a `MessageSource` looked up by type.

- **A stopped embedding service is reported once a minute, not with a stack trace for every decision.** While a
  decision could not be stored for learning, each one wrote `Failed to store ... document` with its full trace. The
  first failure is still written with its trace; after that at most one a minute, with the number left out in between
  (`similarSinceLastReport`). The others stand at DEBUG without a trace.

- **A request thread no longer does Contexa's own work when Contexa falls behind.** Under load three pieces of that work
  ran on the application's request threads. The session record of a request answered by the decision in force was made
  by the asking thread when the recording line was full; a full line now drops the record and counts it, told once and
  then a line a minute (the line holds 2,000 a thread, was 1,000). Audit records went through the shared
  executor, which hands the work back to the caller when it is full, so request threads wrote them to Contexa's
  database; they are now written by four threads of the listener's own behind a line of 2,000, and a record more than
  that is counted and stands in the `AUDIT_RECORDS_NOT_WRITTEN` record of the audit log (`outcome = AUDIT_LINE_FULL`,
  written at most once a minute while the line stays full). And a user with no analysis yet cost two more trips
  to Redis on every request; the last-verified record is now read in the same trip as the rest. Decisions are
  unchanged.

- **Contexa's own repositories run against the schema it installs.** Running every repository on a real PostgreSQL found
  that the SaaS forwarding outbox table lacked the `version` column its entity maps (every call on it failed; an
  existing database gains the column, with 0 in its rows, at the next start), that saving a user behavior profile or a
  policy template failed on its JSON columns (they are now written with a cast to the column's type), and that the
  unused query `BusinessResourceActionRepository.getAverageAccessesPerDay`, which answered a constant and threw when no
  row matched, was left in; it is removed.

- **The `userId is null` ERROR of an analysis without a user is written once per five minutes**, with the number of lines
  left out (`similarSinceLastReport`), like the lines of the skipped searches; the level and the analysis are unchanged.
- **Where Contexa owns the sign-in (`mode = FULL`), the administrator gets the mail code however many mail senders the application
  has.** The code went by the application's `JavaMailSender` only when it had exactly one; with two or more (and none marked
  `@Primary`) there was no sender, the code request failed and nobody could enter the console. Now, with none or several and
  `spring.mail.host` set, Contexa builds a sender of its own from `spring.mail.*` (the same settings and mail properties, limits
  included, as the sender Spring Boot builds from them) and holds it itself: it is no bean, the application's senders and what it
  injects by type are untouched, and an application with one sender, or where it keeps the sign-in (`SANDBOX`), sends as before.
  The start warning for a one-time-code factor without a sender now says why (several senders and Contexa does not choose, or no
  sender and no `spring.mail.host`).
- **In the distributed mode an MFA step no longer holds a request three to five seconds for a Redis that does not answer.** Contexa's
  Redisson client waits about a second to connect and for an answer and does not try a call again (it waited three seconds, sixteen for a
  call it tried again, twenty-four for a Redis no packet comes from); the request that meets the outage waits about that, the ones after
  it are refused at once, and a step is refused as before, never taken without its lock. **Check:** a Redis that restarts or fails over
  fails the one MFA step that meets it, which the client used to try again.

- **In the distributed mode a request no longer waits as long as the application's Redis client for the MFA flows.** They are read
  and written through Contexa's own Redis template (the application's connection, about a second a request, none while Redis is down)
  and no longer through the application's `redisTemplate`, so an application without one starts too. Keys, fields, bytes and expiry are
  as before. **Check:** if the application's `redisTemplate` used another database or server than `spring.data.redis.*`, an MFA in
  progress at the upgrade (30 minutes at most) is not found and is done once more.

- **A protected method called without a signed-in user runs under `OBSERVE` and `DISABLED`, as without Contexa.** These modes
  decide on nobody; the method policies of the console still apply, and `SHADOW` and `ENFORCE` refuse the call as before.

- **The refusal of a protected method called without a signed-in user is an access denial, so the application's own exception
  handling answers it as one.** Under `SHADOW` and `ENFORCE` the call is refused with an `AccessDeniedException` whose cause is
  the `AuthenticationCredentialsNotFoundException` that was thrown before; a chain's exception translation finds that cause and
  sends the visitor to its entry point as it did. An application whose `@ControllerAdvice` answered every other exception with
  500 now answers this refusal as the denial it is (JHipster's anonymous registration: 500 before, 403 now). **Check:** an
  `@ExceptionHandler(AuthenticationCredentialsNotFoundException.class)` of the application no longer sees this refusal; handle
  `AccessDeniedException` (and read its cause) instead.

- **The block of a deleted account no longer comes back.** When an account is deleted, the block records still in force under
  its name are closed (by `SYSTEM`, reason `ACCOUNT_DELETED`), so a later account made with the same name does not inherit them.

- **A refused protected call on a path no Spring Security chain covers is a 401 or 403, no longer a 500.** Contexa answers only
  its own refusal there; the application's exceptions, its handlers' answers and a response already sent stay as they are.

- **An application with a Redisson client of its own starts in the standalone mode**, and in the distributed mode Contexa
  keeps its locks and signals on its own client, made beside the application's, which the application's code is still given.

- **In the distributed mode an application's own `@RedisHash` repositories are made again.** Contexa no longer enables
  Spring Data's Redis repositories in the application's context; it makes its MFA flow repository itself, with the same keys.

- **Where Contexa owns the sign-in (FULL), its form and MFA password sign-in works beside any number of user stores and
  providers of the application's.** It leaned on Spring's global manager, which has no password provider when the
  application declares several, so nobody could sign in; Contexa's own provider now checks the password, alone and once.

- **Asking for a sign-in code while the mail server cannot take it is answered with 503, not 500.** Under FULL, a mail server
  that is down, cuts the connection, keeps silent past the application's mail timeout or refuses the sender now answers
  `503 OTT_CODE_NOT_SENT` ("The code could not be sent. Please try again in a moment."); the flow stays where it was, so the
  same request sends the code once mail is back. A message that cannot be made is still a 500.

- **A code mail no longer holds the request for a mail server that does not answer.** A mail server that took the connection and
  kept silent held the request that asked for the code as long as it pleased (80 to 110 seconds were measured), and on a server
  with few request threads the application's other requests waited behind it. Contexa now sends on mail threads of its own
  (`contexa.auth.ott.email-max-concurrent-sends`, 64 by default, with 32 mails waiting) and the request waits five seconds at most; while every mail thread is held, a new code mail is refused
  at once, with the answer of a code that could not be sent. The sender Contexa builds itself from `spring.mail.*` gets a limit
  where the settings name none (5 seconds to connect, 10 for an answer, 10 to write); a limit the settings name, zero included,
  and the application's own sender are left as they are. **Check:** a mail the server takes more than five seconds to accept is
  answered as not sent though the server may still deliver it; and with a sender of the application's that has no timeout, the
  held mail threads come back only when its connections end, so code mails stay refused until then.

- **A mail server only Contexa uses no longer decides, or holds, the application's health.** Contexa brings the mail classes with
  it, so `spring.mail.host` set for its code mails made Spring Boot add its `mail` health to an application that sends no mail of
  its own: with the mail server down `/actuator/health` answered DOWN, and with one that took the connection and kept silent it
  did not answer at all (that health waits without a limit), so a platform that restarts on the health restarted a working
  application. Contexa now takes that health out again, under either ownership, and says so once at the start. Nothing is touched
  where the application mails (a bean of its own had the sender handed to it), declares a sender or a mail health of its own,
  names `mail` in a health group, or sets `management.health.mail.enabled`. **Check:** an application that only looks its sender
  up when it mails (`ObjectProvider`, `getBean`, `@Lazy`) is not seen to mail and loses the `mail` health, and
  `/actuator/health/mail` answers 404 then; `management.health.mail.enabled=true` keeps it.

- **A database of Contexa's that froze no longer holds the first protected request for five seconds.** A request waits a second
  for a connection to Contexa's database, but the pool first asked a connection that had rested whether it still lived and waited
  five seconds for that answer, whatever the request's limit was: with the database frozen (its connections open, nothing
  answered), the first protected request after it took about five seconds, under SANDBOX as well. Contexa's pool now asks for a
  second (`contexa.datasource.hikari.validation-timeout-ms`, 5000 before, 1000 now), so that request waits about a second and the
  ones after it none, as with a database that is down. **Check:** the engine's own threads ask for a second too, and a connection
  whose database takes longer to answer that question is closed and replaced; an application that sets the property higher has
  that first request wait as long as it says.

- **Under FULL, a database of Contexa's that froze no longer leaves the application's requests without an answer.** What Contexa
  reads ahead of and writes behind every request (the tracked sessions, the IP rules, the signed-in account, the subject of an
  authorization) waited for that database as long as it kept silent, and so did the work one of its full pools handed back to
  the thread that asked: with the database frozen for 45 seconds, requests went 40 seconds without an answer, a new sign-in
  answered 500 after five, and the application served far fewer requests. All of it now runs as Contexa's own work on the
  request's thread, where a statement to a database that does not answer ends after about a second and the request goes on as
  it does with a database that is down. The IP rules every request asks about are answered from their cache without a
  transaction, so the rules already read stay enforced while the database is away. **Check:** a request that meets the frozen
  database before Contexa has seen that it does not answer may wait about a second, once; a full pool of Contexa's still runs
  the work on the caller, as before.

- **Under FULL, a token request no longer goes unanswered while Contexa's database is frozen.** What the chains Contexa builds
  read on the request's thread (the client of a token request, the authorization behind a bearer token, the account and the
  policy of a sign-in) was not bounded as a protected call's reads are: with the database frozen, an agent's token request
  stayed without an answer for as long as its caller would wait, three minutes in the measurement, and held one of the server's
  request threads for that time. The filters of every chain Contexa builds now run as Contexa's own work, so such a read ends
  after about a second and the request is refused. What runs behind the chain, the application's handler, is not Contexa's work
  and keeps its own time. **Check:** while that database does not answer, a token request and a new sign-in under FULL are
  answered 500 after about a second, and they are answered again without a restart once it is back; the chains an application
  builds itself are not touched.

- **A database of Contexa's that stays away no longer fills the application's log.** While it did not answer, every request
  left errors with their stacks in the application's log: the agent registry that could not be asked whether the account is an
  agent, each audit record that was not written, and under FULL two more lines from Hibernate for every transaction that asked
  for a connection. With the database frozen for 45 seconds under load the log grew by 0.6 GB under SANDBOX and by 1.9 GB under
  FULL, and the registry went on writing for some seconds after the database was back: a disk the application shares with its
  log fills in minutes. Each of these is now told once, and after that in one line a minute that says how many there were. A
  request's transaction is refused before it asks the pool for anything, in the failure it ended in all along, and the audit
  records that were not written are counted: one record of how many, of which kinds and between which times is written to the
  audit log when the database answers again. A transaction whose connection broke under a statement ends in the failure that
  broke it and no longer in the rollback that could not be sent, which had put the first failure in the log with its stack each
  time; the lost connection now tells Contexa that its database is away, so the same request does not wait for the pool once
  more. **Check:** the records themselves are not kept to be written later, as before, and
  an account the registry could not be asked about is read as a person, as before; a record that fails for any other reason is
  still logged each time, with its stack.

- **An application that has no database of its own starts with Contexa added, switched on or not.** Contexa's starter
  brings JDBC and JPA to the class path of every application, and the pgvector starter its vector store asks for brings
  Spring AI's pgvector auto-configuration. In an application without a database, with Contexa switched on, Spring Boot's
  data source auto-configuration then ended the startup with `Failed to configure a DataSource`; with that starter there
  and Contexa switched off (`contexa.enabled=false`), the pgvector auto-configuration ended it for the `JdbcTemplate` it
  did not find. Both are now left out, in every mode, for an application that says nothing about a database: no property
  under `spring.datasource`, `spring.jpa`, `spring.data.jpa`, `spring.flyway`, `spring.liquibase` or `spring.sql.init`,
  no embedded database on its class path, no `DataSource` bean declared in its code. The properties are read the way
  Spring Boot binds them, so a database named only by environment variables (`SPRING_DATASOURCE_URL`) counts: before,
  the starter alone took the data source auto-configuration away from such an application. **Check:** a `DataSource`
  that comes only from an imported configuration, another library's auto-configuration, a factory bean or XML is not
  seen at that point; one property under `spring.datasource` says the application has a database. Spring Boot's
  Hibernate and transaction manager auto-configurations are not left out, so their configuration beans and
  `JpaProperties` stay in such an application.

- **An application that signs its own users in with Spring Security's one-time token login starts with Contexa added.**
  `oneTimeTokenLogin()` takes the `OneTimeTokenGenerationSuccessHandler` it was not given in its own configuration by
  type, and needs exactly one. Contexa registered a handler of that type, `contexaMagicLinkHandler`, in every mode: beside
  the application's own handler bean that made two, and the application ended its startup with
  `A OneTimeTokenGenerationSuccessHandler is required to enable oneTimeTokenLogin().`, enforcing, shadowing, observing
  or disabled; an application with no handler of its own would have been given Contexa's. The bean is now registered
  only where Contexa signs the users in (`CONTEXA_OWNED`). **Check:** where the application signs its own users in, a
  `MagicLinkHandler` taken by type or `contexaMagicLinkHandler` by name is no longer there; nothing of Contexa's took it.

- **An application that sets its Kafka or Redis up in code keeps Spring Boot's support for it in standalone mode.**
  In Contexa's default standalone mode Spring Boot's Redis and Kafka auto-configurations were left to an application
  only when it gave a connection property (`spring.kafka.bootstrap-servers`, `spring.data.redis.host`, ...). One that
  builds its connection factories in code, or takes `KafkaTemplate` or `StringRedisTemplate` with the default address,
  gives none: switched on, it ended its startup on a missing `KafkaTemplate` or `StringRedisTemplate` bean, and one with
  its own `KafkaTemplate` started and received none of its `@KafkaListener` messages, with no error. The application now
  also says it in its code: where a class it registered or scanned names Spring for Apache Kafka
  (`org.springframework.kafka`), Spring Data Redis (`org.springframework.data.redis`) or Redisson (`org.redisson`), the
  auto-configurations of that infrastructure stay; the other one's are still left out. **Limit:** only the classes
  Spring scanned or was given are read, not the ones they import; an application whose only use is there, or that
  relies on a dependency alone with the default address, still says it with a connection property. Spring Boot's
  Kafka auto-configurations are no longer left out at all: Contexa's starter brings no Kafka, its own Kafka beans are
  the distributed mode's only, and an application that had Spring for Apache Kafka without a property or a class naming
  it lost its `kafkaTemplate`, factories and listener support (19 beans). Only Contexa's own Kafka auto-configuration
  stays out in standalone mode. **Check:** an application with Spring for Apache Kafka on its class path now gets
  Spring Boot's Kafka beans in standalone mode, as it does without Contexa.

- **A WebFlux application's functional routes are refused before Contexa touches its database.** Contexa runs on the
  servlet stack and never maps a `RouterFunction` of WebFlux, so it ends such a start with
  `Contexa runs on a servlet stack, and this application has WebFlux routes that it never maps: [...]`. It said so only
  when every bean existed: by then it had installed its schema in the database it was given, and the refused start
  left 152 tables, their seed rows and the `vector` extension behind, in the application's own database where the two
  were shared. The routes are now read from their bean definitions, before a single bean is created, and the refused
  start leaves nothing; the words of the refusal are the same. **Limit:** routes declared as something wider than
  `RouterFunction` (a `@Bean` method returning `Object`) are still found only when the beans exist.

- **A build that runs Spring AOT processing is told that Contexa does not support it.** Contexa supports neither
  Spring AOT processing nor native images: its beans are not ones Spring can write as code. A build that ran
  `processAot` on an application with `@EnableAISecurity` ended on one of them, with
  `Code generation does not support org.springframework.statemachine.config.builders.StateMachineConfigBuilder`, which
  names neither Contexa nor what to do. It now ends with
  `Contexa does not support Spring AOT processing or native images, and this build runs AOT processing on an application with @EnableAISecurity: build it without AOT processing, or remove @EnableAISecurity.`
  That is said before Contexa looks at its database or its settings, so a build where the database is down is refused
  as well, rather than given code with Contexa left out. A build with `contexa.enabled=false` is not refused; nothing
  changed for it, nor for an application that starts without AOT processing.

- **Contexa no longer brings Guava into an application.** `contexa-iam` declared `com.google.guava:guava:33.4.8-jre` for
  two calls, so an application that had an older Guava (33.0.0 with Spring Security's SAML 2 support, for instance) got
  it raised to that version once the starter was added. Contexa does not use Guava any more and declares none; an
  application keeps the version it had.

- **A start that two JCache providers stopped says why.** `contexa.infrastructure.mode=distributed` needs
  `org.redisson:redisson`, which brings a JCache provider. An application with a provider of its own (Ehcache, for
  instance) then has two, Spring Boot picks none, and the start ended with `required a bean of type
  'javax.cache.CacheManager' that could not be found` and nothing of the cause. The failed start now names the two
  providers and what to set: `spring.cache.jcache.provider`, for example
  `spring.cache.jcache.provider=org.ehcache.jsr107.EhcacheCachingProvider`. Contexa changes no setting of the
  application's cache.

- **Three more refused starts say why in two lines.** An application on Spring Boot 4, one whose
  `contexa.datasource.url` names the database of `spring.datasource.url` without the approval settings, and one that
  leaves out `spring-boot-starter-web` were refused with a stack trace and, in the last case
  (`NoClassDefFoundError: jakarta/servlet/Filter`), without a word of Contexa's. Each is now refused with a description
  and an action, as the other refusals are. What is refused did not change.

- **An application written for WebFlux is told which of its beans do not run.** Contexa brings the servlet stack, and
  Spring Boot then starts such an application on it without a word. Its `WebFilter` and `SecurityWebFilterChain` beans
  are never called there; the start now logs a warning that names them. Such an application is refused, as before, only
  when it has functional routes or sets `spring.main.web-application-type=reactive`. One that declares no WebFlux bean
  (its controllers only) is the same, class for class, as a Spring MVC application with Contexa, so nothing at the start
  can tell it; the line of what comes with Contexa, which every application gets at INFO, now ends with Spring MVC and
  says that Spring Boot runs the application on the servlet stack, one written for WebFlux too.

- **Cancelling an MFA sign-in is answered at once, however many cancel together.** Each cancel handed a task to the
  shared executor that slept five seconds and then released the cancelled flow. Past the executor's ten threads and
  its queue of a hundred the task ran on the request thread: of 300 cancels sent together 240 were answered after
  four seconds or more (half after five, the last after ten), and the executor's other work, the saving of audit
  records, waited behind the sleeping tasks. The flow is now released in the request, once its answer is written.
  A later request of a cancelled flow is answered as before (`400 MFA_SESSION_INVALID`). **Check:** 300 and 1000
  cancels sent together are all answered within 0.2 seconds.
- **A verification submitted too late says so.** A code submitted after the time of its challenge
  (`contexa.auth.mfa.challenge-timeout-ms`, five minutes) ends the sign-in, and was answered by an error of the
  container: `403 {"error":"Forbidden"}`, with nothing a page could tell the person. The same went for a submission
  past the attempts allowed, in a state that takes none, or for a factor without a filter. These are now answered in
  the form of the flow's other answers, with a code and a message: `MFA_SESSION_EXPIRED`,
  `MFA_RETRY_LIMIT_EXCEEDED` (both with `redirectUrl`, the sign-in page of the flow), `MFA_INVALID_STATE` and
  `MFA_FACTOR_MISCONFIGURED`. The status codes and what happens to the sign-in are unchanged.
- **After an MFA sign-in the browser goes back to the page it asked for.** A request for a protected page is kept
  while the browser is sent to sign in, and Spring Security keeps it with a full address (`http://host/path?query`).
  The sign-in handlers of Contexa refused every address that names a host, so they refused every kept request: after
  an MFA sign-in, with the session state or the token state, and after a REST sign-in with the session state, the
  browser went to the default page and never back. A single form flow, which Spring Security answers, was not
  affected. The handlers now follow the path and the query of the kept address, so the browser stays on the site it
  signed in on whatever host that address names; an address a browser reads as another site (`//host`) and the
  requests a browser makes by itself (`/favicon.ico`, `/.well-known/`) are still not followed. Without a kept
  request the browser goes where it went. **Check:** ask for a protected page without a sign-in, complete the MFA
  sign-in, and `redirectUrl` of the answer is that page (`/` before).
- **The address after a sign-out that an application names is used, with the session state.** A flow with
  `.session(...)` wrote its own address after the application's settings, so a `logoutSuccessUrl(...)` or a
  `logoutSuccessHandler(...)` in `global(...)` or in the flow's `logout(...)` option was dropped without a word, and
  every sign-out went to `/contexa/admin/login` (to `<prefix>/mfa/login` for an MFA flow with a prefix). That address
  is now a default, given before the application's settings: what the application names is where the browser goes,
  and without one it goes where it went. The address of the sign-out itself stays `/logout` (`<prefix>/logout`): the
  Zero Trust filters and the filter of an unfinished MFA let a restricted session through to that address, so a
  `logoutUrl(...)` of the application is not used. With the token state the answer after a sign-out is still the
  `contexaOauth2LogoutSuccessHandler` bean's. **Check:** with `form(form -> form.logout(l ->
  l.logoutSuccessUrl("/bye")))` and `.session(...)`, `POST /logout` answers 302 to `/bye`.
- **A flow with `authorizeStaticPermitAll(...)` starts next to rules that end with `anyRequest()`.** The static paths
  of a flow are added as authorization rules after the rules of the global customizer, and Spring Security takes no
  rule after `anyRequest()`: with the usual `authorizeHttpRequests(a -> a....anyRequest().authenticated())` in
  `global(...)` the application did not start ("Can't configure mvcMatchers after anyRequest"). Where the rules are
  closed that way, the static paths are now opened ahead of the rules, and every other request is decided by the
  rules as they are. Where the rules are left open, nothing changes: the static paths stay rules after the
  application's own, so an earlier rule of the application still decides a path both match. **Check:** with
  `anyRequest().authenticated()` in `global(...)` and `form(form -> form.authorizeStaticPermitAll("/assets/**"))`,
  the application starts, `GET /assets/app.css` is answered without a sign-in, and a protected page still asks for one.
- **`mfa.policyProvider(...)` decides for its flow.** The DSL took the provider and nothing asked it: every decision
  of every MFA flow came from the provider bean, so a flow that named a stricter or a lighter policy got the default
  one. The provider bean now hands the four questions of a flow that names its own provider to that provider (whether
  factors are needed, the next factor, whether a factor is available, how many are required), and the AI adaptation
  is not put on top of its answer. A provider written around the bean (ask the default, then tighten the answer) gets
  the bean's own answer and is not handed its own question again. A flow that names none is decided as before.
  **Check:** an MFA flow with `policyProvider(...)` whose provider answers that no factor is needed completes the
  sign-in at the password step.
- **The generated sign-in page of a REST flow is at the address the flow signs in at.** The page was fixed at
  `/api/login` and posted there. A flow with `rest(rest -> rest.loginProcessingUrl("/api/auth"))` showed the page at
  the old address, where its POST met 404, and nothing at the new one. The page is now shown at, and posts to, the
  flow's `loginProcessingUrl`. **Check:** with `loginProcessingUrl("/api/auth")`, `GET /api/auth` shows the page
  and `GET /api/login` is 404.
- **A `formLogin(...)` of the global customizer that a form flow replaces is said at the start.** Spring Security
  keeps one form login per chain, and a `form(...)` flow puts its own in the place of the one written in
  `global(...)`: its `loginPage`, `failureUrl` and the rest were dropped without a word. The behaviour is the
  same, and the start now logs a warning that names the flow and says to write the settings in the flow
  (`form(form -> form.loginPage(...))` or `form.rawFormLogin(...)`).
- **A mail server that answers slowly no longer stops every sign-in.** The mail of a sign-in was sent on the thread of
  the request that asked for it, and JavaMail waits without end where no timeout is set. With a mail server that greeted
  one connection a second, 400 requests for a code at once held every request thread: 89 were answered and 311 got no
  answer in 90 seconds, and the application did not answer its health check for the whole of that time. The mail is now
  sent on Contexa's own mail threads, as the entry on a mail server that does not answer says: at most
  `contexa.auth.ott.email-max-concurrent-sends` (64) mails are being sent at one time and 32 more wait for a thread, a
  mail past them is refused at once, and the request waits for its mail, waiting or being sent,
  `contexa.auth.ott.email-send-wait-seconds` (5) at most and then fails as an undelivered mail does (in Contexa's MFA
  flows `503 OTT_CODE_NOT_SENT`, as above); a mail whose request gave up while it waited for a thread is not sent. The
  mail itself goes out with the application's own mail settings. A limit of time on the steps of the SMTP conversation
  is set only on request, with `contexa.auth.ott.email-smtp-timeout-seconds` (0, none): the mail sender is the
  application's, so a value is written into that sender where `spring.mail.properties.mail.smtp.*timeout` names none
  and bounds the application's other mail too. A first form of this fix set ten seconds by default; a mail server that
  answered after twelve then failed the code it had delivered before (500 after ten seconds), so the default is none.
  **Check:** more code mails at one moment than the mail threads and the 32 places behind them are refused at once,
  and a mail the server takes longer than the wait to accept is answered as not sent though the server may still
  deliver it.
- **A code request with no code in it counts as a failed attempt instead of stopping the sign-in.** The submission was
  put on record before the request was looked at, and a request with a missing, empty or blank `token` was then passed
  on by the code filter: the answer was 404, the flow waited for a verification that never ran, the right code got 429
  for ten seconds and after that the flow was invalid. Such a request is now a failed attempt of the factor (401, one
  attempt counted) and the right code completes the sign-in.
- **The same code sent twice under one request id is verified once.** With an `X-Request-Id` (or
  `X-MFA-Request-Id`) a second submission was answered with the outcome of the first, "accepted", and went on to the
  code filter as well: of ten requests at once none completed and one got 500. The repeated submission is now told to
  retry (429, `VERIFICATION_RUNNING`) and one request completes.
- **A factor selection that names no factor of the flow leaves the sign-in where it is.** The flow was moved to the
  selection state before the name was checked, so one request with an unknown name (`MFA_TOTP`, `OTT`) took the
  challenge in progress away: the code already mailed was refused (400), and asking for another did not bring the flow
  back. The name is checked first; the selection is refused (400) and the code still completes the sign-in.
- **A sign-in by mail code alone goes on to the page that takes the code.** After the code was requested the browser
  was sent to `/mfa/ott/code-sent?...`, a page of the MFA pages that a single mail-code flow does not have (404). It
  now goes to the flow's own page: the one its DSL names with `defaultSubmitPageUrl(...)`, and `/login/ott/verify`
  where it names none; the name asked for is not in that address. An application that named a "code sent" address of
  its own (`contexa.auth.urls.factors.ott.code-sent`, anything but the default) has a page there, and is sent to it as
  before, with the parameters it had (`email`, `type`, `flow`, `repository`). **Check:** with that address set to a
  page of the application the browser goes there and the page answers; with none set it goes to `/login/ott/verify`.
- **A failed password step of an MFA flow goes back to that flow's sign-in page.** A form submitted without the
  script was redirected to a fixed `/login?error=...`, which an MFA flow does not have (its page is `/mfa/login`, under
  the flow's prefix): 404. The redirect and the `nextStepUrl` of the JSON answer now name the address the flow's DSL
  gives with `failureUrl(...)`, as it is, and the flow's own sign-in page with `?error=...` where it gives none; until
  now a `failureUrl` of an MFA flow's password step was not used at all.
- **A request sent to the addresses of one MFA flow while the sign-in in progress belongs to another is refused.**
  With two MFA flows, such a request was passed on unchecked to the other flow's own filters, which verified the code
  and then failed on the state (500). It is refused with 400 `MFA_FLOW_MISMATCH`; the sign-in in progress is untouched
  and its code still works at its own address.

- **Turning the thinking of an Ollama model off no longer throws away the call's options.** When a model matched
  `contexa.llm.model-capabilities.ollama.disable-thinking-patterns` (or the call set `disableOllamaThinking`),
  `ProviderAwareChatOptionsFactory` read `ThinkOption.ThinkBoolean.DISABLED` as an enum constant. Spring AI 1.1 defines
  `ThinkBoolean` as a record with static constants, so the lookup threw `ThinkBoolean is not an enum class`; the factory
  logged an error and fell back to the model's default options, and the call ran without its runtime model, sampling and
  answer limit (`numPredict`) and with the thinking on. The constant is now read as a static field, and a thinking that cannot
  be turned off is logged as a warning while the rest of the options are kept. A setup that names no pattern was not affected.

- **An application with a Spring AI Ollama model of its own starts beside Contexa.** With an Ollama embedding model bean of
  the application's and Contexa's Ollama address set, the start stopped with `Duplicate embedding runtime selector`: the
  model id of every Ollama bean, Contexa's own included, was read from the application's `spring.ai.ollama.*.options.model`,
  so both got the same id, and the same held for the chat models. Contexa's own model beans (`contexaOllamaChatModel`,
  `contexaSharedOllamaEmbeddingModel`, `contexaDedicatedOllamaEmbeddingModel`) now answer to the model they run, from
  `contexa.llm.chat.ollama.model` and `contexa.llm.embedding.ollama.model` or Contexa's defaults (`qwen3:8b`,
  `mxbai-embed-large`), and a model id the application's bean and Contexa's both run is no ambiguity: Contexa's bean
  answers to it, the application's to its own name. Two beans of the application that answer to one model id still stop
  the start.

- **An identical strategy request that is already running is refused, as the documentation says.** `AINativeProcessor` took the
  lock of a strategy under the node name as its owner, and the lock lets its own owner in again. The node name is
  `contexa.security.plane.agent.name`, `SecurityPlaneAgent-1` unless it is set, the same on every node, so the second identical
  request was always let in and `Strategic operation conflict` never came, in standalone mode or in a cluster. Each run now takes
  the lock under an owner of its own (the node name and a random part), once for each subscription of the `Mono` or `Flux` it
  returns, and gives it back when it ends, fails or is cancelled. The refusal is a `StrategicOperationConflictException` (an
  `AIOperationException`). `POST /contexa/admin/api/ai/policies/generate` answers 409 for it instead of 500, and resource naming
  and condition template generation, which answered any failure with default names and templates, now stop instead of saving
  defaults beside what the running request saves. A lock store that cannot answer is no longer reported as a conflict: the call
  fails with `Strategic lock unavailable` and nothing runs without the lock. The lock lasts at most 30 minutes, so a node that
  stops while holding it in distributed mode keeps an identical request out until it expires.

- **SHADOW now decides, remembers and learns as ENFORCE does, and applies nothing.** SHADOW ended before the final decision was stored, so the ALLOW that answers a user for the next minutes did not exist and every request of a user was analysed again: a 1,000-user trial asked the model 2.15 times as many questions as ENFORCE (2,145 decisions for 1,000 users), and a trial in SHADOW cost that much more than the same traffic in ENFORCE. SHADOW also learned nothing of a user's usual behaviour (baseline, work profile, role scope, decision documents), so the model judged a user it had allowed as new again, and the statistics of a trial were not those of ENFORCE. SHADOW keeps its decisions in a memory under keys of its own (`shadow::`), with the rules and lifetimes of the store ENFORCE uses; only the counting of decisions reads it (the skip of a user already decided, the queue recheck, the synchronous `@Protectable` service, the action an event records). What enforces a decision keeps reading the repository, which holds no decision of SHADOW, so nothing a shadow decision says can stop a user, and a switch to ENFORCE starts without the decisions of the trial. An ALLOW of SHADOW is learned and its context observations and decision document count as ENFORCE's do. What restricts the user is still not done: no block, no challenge, no held request, no narrowing of an agent's scope, no risk signal. The data of a deleted account leaves the memory with the rest. While the store that records decisions refuses writes, SHADOW suspends new analysis of the user's context as ENFORCE does (the model is asked once for each user, not once for each request: 12 questions, not 72, for 12 users asking six times). **Check:** the same 1,000-user test gives 1,000 decisions (ALLOW 900, BLOCK 50, CHALLENGE 50) in both modes, the same keys and the same decision documents; what only ENFORCE leaves is the block, the stopped requests, the challenge sessions and the enforcement result of the audit record (`OBSERVED_ONLY` in SHADOW).

- **Failed sign-ins from one new address, at the same moment, no longer fail a database statement each.** The first failure of an address inserts its row in the table of login attempts per address; failures that came together all found the row missing and all inserted, and every one that lost the unique key left a failed statement in the database log and an `UnexpectedRollbackException` on the commit of the caller (seen with 1,150 sign-ins in seven seconds in the full mode). The failures of one address now take turns before the insert (a lock chosen by the address) and the later ones see the row the first made; the loss of a race between servers is still taken as "the row exists" and the failure is counted again. The upserter no longer swallows the key violation inside its own transaction, which had left that transaction rollback-only.

- **A call that timed out in the middle of the line at a model server stopped every call behind it.** `ModelServerGate` kept its
  waiters in a line and took a leaver out by equality; waiters of the same kind, model and line are equal, so a waiter in the
  middle that timed out or was interrupted took out the first one instead and left its own entry at the head with no thread
  behind it. Admission compares the head by reference, so no call went in until the next timeout (about 175 s with the server
  idle, measured on a slow model). A waiter now takes out itself.
- **Recording a timeout failed with `ConcurrentModificationException` on a slow model.** The metadata of an analysis attempt is a
  synchronized map, so that the analysis can write while the budget thread reads it; five steps replaced it, when they made it
  writable, by a plain map, and the two threads met in it (34 of 128 timeouts on a slow model). They keep the guarded map now.

- **A console form that fails with a message now shows the message.** A role a hierarchy still names, a group role that
  does not exist, a hierarchy that exists already, a user name taken and a password the policy refuses each answered an
  error page (`UnexpectedRollbackException: Transaction silently rolled back because it has been marked as
  rollback-only`) instead of the message: the controller methods of the users, roles, groups and role hierarchies
  opened a transaction of their own, the service they called joined it, and the service's exception marked it for
  rollback before the controller caught it. These methods no longer open a transaction, the services keep theirs, so
  the refusal is rolled back there and the page the person returns to says why. Nothing else of them changes.
- **A role that accounts or groups still hold is refused with who holds it, and a group with role permissions can be
  deleted.** Deleting a role an account holds failed in the database with a foreign key nobody can read, and deleting a
  role a group holds took it from the group without a word. The role is now refused, before anything is changed, with
  how many accounts and groups hold it and the order to revoke it from them first. Deleting a group failed in the
  database when roles had been given to it in the access center with their permissions; the group's permissions now go
  with the group, as its memberships and roles do. **Check:** a role that groups hold can no longer be deleted until it
  is taken from them, and the refusal of the console's last administrator on deleting the administrators' role is now
  this one.
- **The policy center answers a policy it refuses or fails to write instead of ending in a failed commit.** Making a
  policy from the center, a quick policy, a rollback to a version, a batch, the migration and the cleanup of policy
  expressions and the reset of resources each opened a transaction that the services they call joined; a callee that
  refused or failed marked it for rollback before the center caught what it threw, and the commit at the end raised
  `UnexpectedRollbackException` in place of the answer. The calls that answer a failure now end in a transaction of
  their own, the migration and the cleanup roll back as a whole, and the items of a batch (and the resources of a reset)
  are written one transaction each, so an item the database refuses is answered as that item and the others are written.
- **A permission that roles were given to groups or accounts with is refused with where it is used.** Deleting it failed
  in the database with a foreign key nobody can read; it is now refused, before anything is changed, with how many group
  and account assignments carry it and the order to revoke it from them first.
- **A policy form that is refused now shows the refusal.** Creating a policy without a name, editing or deleting a
  policy that is not there, and approving a policy approved already or rejecting one rejected already each answered an
  error page (`UnexpectedRollbackException`) instead of the message, for the reason the user, role, group and role
  hierarchy forms did: the controller methods opened a transaction of their own that the service joined. The five write
  methods of the policy controller no longer open a transaction; the service keeps its own, so a refusal is rolled back
  there and the policy center's list says why. Nothing else of them changes.
- **Editing an administrator of the console no longer fails when the account keeps a group.** Saving the user form of an
  account that was an active administrator, or setting its groups in the access center, answered an error
  (`EntityExistsException: A different object with the same identifier value was already associated with the session`)
  and kept nothing whenever the account kept at least one of its groups, which is every edit that does not empty them.
  The groups were dropped and made again under the same key, and the check of the last administrator that follows reads
  the roles, which writes what is pending while the dropped row is still in the session. The groups an account keeps are
  now left as they are: only the groups dropped are removed and only the new ones are added. Accounts that were not
  administrators were not affected.
- **The permission list and the page of a permission no longer fail when a permission guards a resource.** Opening
  `/contexa/admin/permissions` answered 500 (`LazyInitializationException: Could not initialize proxy
  [ManagedResource#...] - no session`) as soon as a permission made from a resource, in the policy center's "Create
  Permission & Policy" or by defining a resource, was among those listed, and so did the page of such a permission, so
  the warning before it is deleted could not be opened from the list. The screens read the resource of each permission
  after the session of the query had ended. The permission queries now read the resource together with the permission:
  in the list, in a search, on the page of one permission and in the permission an update hands back, which the page is
  shown from the cache. Permissions that guard no resource were not affected.
- **A policy made for a role whose name does not start with `ROLE_` now lets that role's people through.** A role named
  `sales` gives its holders the authority `ROLE_SALES` (`ROLE_` and the name in capitals), but the policies made for a
  role, in the policy center's quick panel, by a business rule and by the automatic policy of a role, asked for the
  name of the role itself, so nobody passed while the policy matrix showed the role as allowed. Those conditions now
  ask for the authority the role gives, written by one rule (`RoleAuthority.authorityOf`), and the policy matrix, the
  referential check of an AI policy, the roles shown when a business rule is opened for editing and the warning before
  a role is deleted read that same name. A role whose name starts with `ROLE_` is asked for as before, and stored
  conditions are not changed. **Check:** a policy made earlier for a role without the prefix still asks for the bare
  name and lets nobody through: make it again, or write its condition with `ROLE_` and the name in capitals.
- **A role whose permissions guard no resource no longer ends its automatic policy in an error.** The policy that
  follows a role's permissions applies to the resources those permissions guard, and a policy needs at least one. A
  role holding only permissions with no resource raised "at least one target is required" in the background and made no
  policy. Such a role now has no automatic policy to make, and the log says so at INFO. A role with a resource gets its
  policy as before, and a role that had its policy and loses its last resource keeps that policy updated.
- **The policies listed before a role or a permission is deleted are the ones that name it.** The list searched the
  conditions for the name as a part of any text, so the role `O` listed the policies of `ROLE_OTHER`, and a `_` or `%`
  in a name matched other names. It now lists the active policies with a condition literal exactly equal to the name,
  each policy once: a role is searched by the authority it gives and by its own name, the form older conditions have.
- **The log says again which partitions the security event consumer holds.** Since the consumer's decided-record listener replaced the container's own, the lines `partitions assigned`, `partitions revoked` and `partitions lost` were no longer written, and a runbook or a check that waits for the first of them found nothing. The listener writes the three lines itself, with the consumer group in front, as Spring Kafka does.
- **A role's policy is made after the role is saved.** The policy that follows a role's permissions was made on another
  thread as soon as the change was announced, before it was committed: a new role was not found ("Role not found for
  synchronization") and a changed one was read with its old permissions. It is now made after the commit, and a change
  that rolls back makes none.
- The role hierarchy diagram shows each role's own name: `R&D` no longer reads `R&amp;D`, a name with `<` is no longer
  cut, two names such as `R&D` and `R_D` are no longer drawn as one node in the confirm dialog, and a diagram that cannot
  be drawn shows its error state.
- Saving a menu with some of its fields keeps the others: a request without a parent no longer moves the menu to the top.
- The cancel button of the delete dialog, the policy center's loading text and two Korean sub-menu labels of the quality
  inspection show their text instead of their message key.
- **A CHALLENGE no model decided stays short through a Redis outage.** What a server read last stands while Redis does not
  answer, and it stood for a CHALLENGE's half hour even when the CHALLENGE came from a failed analysis and lasts a minute. It
  now stands for that minute, and a CHALLENGE held for other sessions stands as long as what Redis holds of it.
- **A forced logout outlives a Redis outage.** A logout asked for while Redis was away, for a disabled or deleted account or
  by a risk signal, ended in an ERROR line and nothing else. It now waits in the memory of the node that was asked and is
  applied once Redis is back, the sessions and what a logout removes with them; the version that makes open sessions read
  their accounts moves on too. The audit log shows that it waited and that it was applied. Until then the sessions go on, and
  a restart of that node during the outage loses it: an ERROR says so at the stop, and the audit record stays. A risk signal
  a store did not let Contexa act on is answered with an error and is acted on when it is sent again.
- **A sensitive resource does not go on without its method policies.** While the database does not answer, a call whose
  policies could not be read went on, and a DENY among them was missed. A call to a resource declared sensitive is now
  refused for that request with a CHALLENGE, whatever the model answered: a decision does not speak for a policy. A general
  resource goes on as before, and in SHADOW nothing is refused.
- **A double click on the right code no longer ends the sign-in.** A second request that reached a flow being verified
  ended the flow: both clicks failed and the user started again with a new code. The second request is now answered
  `429 MFA_BUSY_RETRY` and changes nothing, so wrong codes sent at once are read one at a time and the limit on the codes
  read stands. A verification that has not moved for `contexa.auth.mfa.state-machine-timeout-ms` (10 seconds, a setting
  without effect until now) ends the flow as before.
- **The in-memory stores have a limit in bytes.** The session histories, the work profile and role scope observations and
  the personal and organization baselines of standalone mode were bounded by count only: by calculation 8 GB of session
  history at worst, and about a hundred users' work profiles past a usual heap. Each now keeps within a twentieth of the
  heap, between 16 MiB and 512 MiB; past it the session, user, scope or baseline written the longest ago goes whole, and a
  WARN says so at most once a minute. What a decision reads changes only past the limit, by the oldest input. Redis keeps
  to its own memory limit.
- **The line of analyses has a limit.** Events coming in faster than they were analysed queued without end. A twentieth of
  the heap, at most the monitoring queue's size, now bounds what is accepted and not finished. An event past it is not
  analysed: it stays a fact of its session, it is counted, and an ERROR says so at most once a minute. Nothing upstream
  waits for room, and a full line counts as the analysis being behind.
- **A synchronous call no longer waits 40 seconds for a store that is down.** The analysis of a synchronous call runs off
  the request's thread, on the application's own Redis client. While a store is down the request now waits three more
  seconds at most: a verdict in that time still answers, a restriction in force stands, and otherwise the call is the
  outage it is, which lets a person through and answers an agent that the analysis is busy.
- **An application on Spring Boot's own user keeps it with only the starter added.** The OAuth2 libraries the starter brings
  made Boot give that user up, so its generated password was gone and nobody could sign in. An application that configures
  OAuth2 or SAML in its settings still gets no such user, as without Contexa; one that signs in through OAuth2 with beans of
  its own and no such settings keeps a user nobody knows the password of.
- **A Contexa database the account may not fully use no longer stops the application.** An account that may not create the
  `vector`, `hstore` or `uuid-ossp` extension stopped a `HOST_OWNED` start with a stack trace. The application now starts
  without Contexa, as it does when the database is down, with one ERROR that names the statement an administrator runs. The
  ERROR for a database that is down now reads "cannot be used".
- **`DISABLED` and `OBSERVE` send nothing to the analysis.** Sign-ins and other events still reached the model, at the
  model's cost, although a protected method did not. Nothing is analysed or kept for the session in these modes now.
- **The first requests after a start are decided.** The agent started after the web server had opened, and an event of that
  moment was dropped, so the first user passed without a decision. It now starts before the server opens.
- **The console's policy list reads a page.** Each opening read every policy into memory and cut the page there
  (`HHH90003004`).
- **A user of Contexa no longer gets a second row.** Where Contexa owns the sign-in the bridge made a copy `brg_<hash>` of
  each signed-in account, and what read the subject of a request read that copy, without the account's groups and roles. It
  now reads the account. Rows an earlier version made stay in `ctxa_users`. The console's user list shows a copy of an
  application's user under the application's name for it.
- The start names an `actions` value of `@Protectable` outside the action families; the value had no effect on the request.
- An MFA code submitted after its session ended counts against no account, and writes no ERROR. It was sent to the lock's
  count from the failure handler, which failed there for want of a transaction; the account's failures are counted by the
  failure event of the sign-in, as before.
- Lifting a block record that is lifted already, or deleting one still in force, is answered with 409 by the block list's
  API, and an id with no record with 404, instead of 500 with an ERROR stack. The console's pages say why without an ERROR.
- **A CHALLENGE decided in the request takes the browser SDK to the step-up.** The request filters named it in `error` and a
  synchronous decision in `code`, so the SDK, which follows `error`, stayed on the page. Both answers now carry `error` and
  `code`: `error` is `MFA_CHALLENGE_REQUIRED` where a step-up can go on and `ZERO_TRUST_CHALLENGE` where none is offered, `code`
  is `ZERO_TRUST_CHALLENGE`. A synchronous answer also carries `challengeNoticeUrl`, and every other synchronous refusal
  carries its code in `error` too.
- The guidance for running without decisions names `contexa.security.zerotrust.mode=DISABLED`. The
  `contexa.autonomous.enabled=false` it named stopped the start of an application with `@EnableAISecurity`, on a bean of
  Contexa's. That setting takes away the decision engine all of Contexa reads, so an application that keeps its sign-in now
  writes one ERROR and starts without Contexa, as with Contexa's database down; where Contexa owns the sign-in the start is
  refused and says why. To turn off only the decisions, use `contexa.security.zerotrust.mode=DISABLED`.
- A new session of a user no longer writes `Context binding hash mismatch` at ERROR: it is the ordinary way to a new decision.
- Contexa adds no `BeanPostProcessorChecker` line to an application's start log.
- **A store outage is no longer an outage of the application.** Redis or Contexa's database that stops, freezes or runs out
  of connections used to hold every request of a signed-in user, the pages no decision protects included: a minute for each
  read on Redis, and a minute on the pool. A request now waits about a second once and then not at all, and everything
  comes back by itself. The application's own Redis client and pool settings are not touched, and the engine's threads keep
  their waits. While a store is away a protected call goes on as the operating mode specifies, and the interval is written
  to the log and the audit log as calls without a decision.
- **A restriction outlives the outage.** A BLOCK, CHALLENGE or ESCALATE this server read stays in force while Redis does not
  answer, and a BLOCK this server never read is found in `ctxa_blocked_user`.
- **A technical failure is no denial.** An authorization check that did not finish is recorded as `UNKNOWN`, not `DENY`, so
  an outage no longer ends in a permanent BLOCK of normal users.
- **Authenticated Kafka works.** Contexa's clients take `spring.kafka.security.*`, `ssl.*`, `properties.*` and SSL bundles as
  Spring Boot does; what Contexa's delivery depends on stays Contexa's.
- A start that Redisson's JCache provider stopped says why and names `spring.cache.type=caffeine`.
- The start names Redis Cluster at ERROR, which this release does not support, and, in standalone, what a restart ends:
  the decisions kept in memory, while a BLOCK the block record holds in force is written again.
- **No request reads as undecided while an ended ESCALATE is being replaced.** Concurrent readers of an ESCALATE past its
  time could answer PENDING_ANALYSIS: one found no analysis, another wrote the replacement, and the first then met the
  new last-verified record. The replacement now answers them too, in both repositories.
- **`@EnableAISecurity` can stand on any configuration class.** Declared on the class that also declares the application's
  `PlatformConfig`, or on one parsed before it, the application stopped at start with two `PlatformConfig` beans. The
  application's configuration classes are now parsed first, so every conditional bean of Contexa's configuration gives way
  to the application's wherever that is declared. Contexa's values reach the `Environment` after those classes are parsed
  and before the auto-configurations.
- **A decision at a protected method is answered by Contexa whatever exception handlers the application has.** A catch-all
  `@ExceptionHandler(Exception.class)` at the top order turned a CHALLENGE into its own answer and ended a BLOCK with a
  broken connection. `ZeroTrustEnforcementExceptionResolver` now answers Contexa's own exceptions ahead of every advice, of
  a handler inside a controller and of an application's resolver. The answer is always JSON, in Contexa's field names; every
  other exception stays the application's.
- **A `@Protectable` method runs in `@Scheduled` and `@Async` work.** A call on a thread that holds neither a user nor a
  request failed with `AuthenticationCredentialsNotFoundException`. There is no one to decide for, so it now runs: the first
  run of each method writes a warning, and `ctxa_ai_security_llm_trigger_suppression` keeps a `RAN_WITHOUT_USER` row a minute
  per method with the calls counted. A user carried into the thread is decided, and a request with no user stays refused.
- **A live session id no longer leaves the running application.** The sealed evidence, the audit log, the decision
  observations, the vector store and the model's input name a session by a reference (`sid-` and 24 hex digits of its
  SHA-256): two records of one session carry the same reference, and the reference signs nobody in. The session stores
  and the event a node hands to another keep the id, since they are keyed by it. Rows already stored stay as they are.
  The `session_id` of the audit log and the observations is now that reference, so it cannot be matched to a live
  session: `ctxa_active_sessions` and the session store still hold the id.
- A query string keeps the names of its parameters, not their values (`pin&newPwd`): in the sealed evidence, the decision
  observations and the session's records. A part without `=` is left out, since it may be the value itself. The model's
  input never held a query.
- The arguments of a protected method hide the value of a pin, a passcode, an OTP, a card's security code or a social
  security number as they hide a password or a token, by the argument's name. The name stays, and the other arguments
  stay as they were: the v21 prompt reads them, and the seal keeps what the model read. The value of a secret passed
  under an unrelated name cannot be told by its name, and a class compiled without `-parameters` has no names to read.
- The analysis key kept with a decision names the session by its reference.
- **A sealed package changed without the signing key no longer passes the re-inspection.** Where the installation signs,
  a package without the signature it should carry fails instead of reading as not verifiable, whatever schema it names:
  a decision changed, its schema lowered and its hash computed again used to pass in full. Packages captured before the
  oldest signed package kept are the ones sealed before a key existed and stay as they were. Run a re-inspection after
  this version to read the packages already kept: the inspector version moves to 28.
- The re-inspection follows `previous_package_hash`: the package after one that was removed fails, naming the hash that
  is gone. A package the retention may have taken (older than the shorter of `retention.period` and
  `retention.clean-period`) is no finding. The limits of the seal are in `SECURITY.md`.
- The console's version comparison and shadow pairs read the sealed decision, which the package hash covers, not the
  `decision_jsonb` copy beside it. Its package list and resource counts read the sealed request facts the same way, not the
  `request_facts_jsonb` copy.
- **A key nobody held no longer leaves a sealed package unread.** With keys configured in
  `contexa.security.evidence.signing`, a package from the time the active key signs that names a key the installation does
  not hold fails instead of reading as not verifiable. Packages from before that time keep reading as not verifiable, as
  every package does under an ephemeral key. A package lowered to an older schema with any text as its signature no longer
  passes either. Run a re-inspection to read the packages already kept: the inspector version moves to 29.
- **A decision record follows the same rule.** Once older sealed records are kept, a record without its hash or signature
  shows as changed on the security monitor instead of as not verifiable, and so does one that names a key never held once
  older records are signed with the active key. A custom `EvidenceSigner` answers `keepsItsKeys()` to take part in this.
- What a person is asked to confirm for an agent keeps the request's path and query, but a value that opens something is
  masked: by the name of its parameter (`token`, `pin`, `password`, ...), by its own shape (a signed token, a provider's key,
  a national id), or inside a nested URL. The confirmation stays bound to the very request.
- A session id no longer reaches an approval request or the audit line of a model call: both name it by its reference.
- **A layer model set in `contexa.security.tiered.llm.layer1.model` or `layer2.model` runs with Anthropic from the
  settings alone.** The second layer used to run on the first layer's model without a word, and one chat model bean of
  the second layer's model pulled the first layer onto it too. Each layer's model is now made from the Anthropic chat
  model, with the same client and default options of its own, so a model that refuses sampling values is not sent the
  defaults of another one. No chat model bean of your own is needed.
- A layer model that cannot be made (no `contexa.llm.bindings.chat` binding and a provider other than OpenAI or
  Anthropic, or another provider's model id on Anthropic) is told at the start in one ERROR line: the layer, the model
  set and the model that runs in its place. The application starts as it did. A wrong model id of the same provider
  cannot be told without a paid call and fails at the first call of that layer.
- A decision record names the model that answered, else the model that was asked. A decision that never reached a
  model (`QUEUE_TIMEOUT`, `REJECTED_BACKPRESSURE`) names none; it used to name the configured model.
- **Contexa no longer fills the application's heap under load.** Every request kept a snapshot of its session
  for 30 minutes after its decision, each with up to a hundred decoded decisions, so 10,000 requests took hundreds of
  megabytes and a 384 MB application stopped with `OutOfMemoryError` after about 1,500 decisions, in both infrastructure
  modes. What the requests hold now has a limit in bytes, a twentieth of the maximum heap between 16 MiB and 256 MiB: past
  it the committed requests give up their snapshots first, the longest committed first, and their committed mark stays,
  so nothing is recorded twice. A request no analysis reaches keeps only that mark. Nothing a decision reads changes: the
  session's history and the prompt are as they were. A later resolution of a request whose snapshot went reads the
  session again.
- The other per-decision places on the heap have a limit in bytes as well: the canonical contexts kept while a prompt is
  built (a thirty-second of the heap) and the documents of the cached vector searches (a thirty-second of the heap,
  beside `contexa.security.tiered.vector-cache.max-size`, which still holds); a search or a context not kept is resolved
  again to the same result. The prompt snapshots waiting for their sealing are held within a twentieth of the heap, the
  oldest going first. The event collectors keep the id and time of the recent events, not the events with their whole
  context. An AI operation that fails or streams to its end no longer leaves its audit entry in memory.
- **What an administrator changes reaches the sessions that are open.** Disabling a user ends the user's sessions at once,
  and a change of groups, roles, permissions or the role hierarchy is read again by each open session on its next request.
- **The console's administrator is not the application's user of that name** under `HOST_OWNED`: a BLOCK of one no longer
  locks the console of the other, in either direction, and the block list stays open to a console session.
- **A session under a BLOCK no longer lifts it itself.** The block list stays open to a blocked console session, but its own
  record and its own CHALLENGE take another administrator, or a verification passed in that session: the list then offers
  a one-time code to the account's address, or its passkey, at `/contexa/admin/blacklist/step-up`. No spelling of the name
  gets around this. An administrator's own record can no longer be deleted that way either, and the attempt is audited:
  `BlockedUserService.deleteBlockRecord` takes the acting administrator now. **A sole administrator needs mail configured
  and a real address on the account, or a second administrator**: without a factor nothing lifts the console's own BLOCK
  from the console. Under `CONTEXA_OWNED` the same rule reads the shared account, and its own record takes another
  administrator or a verification passed in that session.
- **The only administrator under a BLOCK has a way out** under `CONTEXA_OWNED`, where the console and the application share
  one account. After passing MFA on the screen of the BLOCK, an administrator reaches the people of the block list in that
  session, and no other page of the console or the application, the agents' tab included. A verification is kept for the
  session that passed it and ends with the BLOCK it answered.
- A BLOCK decided over a CHALLENGE that other sessions still held could be lifted through the CHALLENGE release. It stays.
- **A save of the console's system settings no longer fixes the zero trust mode.** While no mode is stored,
  `contexa.security.zerotrust.mode` applies and the form shows it; saving any other setting used to store that mode, and
  the setting of the next deployment then silently no longer applied. A form that names no mode, or the mode in effect, now
  leaves it unset, and another mode is stored as before. A row an earlier save filled keeps its value: set
  `security_zerotrust_mode` of `ctxa_system_settings` to NULL to hand the mode back to the setting.
- **Behind a proxy nobody named, one person's typing no longer stops everyone, and a forged header escapes nothing.** A
  sign-in is counted against the address it connected from, whatever `X-Forwarded-For` says, and the header never switches
  the address limit off or lifts a block of it. When a request carries the header,
  `contexa.security.tiered.security.trusted-proxies` is empty and the connection comes from a private range, a link-local
  address or the machine itself, that address may be a proxy with everyone behind it, so its limit is ten times the
  policy's and an ERROR names the setting. A connection from a public address, and any connection without the header, keeps
  the plain limit on the same count, so sending the header now and then gains nothing. The lock of each account works as
  before. **Set the setting if you run behind a proxy**: until you do, all users behind it share one count and one block,
  and anyone on that network who adds the header gets the ten times too.
- **A model outage no longer locks users out for half an hour.** A CHALLENGE no model decided (the analysis failed: an
  HTTP error, an empty or unreadable answer, a time-out) is marked, lasts 60 seconds instead of 30 minutes and gives way
  to what the model decides next. While it lasts the model is asked again about the same request, every 10 seconds, at
  most three times, so a model that is back frees the user without any step of theirs. A CHALLENGE or a BLOCK the model
  decided stands as it did: the mark never shortens or replaces one, in Redis or in memory.
- **The decisions after a passed step-up are told of it.** Under HOST_OWNED the application's sign-in stays as it was,
  so every later decision read `MfaVerified: false`, however recent the code. A passed step-up is now kept for an hour as
  a fact of the context it was passed in (the session, its address and its client): the requests of that context carry
  `mfaVerified`, `challengeVerifiedAt` and `lastMfaUsedAt`, under both ownerships. Another session of the user still reads
  it as `RecentMfaElsewhere`. The facts changed, not the wording of a prompt; what the model decides with them stands.
- **An event Kafka does not take is analysed where it was made.** Where a topic cannot be used (a broker that does not
  create topics, a broker that is down) a sign-in and an asynchronous `@Protectable` reached no decision. An event whose
  send fails, or that waited past a send's limit, now goes to the analysis of the node that had it, as in standalone,
  and to the dead letters as before. Every event keeps one id, so one that reached the broker after all, or that is
  replayed from the dead letters, is the same event and is not analysed twice. The publisher's queue still drops, counts
  and reports what it has no room for: nothing may hold the request's thread.
- **Filling the analysis no longer keeps a decision away.** With a slow model and many users a user the model would stop
  got no decision for as long as the load lasted. A session without a decision of the model now goes first at every
  line of the analysis (the session's turn, the analysis threads, a model server's gate), one user holds at most eight
  analyses however many sessions it opens, and a person's queued call that a decision in force answers is not analysed
  again: calls that waited behind a decision cost that decision and not one each.
- **While the analysis is behind, a sensitive resource does not go without a decision.** Behind means as many analyses
  in progress as `contexa.security.plane.llm-executor.backpressure-queue-threshold` (96). A call to a resource declared
  `importance = SENSITIVE`, or whose sensitivity is `HIGH`, `CONFIDENTIAL`, `RESTRICTED` or the like, with no decision in
  force asks for its analysis, waits three seconds for the verdict and is then refused with a CHALLENGE that is not
  stored. Any other resource passes as it did, and nothing changes while the analysis keeps up.
- **A synchronous `@Protectable` no longer holds the application's thread as long as the model is given.** A request
  waits for its verdict at most `contexa.security.zerotrust.agent.flight.wait` (40 seconds), a person's as an agent's.
  Past it the request is refused with a CHALLENGE that is not stored, the analysis goes on and stores its decision for
  the next request. An application on a slower model raises that setting.
- **A user can answer a CHALLENGE in `contexa.infrastructure.mode=distributed` whatever the sign-in is made of.** An MFA
  flow stored in Redis could not be read back when the sign-in held a read-only collection (a one-time token or a
  remember-me sign-in with Contexa's user or Spring's `User`, a JWT, an OAuth2 login) or an object the reading node
  cannot load, and the user could not go on. A stored flow now keeps of a sign-in of any kind only what the flow reads:
  the name, the authorities, whether it is authenticated and the facts of the login. The principal, the credentials and
  the application's classes no longer reach Redis, and a stored flow keeps the login's method and time as the in-memory
  flow does. An attribute that cannot be stored or read back (a value of the application's policy) is left out with an
  error in the log, and the rest of the flow stays.
- A stored flow that cannot be read now stops the request and stays as it is. It used to be replaced by the copy the
  request held, without the version check.
- A request running beside a write no longer finds no flow in Redis and ends it.
- Flows in progress in Redis when this version starts cannot be read and start again: the stored form changed.
- **The list of people with a stored baseline no longer grows with every person ever seen.** The index of users (and of
  organizations) in Redis was a set that every save added to and that was trimmed only when the users were counted
  (off by default) or a person's data was deleted, so with a retention of days it kept every person long after the
  baseline had expired. It is now ordered by when each baseline expires, and every save drops the entries that have
  expired. The set an earlier version left is moved into it the first time a server of this version saves, counts or
  lists (a baseline still stored keeps the time it has left) and is then removed; nothing is to be set up and the
  baselines are not changed. An earlier-version server that still runs beside a new one goes on adding to the old set;
  those people are indexed again at their next save.

### Added

- **A first start can be signed in to without any setting.** On a database without user accounts the sample accounts
  (`admin`, `manager`, `developer`, `user`, `finance`, password `1111`) are added, and the start log says so with where to
  sign in and where to change the password. `contexa.iam.seed.accounts.enabled` is now true by default; the accounts are
  added only to a database without accounts (their group rows name the user ids 1 to 5) and not when
  `contexa.iam.seed.admin.password` is set. Their addresses are `@localhost`, so no code is mailed to a real domain.
  **Check:** set `contexa.iam.seed.accounts.enabled=false` where a known password must not exist even on a new database.
- **One-time codes in development need no mail server.** With a `local`, `dev`, `development` or `test` profile, or without a
  mail server, a code is written to the log as well (`[OTT] Sign-in code for ...`), the code pages say so, and a mail that
  fails is no failed sign-in. `contexa.auth.ott.code-to-console` decides it explicitly. A production start mails codes only.
- **The mail server of the codes is checked at the start.** Once the application is ready Contexa connects to it once and
  logs either the server the codes go through or the reason and the settings to give.
- **An application can run without passkeys by excluding webauthn4j.** With `exclude group: 'com.webauthn4j'` the
  application starts, the start log says passkeys are off, the MFA flows go on with their other factors, the step-up
  page offers no passkey, and Spring MVC no longer takes in the CBOR converter that webauthn4j's codec brought with it
  (`Accept: application/cbor` answers 406 again). Passkeys stay on by default. A user whose only way was a passkey is
  told there is none and counted among the users who cannot answer a CHALLENGE. A flow that cannot be satisfied without
  a passkey (only a passkey, or more factors required than remain) is refused at start with the reason.
- **An administrator unlocks an account.** A locked user's page in the console has an Unlock button, and
  `POST /contexa/admin/users/{id}/unlock` ends the lock and the count of failures ahead of time. The audit records who did
  it. A limit on the address the failures came from stays.
- **A way out for a user with neither a mail address nor a passkey.** An application tells a user's address with a
  `BridgeUserEmailProvider` bean. An administrator can enter the address on the user's page, or release a CHALLENGE on the
  block list; the release is recorded in the audit and nothing is learned from it. The user who passes a code is offered
  a passkey at once, and `/contexa/step-up` is the page to link from your account menu. The start log and the console's user
  list say how many users could not answer a CHALLENGE.

### Changed

- **The Java style check runs inside the Gradle build.** `checkJavaStyle`, which every compilation depends on, is defined in
  `gradle/java-style.gradle` with the same rule `check-java-style.js` applied, so building the modules or publishing them
  no longer needs Node.js, and the Docker build image no longer installs it.
- **The starter no longer brings Spring Security: an application that turns Contexa on declares it.** The starter carried
  `spring-boot-starter-security`, and Spring Boot secures an application once Spring Security's configuration support is
  on its class path, so adding the dependency alone changed the application. It now carries the OAuth2 libraries without
  `spring-security-config`, adding it changes nothing in an application, and the build checks that it stays so.
  `@EnableAISecurity` without Spring Security on the class path stops the start with
  `Add org.springframework.boot:spring-boot-starter-security to this application.` **Check:** an application that had Spring Security only through the
  starter adds `org.springframework.boot:spring-boot-starter-security` to its build before the upgrade.
- **Only `@EnableAISecurity` turns Contexa on.** Contexa was
  taken as on whenever `contexa.ai.security.mode` had a value, which the application's own settings can give too: with
  the annotation missing, switched off with `contexa.enabled=false`, or staying off because Contexa's database was down,
  every auto-configuration of Contexa took part and the start ended on a missing bean (`contexaIpAccessFilter`).
  Contexa is now on only where the annotation switched it on, and a mode an operator sets in `contexa.ai.security.mode`
  outranks the one the annotation declares. A `contexa.bridge.ownership` that is none of the choices stops the start
  with the reason, and a value is read as Spring binds it (`contexa-owned` no longer starts half configured); every
  pair of a mode and an ownership starts (see the upgrade notes above). Under `mode = FULL`, an application chain that
  takes every request is refused at the start; it was warned, and its chains never ran, so what they protected was
  open. Under `mode = FULL`, an application whose `spring.datasource.url` names a database of its own keeps it:
  Contexa's database no longer takes its place by an implicit default. `SecurityZeroTrustProperties.SecurityMode` is
  now `EnforcementMode`; the setting keys are unchanged. **Check:** an application under `mode = FULL` with a chain of
  its own for every request narrows it to its own paths, uses `@EnableAISecurity` without `mode = FULL` to keep its
  sign-in, or removes it.
- **Settings under Contexa's former names are no longer read.** An earlier version still took a key under the name it
  had before `contexa.*`, with an ERROR at the start (`Contexa legacy property ...`). Those names are the application's
  now and Contexa no longer takes them as its own: `spring.auth.*` (now `contexa.auth.*`); `security.router.*`,
  `security.coldpath.*`, `security.stepup.*`, `security.event.*`, `security.kafka.*`, `security.pipeline.*`,
  `security.plane.*`, `security.redis.*`, `security.session.*` and `security.zerotrust.*` (now under `contexa.security.`);
  `spring.ai.security.tiered.*` (now `contexa.security.tiered.*`), `spring.ai.security.mapping.*` (now
  `contexa.security.mapping.*`) and the other `spring.ai.security.*` (now `contexa.security.tiered.llm.*`);
  `spring.ai.vectorstore.pgvector.*` (now `contexa.vectorstore.pgvector.*`); and `security.mfa.session.storage-type`
  (now `contexa.auth.mfa.session-storage-type`). Contexa's vector store is bound from `contexa.vectorstore.pgvector.*`
  alone, and only its size still falls back to `spring.ai.vectorstore.pgvector.dimensions` where Contexa's key names
  none, so the other `spring.ai.vectorstore.pgvector.*` keys stay with a store of the application's. Contexa also no
  longer sets these values outside `contexa.*`: the Lettuce metrics and the Prometheus exemplars turned off
  (`management.metrics.enable.lettuce`, `management.prometheus.metrics.export.exemplars.enabled`), Spring AI's image,
  moderation, speech and transcription models set to `none` where a model provider was selected, and the
  `spring.ai.vectorstore.pgvector.*` defaults. **Check:** before the upgrade, rename every key of the settings that
  starts with one of the former names; the start of the earlier version names each of them at ERROR.
- **Contexa no longer chooses the application's embedding model.** An earlier version put OpenAI's
  `text-embedding-3-small` and 1024 dimensions on Spring AI's keys (`spring.ai.openai.embedding.options.model` and
  `.dimensions`), which changed the embeddings of an application that named none. Nothing is written there now:
  Contexa's vector store takes the size of the model in use, and a new database gets a table of that size. With no
  provider named, OpenAI is assumed only where the application has Spring AI's OpenAI embedding model, Ollama
  otherwise. A model whose vectors do not fit the store, a table of another size and an HNSW index over more than 2,000
  dimensions stop the start with what to do. **Check:** a vector store an earlier version made with OpenAI keeps its
  vectors when the application sets `spring.ai.openai.embedding.options.model=text-embedding-3-small` and
  `spring.ai.openai.embedding.options.dimensions=1024`; without them the start stops and names the two.
- **Contexa turns on none of Spring's application-wide switches, and its beans are named `contexa...`.**
  `@EnableScheduling`, `@EnableAsync`, `@EnableCaching`, `@EnableKafka`, `@EnableMethodSecurity`, `@EnableJpaAuditing`
  and `@EnableAspectJAutoProxy` are gone from Contexa: its schedules, asynchronous work, caches, `@PreAuthorize`, JPA
  auditing and aspects are applied to Contexa's own classes only, so the application's own annotations of these kinds
  stay as dormant as the application left them, and `spring.aop.auto=false` holds again. Every `@Scheduled` of Contexa
  runs on `contexaTaskScheduler`, every `@Async` on `contexaTaskExecutor`, and its caches use `contexaCacheManager`, so
  none shares the application's pool or a cache of the same name. Every `@Bean` of Contexa has a name that starts with
  `contexa` (a name of the framework, such as `dataSource`, `messageSource` or `passwordEncoder`, is kept only where
  Contexa gives way to a bean of that type of the application's, or overrides a bean method of Spring), and Contexa's
  JSON mapper, model mapper, executors, Redis templates, Kafka template and factories, OpenTelemetry, `ChatModel`,
  `EmbeddingModel`, `ChatClient.Builder` and `VectorStore` are no candidates for injection by type and carry no
  `@Primary`, so the application's own of those types stay.
  **Check:** an application whose `@Scheduled`, `@Async`, `@Cacheable` or `@PreAuthorize` ran only once Contexa was
  added declares the `@Enable...` it needs; code that took a bean of Contexa's by its former name, or one of these types
  from Contexa by type, takes its own.
- **Contexa's SQL scripts and message bundles moved under names of its own.** `db/schema.sql` and the `db/data*.sql`
  scripts are now in `META-INF/contexa/db/`, and the bundles `i18n/messages` and `i18n/core-verification-messages` in
  `contexa/i18n/`. An application's own `db/schema.sql` or `i18n/messages` met Contexa's on the class path: its own
  scripts read Contexa's file, and the first bundle of the name decided which texts the console found. **Check:** a
  migration, a script setting or a message source of the application that named Contexa's files at their former place
  (`classpath:db/schema.sql`, `i18n/messages`) names `classpath:META-INF/contexa/db/schema.sql` or
  `contexa/i18n/messages`.
- **Under `HOST_OWNED` the application's own passkey sign-in no longer finds Contexa's passkey stores.** Contexa's stores
  were beans of Spring Security's types, so an application's own `webAuthn()` took them and stored its passkeys in
  Contexa's tables. They are now held by a bean of no shared type (`contexaPasskeyStores`), where Contexa's step-up
  keeps its passkeys as before; `contexa.bridge.step-up.share-application-passkeys=true` lets the step-up use the
  passkeys the application keeps in repositories of its own, one of each type. Where Contexa owns the sign-in the
  stores stay beans. **Check:** an application whose own `webAuthn()` relied on Contexa's stores declares repositories
  of its own; the passkeys it stored before are in `ctxa_user_entities` and `ctxa_user_credentials`.
- **A person's sign-in is no longer sent to the model's analysis.** A sign-in asked the model before the person had asked
  for any resource: under load the sign-ins were the decisions the model could not keep up with, and the first sign-in
  of a person with nothing on record ended in a CHALLENGE that asked the person's next calls to verify (78 of 100
  protected calls of people who had completed MFA were answered 401 in a load test of 1,000 people). The first call to a
  protected resource is now the person's first decision, where Contexa owns the sign-in and where the application owns
  it. The event of a sign-in still carries what a protected call of the same request carries (the signals the
  application states on the request, the authorities of the account, the failures on record and the bridge's stamps)
  and still reaches the other listeners: the bridge meets the person, and the agent registry sees an agent that signs
  in. A second factor and a failed sign-in go on to the analysis as before, and a call from a changed context keeps its
  own limit. `ZeroTrustEventPublisher.publishAuthenticationSuccess` now takes the authentication and the request.
  **Check:** a sign-in makes no decision and no model call; the first protected call after it does.
- **Contexa's OpenTelemetry export is off by default, and Contexa brings fewer libraries into an application.**
  `contexa.opentelemetry.enabled` is `false` (it was `true`): on, Contexa builds an OpenTelemetry SDK, registers it as
  the JVM's global instance, installs a shutdown hook and exports spans to `contexa.opentelemetry.exporter-endpoint`
  (`http://localhost:4317`), which an application with an OpenTelemetry of its own must not meet unless it asks for it.
  The OpenTelemetry SDK, its OTLP exporter and its Reactor instrumentation are no longer brought along, so Spring Boot's
  OpenTelemetry does not start in an application that did not ask for it, and `micrometer-tracing-bridge-brave` is
  gone, so the application's log lines keep their format. Nor are resilience4j (its Spring Boot 3 starter, circuit
  breaker, retry, bulkhead and time limiter), GeoIP2, Commons Math 3, `jackson-module-jsonSchema` and
  `nd4j-native-platform` brought along any more: Contexa's code used none of them. **Check:** to keep Contexa's spans,
  set `contexa.opentelemetry.enabled=true` and declare `io.opentelemetry:opentelemetry-sdk` and
  `io.opentelemetry:opentelemetry-exporter-otlp`; an application that used one of these libraries, or Brave's tracing,
  only because Contexa brought it declares it.

- **An application's request no longer waits for Contexa's database for the copy of its user.** Contexa's own accounts get no lookup; an
  application's user is synchronised at the sign-in, kept for `contexa.bridge.sync.min-refresh-interval-seconds`, and a changed fact off the request.
- **An application's request no longer waits for the agent registry to find out whether its account is an approved agent.** The approved agents in
  service are kept in memory (read before the web server takes a request, then every 5 seconds); a change made in the same server shows at once and one
  made by another server within about 5 seconds, and a registry that cannot be read for 15 seconds reads as before: the account is taken for a person's.
  What decides something (accepting or issuing an agent's token, its suspension, a sign-in) is still asked of the registry.

- **Contexa's JPA settles its PostgreSQL dialect without reaching its database, so the start logs no `HHH90000025`.** The
  dialect then targets PostgreSQL 12.0, the oldest Hibernate supports, not the version the database reports; a configured
  dialect or a Hibernate schema tool (`contexa.jpa.hibernate.ddl-auto` other than `none`) keeps the former reading.
- **A request without a user id writes its `userId missing - skipping ...` ERROR once and then at most every five minutes**,
  with the number of skips in between (`similarSinceLastReport`); its RAG search is still skipped every time.

- **Contexa's pools say they are Contexa's.** Its database pool beside the application's is named `contexa-db` (`pool=contexa-db`, `contexa-db:housekeeper`), so the
  application's pool keeps `HikariPool-1`; the threads Contexa creates start with `contexa-` (`Async-1` is `contexa-async-1`, `mfa-event-1` is `contexa-mfa-event-1`).

- **Contexa no longer runs on the JVM's shared Reactor threads.** Its own model and SaaS clients connect and look names up on an
  event loop of their own (`contexa-ai-*`, two threads) and its time limits and back-offs wait on a timer of its own
  (`contexa-timer-*`, two threads), instead of `reactor-http-nio-*` and `parallel-*` (as many threads as cores each, shared with
  the application's WebClient and reactive code); a step of a sign-in waits on the request's own deadline. Both start with the
  first call and end when the application closes. A model configured under `spring.ai.*` keeps the HTTP client Spring AI gives it.
- **Contexa no longer works on the JVM's common pool.** The upkeep of every cache of Contexa (eviction, expiry, removal
  listeners) ran on `ForkJoinPool.commonPool()`, as Caffeine does unless it is given an executor, and Contexa's blocking
  background work ran there and on Reactor's `Schedulers.boundedElastic()`: a call to a slow model held a thread that
  serves the application's own parallel streams, `CompletableFuture`s and reactive work. Each now runs on daemon threads of
  Contexa's own that exist only while there is work: `contexa-cache-maintenance-*` (two), `contexa-background-*` and
  `contexa-blocking-*`.

- **ASEP is registered by one auto-configuration.** The `contexa-identity` module listed an auto-configuration of
  its own, `io.contexa.contexaidentity.security.core.asep.autoconfigure.AsepAutoConfiguration`, next to
  `io.contexa.autoconfigure.identity.IdentityAsepAutoConfiguration` of `contexa-autoconfigure`: the same beans
  twice, one set skipped by its conditions. The module's class is removed and the beans are the same as before. An
  application that names the removed class in an exclusion or an import names
  `io.contexa.autoconfigure.identity.IdentityAsepAutoConfiguration` instead.
- **The action in force of a user is read in one script instead of three round trips.** A protected request asks for it seven times,
  and each ask read the BLOCK flag, the analysis and the held CHALLENGE one after the other, about twenty of the thirty or so
  commands a request waits for on its own thread. One script on the shared connection reads the three; what is decided from them
  is unchanged, an analysis in an earlier form and a store that refuses scripts are read the old way, and a store that does not answer
  keeps the restriction read last in force. A quiet server answers a protected call in 26-29 ms instead of 34 ms.
- **The prompt token estimate weighs each character once, and an ASCII character without a script lookup.** A flight recording of
  1,000 users signing in at once put 27% of all CPU samples of the server in the weight of a character: each looked its script up four
  times, and the system and user prompt were counted again as one text. The numbers are the same (a test keeps the plain count and
  compares); the estimate is observation only.
- **A request that repeats an analysis already in line takes no second place in the line.** A request answered by the
  decision that waits ahead of it costs that decision and no turn of its own, yet each took a place, up to eight for a
  user, and a burst of new users filled the line (3,276 places at 1 GB) with requests that were then skipped, so that the first
  decisions of other sessions were turned away: 3,575 events were left unanalysed with a remote model and 8,734 with a local one. A
  request of a session in line is now kept in its session at once, and the places go to the first decisions of other sessions.
  Only a repeat from the same context is kept: a decision is bound to its context, so a request that comes from another
  address or browser is analysed, and so is an event that returns to be tried again after a failed analysis.
- **The analyses that run at once follow what the model servers can serve.** A call waits at a gate at most until the event's
  budget, so more analyses than a gate serves within it only fail at the budget. A gate now measures how long a chat call holds
  its slot, and the analyses that run at once are slots x budget / (six chat calls x call time x 1.5), never fewer than two for
  each slot and never above `analysis-stripes`; a server that takes no chat call (an embedding server) does not count. What
  does not run waits in the line in its order, with its budget not started.
- **The session record of a request answered by the decision in force is made off the thread of the request.** About 36 of the
  70 Redis commands of a protected call were this record, which only feeds the decisions that come later. It is made by eight
  threads, one session always on the same one so that its records keep their order; a line that is full drops the record and
  counts it, as said under Fixed, and the thread that asks never makes it.

- **Contexa's thread pools give back the threads they have no work for, and the analysis actors are 64 instead of 256.** The core
  threads of a `ThreadPoolTaskExecutor`, and of a fixed pool, stay for ever: after a load of 1,000 people Contexa still held 576
  threads against the 197 of the application alone, and the analysis actors (a fixed pool of 256 with no keep-alive) were never
  ended. Every pool of Contexa now ends a thread that has had nothing to run for a minute (threads at rest after that load:
  382). The analysis actors only wait for the model, and what an analysis can use is the 64 analysis threads and the model
  server's gate, so `contexa.security.plane.agent.analysis-stripes` is 64 by default; a value you set stays as you set it.
- **The README says what Contexa adds to the JVM of the application.** Heap, process memory and threads with and without
  Contexa, the limits that bound what Contexa holds, and the Netty pool setting for servers with many cores.

- **An ALLOW now lasts 15 minutes instead of 15 seconds.** The 15 seconds were a value for fast tests. Set
  `contexa.security.zerotrust.allow-validity` to change it; production belongs between 10 and 20 minutes, and a time
  outside that range is kept and said once at the start. A time that is not positive reads as the default, because a
  repository would keep the ALLOW for ever. While an ALLOW lasts, the asynchronous requests of the same session,
  address and browser are not analysed and not learned; a change of any of the three, and every synchronous
  `@Protectable` call, is analysed as before. Tests that wait for a next decision set the time lower.

- **Every database object Contexa creates starts with `ctxa_`**: tables, views, sequences, indexes and named
  constraints (`users` is now `ctxa_users`, `contexa_schema_provenance` is `ctxa_schema_provenance`). A table of your
  application with a plain name (`users`, `role`, `audit_log`, ...) is never read, changed or renamed, even in the same
  database. The tables Spring Security and Spring Authorization Server fix in their own SQL (`one_time_tokens`,
  `user_credentials`, `user_entities`, `oauth2_*`) are used under the prefix too, ShedLock's table is `ctxa_shedlock`,
  and the vector store's default table is `ctxa_vector_store` (its index `ctxa_vector_store_index`, the name Spring AI
  looks for).
- **An existing Contexa database is moved automatically**, in one transaction, when the data source is created, before
  any bean reads from it: tables, sequences, indexes, constraints and the recorded ownership of the tables follow, and
  data and sequence positions stay as they were. Only a database that has all of Contexa's marker tables under the old
  names is moved; if only some of them exist, they are taken for the application's own and left as they are, and if
  both names exist for a table the start stops without changing anything. Nodes that start together are safe (one
  moves the database under a database lock, the others wait and find it moved), but a node of the earlier version
  cannot run against a moved database: stop every node of the earlier version before the first node of this version
  starts, and keep a backup as for any upgrade.
- `contexa.vectorstore.pgvector.table-name` and `contexa.rag.etl.vector-table-name` default to `ctxa_vector_store`; a
  configuration that names `vector_store` explicitly points at a table Contexa no longer creates.
- **A failed Layer 2 call no longer ends in a BLOCK.** With `contexa.security.tiered.layer2.allow-escalate-final-action`
  off (the default) a model error or a time-out at Layer 2 ends as `layer2.escalate-fallback-action` (CHALLENGE by
  default, answered with 401) instead of 423 and, five minutes later, a BLOCK of a user no model judged. A CHALLENGE or
  BLOCK the model already decided stands when a step after it fails. An ESCALATE an earlier version left in the store
  ends as the same action when it is read, so nothing is promoted any more; a BLOCK promoted before the upgrade stays
  until it is released. With the setting on, the 423, the analysis-pending screen and the promotion stay as they were.
- **The address limit of the login policy now stops a password sign-in**, including the right password, until its block
  runs out. Its address follows the rule of every other decision: a forwarded header counts only from a proxy listed in
  `contexa.security.tiered.security.trusted-proxies` (or from `server.forward-headers-strategy`). **Behind a proxy that
  is not listed, all users arrive from its address and share one limit, so list it before you upgrade**; the log names
  the setting when such an address is blocked. Behind a listed proxy `X-Forwarded-For` is read from its end, past the
  listed proxies: list every proxy of the chain, a CDN included. `ClientIpResolver` in
  `io.contexa.contexacommon.security`, which believed any header, is gone; use `SessionFingerprintUtil.extractClientIp`.
- **A decision steps aside only for Contexa's own paths.** `/logout-report`, `/logout/report` and any path that only
  starts like one of Contexa's are the application's and meet the decision, and so do `/mfa/*`, `/api/mfa/*`, `/webauthn/*`
  and `/.well-known/*` beyond the paths the running flows and Contexa's discovery documents name. A path with a dot
  segment, an encoded character, a path parameter or a backslash never counts as Contexa's.
- The console's resource scan covers the application's own packages beside the configured ones.
- **A request decided in place no longer passes under a stricter decision stored meanwhile.** When a CHALLENGE, an
  ESCALATE or a BLOCK is stored for the user while another of the user's calls is being decided, that call is answered
  with the stored decision, whichever session it came from, in memory and on Redis alike. The audit record of the call
  keeps the decision of its analysis, marked as kept out where the agent decision record shows it. A CHALLENGE an agent's
  accountable person confirmed, a shadow boundary and an ALLOW of another session change nothing.
- **A user's password hash no longer reaches the caches.** The copies of a user the access decisions keep in the memory
  cache and in Redis (`contexa:cache:user_details:<id>`, `contexa:cache:user_details_name:<name>`) hold no `password`
  field, and `Users` leaves it out of JSON everywhere. Copies an earlier version wrote are read without it and taken out
  of the store at every start; while old nodes run they can write such copies again, and the last node to start takes
  those out. `AuthorizationContext.subjectEntity().getPassword()` is empty on a cached copy; nothing in Contexa reads it.
- **Contributors: the tests that use Redis or PostgreSQL no longer fall back to `localhost:6379` and
  `localhost:5432`**, where a developer's own Redis and database usually listen. Without `CONTEXA_TEST_REDIS_PORT` or
  `CONTEXA_TEST_DB_URL` they are skipped before they connect, the tests no longer read the application's own
  `CONTEXA_DB_*` variables, and a test that empties its Redis (`FLUSHDB`) fails on port 6379 instead of running there.
  CONTRIBUTING.md shows two throwaway containers and the variables; the CI workflow now starts a Redis for these tests.

### Added

- `LibraryTableNames` (contexa-common) wraps the `JdbcOperations` handed to the Spring libraries' JDBC classes so that
  they use the prefixed tables; a test reads the libraries' SQL constants and fails when one of them names a table the
  wrapper does not know.
- HOST_OWNED and CONTEXA_OWNED: Contexa's enforcement is the same in both; they differ only in who owns sign-in, session
  and authorization (see the installation guide). HOST_OWNED enforces after the application's own chain, takes no part
  in its sign-in, session, cookie, locale or message bundle, asks for a mail code or a passkey on its own screens, and
  keeps a separate console chain with its own sign-in policy.

### Security

- **A BLOCK cuts a response that started under an ALLOW too.** Only a response started while the analysis was pending
  could be cut, so a stream begun in the 15 seconds an ALLOW lasts ran to its end past the BLOCK. Every response of a
  signed-in user under ENFORCE can now be cut, and carries `X-Contexa-Monitored` and `X-Contexa-Blocked-Redirect` unless
  `contexa.security.zerotrust.monitoring-headers=false`. What cuts a response stays a BLOCK received after it started.
- **The screens of a decision only lead to paths of the application**: `returnUrl` of
  `/contexa/zero-trust/analysis-pending` went to the browser unchecked, and `mfaUrl` of
  `/contexa/zero-trust/challenge-required` let a backslash, a tab or an encoded slash through. Anything but a path of the
  application, however it is encoded, now falls back to the screen's own destination.
- **A sign-in no longer tells who has an account**: the single-factor flows answer every refused sign-in with
  `Invalid username or password.`, as the MFA flows do, instead of `User not found: <name>`, `Invalid password` or
  `Account is locked`. A refused sign-in also costs one password comparison whether the account exists or not, so the
  time of the answer tells nothing either.
- **An attempt during a lock no longer moves the lock's end**: trying a locked account, even with the right password,
  pushed `lock_expires_at` back, so that anyone could keep the account locked. The count of failures still starts over
  when the lock has run out.

### Fixed

- **OAuth2 tokens: the second sign-in of a user no longer fails.** Spring Authorization Server reads the type of its
  columns from the database under the standard table name; under the `ctxa_` name it found none and wrote bytes into the
  text columns, which PostgreSQL keeps in hex form. It now reads the columns of `ctxa_oauth2_authorization`, and a
  table with `bytea` token columns keeps working. The script of the authorization server's tables now creates the same
  `text` columns as the schema. A stored row that cannot be read is removed at the user's next sign-in, which no longer
  fails on it: a person holding such a row signs in again.
- **OAuth2 tokens: the server accepts the tokens it issues.** Spring Boot's settings bean, which has no issuer, took the
  place of Contexa's, so `contexa.auth.oauth2.issuer-uri` reached the decoder and not the chain, and a token named the
  path of the login as its issuer. The chain now issues under the issuer of the settings or, when they name none, under
  `contexa.auth.oauth2.issuer-uri` (default `http://localhost:9000`), the rule the decoder already had. Set the key to
  the public address of the application.

## [0.1.1] - 2026-11-02

### Fixed

- The IAM seed scripts are read as UTF-8, like the schema. Java 17 takes its default charset from the operating
  system, so the Korean seed data was stored garbled on Korean Windows (MS949) and the startup failed on a unique
  constraint under a POSIX locale.

### Added

- `contexa.iam.seed.admin.password` (with `.username`, default `admin`, and `.email`, default `admin@localhost`)
  creates one administrator in the system administrators group at the start. An existing user with that name or
  e-mail is never changed, so a password changed in the admin console stays. Without the password nothing is created.

## [0.1.0] - 2026-04-13

### Added

- Open-source AI Native Post-Auth Runtime Control Plane baseline for Spring applications
- Runtime behavioral analysis and zero-trust control flow inside the application layer
- Request-time control actions including `ALLOW`, `CHALLENGE`, `BLOCK`, `ESCALATE`, and `PENDING_ANALYSIS`
- Identity, IAM, and AI runtime modules packaged as a coherent open-source core
- Spring Boot starter for simplified adoption
- Public security policy, contributing guide, code of conduct, issue templates, and CI workflow

### Clarified

- CONTEXA open-source core positioning as a downstream runtime control layer
- Relationship between the open-source core and separate enterprise operational surfaces
- Public links for documentation, benchmark entry, and security contact