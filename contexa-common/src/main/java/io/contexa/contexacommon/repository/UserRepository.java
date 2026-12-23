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
package io.contexa.contexacommon.repository;

import io.contexa.contexacommon.entity.Users;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;


public interface UserRepository extends JpaRepository<Users, Long> {

    Optional<Users> findByUsername(String username);

    boolean existsByEmail(String email);

    boolean existsByEmailAndIdNot(String email, Long id);

    /** The account a risk signal names by its e-mail address. */
    Optional<Users> findFirstByEmailIgnoreCase(String email);

    /**
     * The account of Contexa's own that has this address, whatever its case. Contexa's accounts
     * are told apart by their address (a partial unique index); copies of applications' users may share one.
     */
    Optional<Users> findFirstByEmailIgnoreCaseAndBridgeManagedFalse(String email);

    /** Whether one of Contexa's own accounts has this address, whatever its case. */
    boolean existsByEmailIgnoreCaseAndBridgeManagedFalse(String email);

    /** Whether one of Contexa's own accounts other than the one named has this address, whatever its case. */
    boolean existsByEmailIgnoreCaseAndBridgeManagedFalseAndIdNot(String email, Long id);

    /** How many users, accounts and copies alike, have this address, whatever its case (an address may be shared). */
    long countByEmailIgnoreCase(String email);

    /** The users, accounts and copies alike, that have this address, whatever its case. */
    List<Users> findByEmailIgnoreCase(String email);

    List<Users> findByUsernameIn(Collection<String> usernames);

    Optional<Users> findByBridgeSubjectKey(String bridgeSubjectKey);

    /**
     * Holds, until the transaction ends, the PostgreSQL advisory lock of one person's copy key: two nodes that make the
     * first copy of one person at the same moment take turns, and the second then finds the first one's row instead of
     * meeting the unique name of the table.
     */
    @Query(value = "select 1 from pg_advisory_xact_lock(:key)", nativeQuery = true)
    Integer lockCopyCreation(@Param("key") long key);

    /** The id of the account of this name, when it is one of Contexa's own and not a bridge copy of a user signed in elsewhere. */
    @Query("SELECT u.id FROM Users u WHERE u.username = :username AND u.bridgeManaged = false")
    Optional<Long> findOwnAccountId(@Param("username") String username);

    /** Bridge mirror users of one authenticated principal, across authentication sources and organizations. */
    List<Users> findByExternalSubjectIdAndBridgeManagedTrue(String externalSubjectId);

    /**
     * The people whose copy is still kept in two rows or more under one id and organization, the most
     * rows first. The synchronisation merges them at the person's next request unless a contributor keeps them apart.
     */
    @Query("SELECT u.externalSubjectId AS subject, u.organizationId AS organization, COUNT(u) AS copies FROM Users u "
            + "WHERE u.bridgeManaged = true AND u.externalSubjectId IS NOT NULL "
            + "GROUP BY u.externalSubjectId, u.organizationId HAVING COUNT(u) > 1 "
            + "ORDER BY COUNT(u) DESC, u.externalSubjectId")
    List<SplitCopies> findSplitCopies(Pageable pageable);

    /** One person whose copy is kept in more than one row. */
    interface SplitCopies {

        String getSubject();

        String getOrganization();

        long getCopies();
    }

    Optional<Users> findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(
            String externalSubjectId,
            String authenticationSource,
            String organizationId
    );

    Optional<Users> findByExternalSubjectIdAndAuthenticationSourceAndOrganizationIdIsNull(
            String externalSubjectId,
            String authenticationSource
    );

    @Query("SELECT u FROM Users u " +
            "LEFT JOIN FETCH u.userGroups ug " +
            "LEFT JOIN FETCH ug.group g " +
            "LEFT JOIN FETCH g.groupRoles gr " +
            "LEFT JOIN FETCH gr.role r " +
            "LEFT JOIN FETCH r.rolePermissions rp " +
            "LEFT JOIN FETCH rp.permission p " +
            "LEFT JOIN FETCH u.userRoles ur " +
            "LEFT JOIN FETCH ur.role dr " +
            "LEFT JOIN FETCH dr.rolePermissions drp " +
            "LEFT JOIN FETCH drp.permission dp " +
            "WHERE u.username = :username")
    Optional<Users> findByUsernameWithGroupsRolesAndPermissions(@Param("username") String username);

    @Query("SELECT u FROM Users u " +
            "LEFT JOIN FETCH u.userGroups ug " +
            "LEFT JOIN FETCH ug.group g " +
            "LEFT JOIN FETCH g.groupRoles gr " +
            "LEFT JOIN FETCH gr.role r " +
            "LEFT JOIN FETCH u.userRoles ur " +
            "LEFT JOIN FETCH ur.role dr " +
            "WHERE u.username = :username")
    Optional<Users> findByUsernameWithGroupsAndRoles(@Param("username") String username);

    @Query("SELECT u FROM Users u " +
            "LEFT JOIN FETCH u.userGroups ug " +
            "LEFT JOIN FETCH ug.group g " +
            "LEFT JOIN FETCH g.groupRoles gr " +
            "LEFT JOIN FETCH gr.role r " +
            "LEFT JOIN FETCH r.rolePermissions rp " +
            "LEFT JOIN FETCH rp.permission p " +
            "LEFT JOIN FETCH u.userRoles ur " +
            "LEFT JOIN FETCH ur.role dr " +
            "LEFT JOIN FETCH dr.rolePermissions drp " +
            "LEFT JOIN FETCH drp.permission dp " +
            "WHERE u.id = :id")
    Optional<Users> findByIdWithGroupsRolesAndPermissions(@Param("id") Long id);

    @Query("SELECT DISTINCT u FROM Users u " +
            "LEFT JOIN FETCH u.userGroups ug " +
            "LEFT JOIN FETCH ug.group g " +
            "LEFT JOIN FETCH g.groupRoles gr " +
            "LEFT JOIN FETCH gr.role r " +
            "LEFT JOIN FETCH r.rolePermissions rp " +
            "LEFT JOIN FETCH rp.permission p")
    List<Users> findAllWithDetails();

    /**
     * How many enabled accounts of Contexa's own hold one of the roles, directly or through a group of theirs that is
     * switched on: the console's administrators when the roles are the ones that grant {@code ROLE_ADMIN}.
     */
    @Query("SELECT count(DISTINCT u.id) FROM Users u LEFT JOIN u.userRoles ur LEFT JOIN u.userGroups ug "
            + "LEFT JOIN ug.group g LEFT JOIN g.groupRoles gr "
            + "WHERE u.enabled = true AND u.bridgeManaged = false "
            + "AND (ur.role.id IN :roleIds OR (g.enabled = true AND gr.role.id IN :roleIds))")
    long countEnabledOwnAccountsHoldingAnyRole(@Param("roleIds") Collection<Long> roleIds);

    /** As {@link #countEnabledOwnAccountsHoldingAnyRole(Collection)}, of the accounts that have not turned MFA on. */
    @Query("SELECT count(DISTINCT u.id) FROM Users u LEFT JOIN u.userRoles ur LEFT JOIN u.userGroups ug "
            + "LEFT JOIN ug.group g LEFT JOIN g.groupRoles gr "
            + "WHERE u.enabled = true AND u.bridgeManaged = false AND u.mfaEnabled = false "
            + "AND (ur.role.id IN :roleIds OR (g.enabled = true AND gr.role.id IN :roleIds))")
    long countEnabledOwnAccountsHoldingAnyRoleWithoutMfa(@Param("roleIds") Collection<Long> roleIds);

    /**
     * The user names of the enabled accounts of Contexa's own that hold one of the roles and have not turned MFA on, in
     * the order of the names; the page bounds how many are read.
     */
    @Query("SELECT DISTINCT u.username FROM Users u LEFT JOIN u.userRoles ur LEFT JOIN u.userGroups ug "
            + "LEFT JOIN ug.group g LEFT JOIN g.groupRoles gr "
            + "WHERE u.enabled = true AND u.bridgeManaged = false AND u.mfaEnabled = false "
            + "AND (ur.role.id IN :roleIds OR (g.enabled = true AND gr.role.id IN :roleIds)) ORDER BY u.username")
    List<String> findEnabledOwnUsernamesHoldingAnyRoleWithoutMfa(@Param("roleIds") Collection<Long> roleIds,
                                                                Pageable pageable);

    /**
     * How many enabled accounts of Contexa's own, other than the one named, hold one of the roles, directly or through
     * a group of theirs.
     */
    @Query("SELECT count(DISTINCT u.id) FROM Users u LEFT JOIN u.userRoles ur LEFT JOIN u.userGroups ug "
            + "LEFT JOIN ug.group g LEFT JOIN g.groupRoles gr "
            + "WHERE u.id <> :excludedId AND u.enabled = true AND u.bridgeManaged = false "
            + "AND (ur.role.id IN :roleIds OR (g.enabled = true AND gr.role.id IN :roleIds))")
    long countEnabledOwnAccountsHoldingAnyRole(@Param("excludedId") Long excludedId,
                                               @Param("roleIds") Collection<Long> roleIds);

    /**
     * The user names of the enabled accounts of Contexa's own that hold one of the roles, directly or through a group
     * of theirs, in the order of the names; the page bounds how many are read.
     */
    @Query("SELECT DISTINCT u.username FROM Users u LEFT JOIN u.userRoles ur LEFT JOIN u.userGroups ug "
            + "LEFT JOIN ug.group g LEFT JOIN g.groupRoles gr "
            + "WHERE u.enabled = true AND u.bridgeManaged = false "
            + "AND (ur.role.id IN :roleIds OR (g.enabled = true AND gr.role.id IN :roleIds)) ORDER BY u.username")
    List<String> findEnabledOwnUsernamesHoldingAnyRole(@Param("roleIds") Collection<Long> roleIds, Pageable pageable);

    /**
     * The enabled accounts that could not answer a CHALLENGE: no passkey, and no address a code can reach. An agent
     * answers no factor made for people and is left out.
     *
     * @param mailDelivers  whether a mail server is configured; without one no address reaches anybody
     * @param passkeysWork  whether passkeys can be verified here; without webauthn4j a registered one answers nothing
     * @param syntheticMail the pattern of the addresses the bridge makes up
     * @param agentMail     the pattern of the addresses of agent accounts
     */
    @Query(value = "select count(*) " + WITHOUT_VERIFICATION_FACTOR, nativeQuery = true)
    long countWithoutVerificationFactor(@Param("mailDelivers") boolean mailDelivers,
                                        @Param("passkeysWork") boolean passkeysWork,
                                        @Param("syntheticMail") String syntheticMail,
                                        @Param("agentMail") String agentMail);

    /**
     * The accounts {@link #countWithoutVerificationFactor} counts, the newest first, a page at a time: the
     * console's list of users shows the ones the dashboard counts. The page is read unsorted; its order is the query's.
     */
    @Query(value = "select u.id " + WITHOUT_VERIFICATION_FACTOR + " order by u.id desc",
            countQuery = "select count(*) " + WITHOUT_VERIFICATION_FACTOR, nativeQuery = true)
    Page<Long> findIdsWithoutVerificationFactor(@Param("mailDelivers") boolean mailDelivers,
                                                @Param("passkeysWork") boolean passkeysWork,
                                                @Param("syntheticMail") String syntheticMail,
                                                @Param("agentMail") String agentMail, Pageable pageable);

    /**
     * The accounts that could not answer a CHALLENGE, as the count and the list of them read them. A user without an
     * address (none is made up any more), with one made up by an older version, or with one another user
     * shares (no code goes to a shared address) has no address a code can reach.
     */
    String WITHOUT_VERIFICATION_FACTOR = """
            from ctxa_users u
            where u.enabled = true
              and lower(coalesce(u.email, '')) not like :agentMail
              and (:mailDelivers = false
                   or u.email is null
                   or position('@' in u.email) = 0
                   or lower(u.email) like :syntheticMail
                   or exists (select 1 from ctxa_users o where o.id <> u.id and lower(o.email) = lower(u.email)))
              and (:passkeysWork = false
                   or not exists (select 1 from ctxa_user_entities e
                                  join ctxa_user_credentials c on c.user_entity_user_id = e.id
                                  where e.name = u.username))
            """;

    @Query("SELECT DISTINCT u FROM Users u LEFT JOIN FETCH u.userGroups ug LEFT JOIN FETCH ug.group g LEFT JOIN FETCH g.groupRoles gr LEFT JOIN FETCH gr.role r LEFT JOIN FETCH r.rolePermissions rp LEFT JOIN FETCH rp.permission")
    List<Users> findAllWithGroups();

    Page<Users> findByUsernameContainingIgnoreCaseOrNameContainingIgnoreCase(
            String username, String name, Pageable pageable);

    Page<Users> findByUsernameContainingIgnoreCaseOrNameContainingIgnoreCaseOrEmailContainingIgnoreCase(
            String username, String name, String email, Pageable pageable);

    /** The members of the group, in the order they were created. */
    @Query("SELECT u FROM UserGroup ug JOIN ug.user u WHERE ug.group.id = :groupId ORDER BY u.id")
    List<Users> findMembersOfGroup(@Param("groupId") Long groupId);

    /**
     * Atomically increment the failed_login_attempts counter for the given username.
     * Single SQL UPDATE — no read-modify-write race condition.
     * <p>flushAutomatically/clearAutomatically ensure the persistence context is in sync
     * with the database so a follow-up SELECT in the same transaction sees the updated row
     * instead of a stale first-level cache entry.</p>
     * @return number of rows updated (1 if user exists, 0 otherwise)
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.failedLoginAttempts = u.failedLoginAttempts + 1 WHERE u.username = :username")
    int incrementFailedAttempts(@Param("username") String username);

    /**
     * Read the current failedLoginAttempts after an atomic increment.
     * Use within the same transaction as {@link #incrementFailedAttempts(String)}.
     */
    @Query("SELECT u.failedLoginAttempts FROM Users u WHERE u.username = :username")
    Optional<Integer> findFailedAttempts(@Param("username") String username);

    /**
     * Atomically lock an account that is not locked yet and set lockExpiresAt. A lock that is in force is left as it
     * is: an attempt made during a lock must not move its end, or anyone could keep the account locked by trying it
     * from time to time.
     * @return rows updated (1 if the account was locked by this call, 0 otherwise)
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.accountLocked = true, u.lockExpiresAt = :expiresAt " +
            "WHERE u.username = :username AND u.accountLocked = false")
    int lockAccount(@Param("username") String username, @Param("expiresAt") LocalDateTime expiresAt);

    /**
     * Atomically reset the failed-attempt counter and lock state on success.
     * @return rows updated
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.failedLoginAttempts = 0, u.accountLocked = false, " +
            "u.lockExpiresAt = null, u.lastLoginAt = :lastLoginAt, u.lastLoginIp = :lastLoginIp " +
            "WHERE u.username = :username")
    int resetOnSuccess(@Param("username") String username,
                       @Param("lastLoginAt") LocalDateTime lastLoginAt,
                       @Param("lastLoginIp") String lastLoginIp);

    /**
     * Atomically clear lock when the lock window has expired (idempotent self-heal).
     * Only clears when accountLocked = true AND lockExpiresAt &lt; :now.
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.accountLocked = false, u.failedLoginAttempts = 0, u.lockExpiresAt = null " +
            "WHERE u.username = :username AND u.accountLocked = true AND u.lockExpiresAt IS NOT NULL " +
            "AND u.lockExpiresAt < :now")
    int clearExpiredLock(@Param("username") String username, @Param("now") LocalDateTime now);

    /**
     * An administrator's release of a lock ahead of its end. It clears the account's lock and count, not the count of the
     * address the failures came from: that one stands for everyone who tried from there.
     * @return rows updated (1 if the account was locked, 0 otherwise)
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.accountLocked = false, u.failedLoginAttempts = 0, u.lockExpiresAt = null " +
            "WHERE u.id = :id AND u.accountLocked = true")
    int clearLock(@Param("id") Long id);

    /**
     * The account's expired password as the password policy reads it at a sign-in; an account already saying so
     * is not written.
     * @return rows updated (1 when the account said otherwise, 0 otherwise)
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.credentialsExpired = :expired " +
            "WHERE u.username = :username AND u.credentialsExpired <> :expired")
    int markCredentialsExpired(@Param("username") String username, @Param("expired") boolean expired);

    /**
     * The accounts whose password changed before the moment are past the policy's days, and say so.
     * @return rows updated
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.credentialsExpired = true " +
            "WHERE u.credentialsExpired = false AND u.passwordChangedAt IS NOT NULL " +
            "AND u.passwordChangedAt < :changedBefore")
    int markCredentialsExpiredChangedBefore(@Param("changedBefore") LocalDateTime changedBefore);

    /**
     * The accounts that said their password expired and whose password did not change before the moment (or
     * never was set) are no longer past the policy's days.
     * @return rows updated
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.credentialsExpired = false " +
            "WHERE u.credentialsExpired = true " +
            "AND (u.passwordChangedAt IS NULL OR u.passwordChangedAt >= :changedBefore)")
    int clearCredentialsExpiredChangedSince(@Param("changedBefore") LocalDateTime changedBefore);

    /**
     * No account is past its password where the policy lets passwords live for ever.
     * @return rows updated
     */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE Users u SET u.credentialsExpired = false WHERE u.credentialsExpired = true")
    int clearAllCredentialsExpired();
}
