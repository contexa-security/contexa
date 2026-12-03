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
package io.contexa.contexacommon.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * Per-IP failed login attempt counter, used for IP-dimension throttling and lockout.
 * <p>Atomic increments are performed via dedicated repository queries to avoid
 * read-modify-write race conditions under concurrent failed-login storms.</p>
 */
@Entity
@Table(name = "ctxa_login_attempt_ip",
        indexes = {
                @Index(name = "ctxa_idx_login_attempt_ip_address", columnList = "ip_address", unique = true),
                @Index(name = "ctxa_idx_login_attempt_ip_window", columnList = "window_start_at")
        })
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class LoginAttemptIp {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "ip_address", nullable = false, length = 64, unique = true)
    private String ipAddress;

    @Column(name = "failed_attempts", nullable = false)
    @Builder.Default
    private int failedAttempts = 0;

    @Column(name = "window_start_at", nullable = false)
    private LocalDateTime windowStartAt;

    @Column(name = "blocked_until")
    private LocalDateTime blockedUntil;

    @Column(name = "last_failure_at")
    private LocalDateTime lastFailureAt;

    /** The longest account name the {@code last_username} column holds. */
    public static final int LAST_USERNAME_LENGTH = 255;

    @Column(name = "last_username", length = LAST_USERNAME_LENGTH)
    private String lastUsername;

    /**
     * The account name as the column keeps it: a name longer than the column, which anyone can send, is cut to the
     * column's length in characters (a cut never splits a character), so that recording a failure never fails on it.
     */
    public static String fitLastUsername(String username) {
        if (username == null || username.codePointCount(0, username.length()) <= LAST_USERNAME_LENGTH) {
            return username;
        }
        return username.substring(0, username.offsetByCodePoints(0, LAST_USERNAME_LENGTH));
    }
}
