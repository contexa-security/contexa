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
package io.contexa.autoconfigure.identity;

import lombok.extern.slf4j.Slf4j;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;

/**
 * The PostgreSQL session advisory lock that lets one node at a time install or maintain Contexa's schema on a database.
 * Nodes that start together on an empty database would otherwise each read the database as not installed, or as half
 * installed while another node is part way through, and fail their start. Under the lock the first node installs and the
 * others wait, then find the schema complete. The lock is held on a connection of its own for the whole initialization
 * (the installation runs on several connections), and released and its connection closed at the end. A database that
 * is not PostgreSQL is initialized without it, as before. A node that waits longer than {@link #WAIT} stops its start
 * and says why, so it is never held forever by a node that hangs.
 */
@Slf4j
final class ContexaSchemaInstallLock implements AutoCloseable {

    /** The bytes of "ctxainst"; the prefix migration's lock ({@link ContexaSchemaPrefixMigration#ADVISORY_LOCK}) is another. */
    static final long ADVISORY_LOCK = 0x63747861696E7374L;

    /** The longest a node waits for another node's installation or maintenance of the schema. */
    static final Duration WAIT = Duration.ofMinutes(5);

    private static final long POLL_MILLIS = 500;

    private final Connection connection;

    private ContexaSchemaInstallLock(Connection connection) {
        this.connection = connection;
    }

    static ContexaSchemaInstallLock acquire(DataSource dataSource) throws SQLException {
        return acquire(dataSource, WAIT);
    }

    static ContexaSchemaInstallLock acquire(DataSource dataSource, Duration wait) throws SQLException {
        Connection connection = dataSource.getConnection();
        try {
            if (!"PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())) {
                connection.close();
                return new ContexaSchemaInstallLock(null);
            }
            long deadline = System.nanoTime() + wait.toNanos();
            while (!tryLock(connection)) {
                if (System.nanoTime() >= deadline) {
                    throw new IllegalStateException("Another node has been installing or maintaining Contexa's schema "
                            + "on this database for more than " + wait.toSeconds() + " seconds, so this node did not "
                            + "start. Start it again once that node is up.");
                }
                Thread.sleep(POLL_MILLIS);
            }
            return new ContexaSchemaInstallLock(connection);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            closeAfterFailure(connection);
            throw new IllegalStateException("The wait for the lock of Contexa's schema installation was interrupted",
                    interrupted);
        } catch (SQLException | RuntimeException failure) {
            closeAfterFailure(connection);
            throw failure;
        }
    }

    private static boolean tryLock(Connection connection) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet result = statement.executeQuery("select pg_try_advisory_lock(" + ADVISORY_LOCK + ")")) {
            return result.next() && result.getBoolean(1);
        }
    }

    private static void closeAfterFailure(Connection connection) {
        try {
            connection.close();
        } catch (SQLException closing) {
            log.error("[ContexaSchema] The connection of the schema installation lock could not be closed", closing);
        }
    }

    @Override
    public void close() throws SQLException {
        if (connection == null) {
            return;
        }
        try (connection; Statement unlock = connection.createStatement()) {
            unlock.execute("select pg_advisory_unlock(" + ADVISORY_LOCK + ")");
        }
    }
}
