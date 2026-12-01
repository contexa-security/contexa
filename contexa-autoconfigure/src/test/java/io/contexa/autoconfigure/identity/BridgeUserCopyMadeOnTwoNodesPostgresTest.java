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

import com.fasterxml.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.BridgeUserProfileRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.sync.DefaultBridgeUserMirrorSyncService;
import io.contexa.contexaiam.testsupport.PostgresTestDatabase;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.SharedEntityManagerCreator;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * D-35 of the Seumstone rehearsal: two nodes of one application synchronise the copy of the same person, one that has no
 * copy yet, at the same moment, as a load balancer sends one person's requests to two nodes. Each node is what a node
 * holds of the synchronisation: an entity manager factory and a data source of its own, its repositories, its
 * {@link DefaultBridgeUserMirrorSyncService} and its transactions, as the service's {@code @Transactional} gives them.
 * Nothing else of the application or of the rehearsal takes part.
 * <p>
 * The first test is the baseline: the same two nodes, one after the other. In the second, each node's first creation of
 * a user row waits at the repository until the other node has come as far (at most {@value #MEETING_SECONDS} seconds),
 * so both have looked for the copy and found none before either writes; the console's creations of users meet the same
 * way in {@code ConsoleAdministratorsPostgresTest}.
 * <p>
 * Runs on the PostgreSQL with pgvector that {@code CONTEXA_TEST_DB_URL} names, in an empty database of its own
 * ({@link PostgresTestDatabase}) with the schema installed.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class BridgeUserCopyMadeOnTwoNodesPostgresTest {

    private static final String SUBJECT = "alice";
    private static final long MEETING_SECONDS = 10;
    private static final long SYNC_WAIT_SECONDS = 120;

    private final List<LocalContainerEntityManagerFactoryBean> entityManagers = new ArrayList<>();
    private PostgresTestDatabase database;
    private JdbcTemplate jdbc;
    private ExecutorService nodes;

    @BeforeEach
    void install() throws Exception {
        database = PostgresTestDatabase.empty();
        jdbc = database.jdbcTemplate();
        IamSeedDataAutoConfiguration.executeSchemaSql(database.dataSource(), "META-INF/contexa/db/schema.sql",
                IamSeedDataAutoConfiguration.sanitizeSchemaSqlForInstalledDatabase(
                        new ClassPathResource("META-INF/contexa/db/schema.sql").getContentAsString(StandardCharsets.UTF_8)));
        nodes = Executors.newFixedThreadPool(2);
    }

    @AfterEach
    void close() throws InterruptedException {
        if (nodes != null) {
            nodes.shutdownNow();
            nodes.awaitTermination(60, TimeUnit.SECONDS);
        }
        entityManagers.forEach(LocalContainerEntityManagerFactoryBean::destroy);
        if (database != null) {
            database.close();
        }
    }

    @Test
    @DisplayName("Baseline: two nodes that synchronise one person one after the other answer with one copy")
    void twoNodesOneAfterTheOtherAnswerWithOneCopy() throws Exception {
        Node first = node(1, null);
        Node second = node(2, null);

        Outcome onFirst = outcomeOf(nodes.submit(() -> first.sync(SUBJECT)));
        Outcome onSecond = outcomeOf(nodes.submit(() -> second.sync(SUBJECT)));

        assertBothAnsweredWithOneCopy(onFirst, onSecond);
    }

    @Test
    @DisplayName("Two nodes that make the first copy of one person at the same moment both answer with that one copy")
    void twoNodesThatMakeTheFirstCopyAtTheSameMomentBothAnswerWithIt() throws Exception {
        CyclicBarrier creations = new CyclicBarrier(2);
        Node first = node(1, creations);
        Node second = node(2, creations);

        Future<BridgeUserMirrorSyncResult> onFirstNode = nodes.submit(() -> first.sync(SUBJECT));
        Future<BridgeUserMirrorSyncResult> onSecondNode = nodes.submit(() -> second.sync(SUBJECT));
        Outcome onFirst = outcomeOf(onFirstNode);
        Outcome onSecond = outcomeOf(onSecondNode);

        assertBothAnsweredWithOneCopy(onFirst, onSecond);
    }

    private void assertBothAnsweredWithOneCopy(Outcome onFirst, Outcome onSecond) {
        assertThat(onFirst.failure()).as("how the first node's synchronisation ended").isNull();
        assertThat(onSecond.failure()).as("how the second node's synchronisation ended").isNull();
        assertThat(onFirst.result()).as("the copy the first node answered with").isNotNull();
        assertThat(onSecond.result()).as("the copy the second node answered with").isNotNull();
        assertThat(onSecond.result().internalUserId()).as("both nodes name the same copy")
                .isEqualTo(onFirst.result().internalUserId());
        assertThat(jdbc.queryForObject("select count(*) from ctxa_users where external_subject_id = ?",
                Integer.class, SUBJECT)).as("copies of the person").isOne();
        assertThat(jdbc.queryForObject("select count(*) from ctxa_bridge_user_profile p "
                + "join ctxa_users u on u.id = p.user_id where u.external_subject_id = ?", Integer.class, SUBJECT))
                .as("profiles of the person's copy").isOne();
    }

    /**
     * A node: its own data source, entity manager factory, repositories, synchronisation and transactions. With
     * {@code creations}, its first creation of a user row meets the other node's there first.
     */
    private Node node(int number, CyclicBarrier creations) {
        DataSource dataSource = new DriverManagerDataSource(database.dataSource().getJdbcUrl(),
                database.dataSource().getUsername(), database.dataSource().getPassword());
        LocalContainerEntityManagerFactoryBean factory = new LocalContainerEntityManagerFactoryBean();
        factory.setDataSource(dataSource);
        factory.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        factory.setPersistenceUnitName("contexa-node-" + number);
        factory.setPackagesToScan("io.contexa.contexacommon.entity");
        factory.setJpaPropertyMap(Map.of(
                "hibernate.physical_naming_strategy",
                "org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy",
                "hibernate.implicit_naming_strategy",
                "org.springframework.boot.orm.jpa.hibernate.SpringImplicitNamingStrategy"));
        factory.afterPropertiesSet();
        entityManagers.add(factory);
        EntityManager entityManager = SharedEntityManagerCreator.createSharedEntityManager(factory.getObject());
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(entityManager);
        UserRepository users = repositories.getRepository(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                creations != null ? meetingAtCreation(users, creations) : users,
                repositories.getRepository(BridgeUserProfileRepository.class), new BridgeProperties(),
                new ObjectMapper(), null);
        return new Node(new TransactionTemplate(new JpaTransactionManager(factory.getObject())), service);
    }

    /** The user repository of a node whose first save of a new user row waits for the other node's. */
    private static UserRepository meetingAtCreation(UserRepository users, CyclicBarrier creations) {
        AtomicBoolean met = new AtomicBoolean();
        return (UserRepository) Proxy.newProxyInstance(UserRepository.class.getClassLoader(),
                new Class<?>[]{UserRepository.class}, (proxy, method, args) -> {
                    if ("save".equals(method.getName()) && args != null && args.length == 1
                            && args[0] instanceof Users user && user.getId() == null && met.compareAndSet(false, true)) {
                        meet(creations);
                    }
                    return invoke(users, method, args);
                });
    }

    /** Waits for the other node at most {@value #MEETING_SECONDS} seconds; a node that never comes is not waited for. */
    private static boolean meet(CyclicBarrier creations) throws InterruptedException {
        try {
            creations.await(MEETING_SECONDS, TimeUnit.SECONDS);
            return true;
        } catch (BrokenBarrierException | TimeoutException alone) {
            return false;
        }
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException failed) {
            throw failed.getCause();
        }
    }

    private static Outcome outcomeOf(Future<BridgeUserMirrorSyncResult> sync) throws InterruptedException {
        try {
            return new Outcome(sync.get(SYNC_WAIT_SECONDS, TimeUnit.SECONDS), null);
        } catch (ExecutionException failed) {
            return new Outcome(null, failed.getCause());
        } catch (TimeoutException late) {
            return new Outcome(null, late);
        }
    }

    private record Outcome(BridgeUserMirrorSyncResult result, Throwable failure) {
    }

    /** A request of the person on a node: one synchronisation in one transaction, as the service's proxy runs it. */
    private record Node(TransactionTemplate transactions, DefaultBridgeUserMirrorSyncService service) {

        BridgeUserMirrorSyncResult sync(String subject) {
            return transactions.execute(status -> service.sync(
                    new AuthenticationStamp(subject, subject, "USER", true, "FORM", "SECURITY_CONTEXT", null, null,
                            Instant.parse("2026-11-25T01:00:00Z"), "s-1", List.of("ROLE_USER"), Map.of()),
                    null,
                    new RequestContextSnapshot("/orders", "GET", "198.51.100.9", "ua", "s-1", "r-1", "/orders", null,
                            false, Instant.now())));
        }
    }
}
