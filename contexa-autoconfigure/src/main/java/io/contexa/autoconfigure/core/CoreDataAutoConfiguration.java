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
package io.contexa.autoconfigure.core;

import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import jakarta.persistence.EntityManagerFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jdbc.DatabaseDriver;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacommon.store.RequestBoundDataSource;
import io.contexa.contexacommon.store.RequestBoundJpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

import javax.sql.DataSource;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@AutoConfiguration
@AutoConfigureAfter({DataSourceAutoConfiguration.class, HibernateJpaAutoConfiguration.class,
        DataJpaRepositoriesAutoConfiguration.class})
@ConditionalOnClass(name = "jakarta.persistence.EntityManager")
@ConditionalOnBean(PlatformConfig.class)
@EnableConfigurationProperties(ContexaDataSourceProperties.class)
public class CoreDataAutoConfiguration implements EnvironmentAware {

    /**
     * Registers the Contexa repositories while this auto-configuration is processed, so auto-configurations
     * ordered after it see them in {@code @ConditionalOnBean}. Ordered after
     * {@link DataJpaRepositoriesAutoConfiguration} so the Contexa repository factory beans do not make Spring Boot
     * back off from registering the application's own repositories.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "contexa.jpa.repositories", name = "enabled", havingValue = "true", matchIfMissing = true)
    @Import(ContexaRepositoriesPostProcessor.class)
    static class ContexaRepositoriesRegistration {
    }

    private static final List<String> DEFAULT_PACKAGES_TO_SCAN = List.of(
            "io.contexa.contexacommon.entity",
            "io.contexa.contexacore.domain.entity",
            "io.contexa.contexaiam.domain.entity",
            "io.contexa.contexacore.saas.domain.entity");

    private static final String OSS_OFFICIAL_EVIDENCE_PACKAGE =
            "io.contexa.contexacore.verification.evidence";

    /**
     * Hibernate settles the PostgreSQL dialect from the product name instead of the database's metadata. Contexa's
     * factory then reaches its database neither while the application starts nor when that database is down, and
     * Hibernate has no named dialect to warn about in the application's log. The dialect targets the oldest
     * PostgreSQL version Hibernate supports rather than the version the database reports. Scrollable results stay
     * on as the PostgreSQL driver reports them, since without the metadata Hibernate would assume they are not.
     */
    private static final Map<String, Object> POSTGRESQL_DIALECT_WITHOUT_DATABASE = Map.of(
            "hibernate.boot.allow_jdbc_metadata_access", "false",
            "jakarta.persistence.database-product-name", "PostgreSQL",
            "hibernate.jdbc.use_scrollable_resultset", "true");

    static final String POOL_NAME = "contexa-db";
    private static final int DISTRIBUTED_DEFAULT_MAX_POOL_SIZE = 16;
    private static final int DISTRIBUTED_DEFAULT_MIN_IDLE = 4;
    private static final Logger log = LoggerFactory.getLogger(CoreDataAutoConfiguration.class);

    private Environment environment;

    public CoreDataAutoConfiguration() {
    }

    /** The stores Contexa's requests read, and the record of the calls that went on without a decision. */
    @Bean(name = "contexaStores")
    @ConditionalOnMissingBean
    public ContexaStores contexaStores() {
        return new ContexaStores();
    }

    /**
     * Contexa's database next to the application's: its pool is named {@value #POOL_NAME} (metrics tag {@code pool=contexa-db}, threads
     * {@code contexa-db:housekeeper}), so that the application's pool keeps the name Hikari gives it. Where the application has no database of
     * its own, Contexa's pool is the application's data source ({@link ContexaOwnedDataSourceAutoConfiguration}) and keeps Hikari's name.
     */
    @Bean(name = "contexaDataSource", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaDataSource")
    public DataSource contexaDataSource(ContexaDataSourceProperties properties, ContexaStores contexaStores) {
        ContexaDataSourceIsolation.validate(properties, environment);
        applyDistributedPoolDefaultsIfUnset(properties, environment, POOL_NAME);
        return new RequestBoundDataSource(properties.initializeDataSource(POOL_NAME), contexaStores.database());
    }

    static void applyDistributedPoolDefaultsIfUnset(ContexaDataSourceProperties properties,
                                                    Environment environment,
                                                    String poolLabel) {
        if (environment == null || properties == null || properties.getHikari() == null) {
            return;
        }
        String mode = environment.getProperty("contexa.infrastructure.mode", "standalone");
        if (!"distributed".equalsIgnoreCase(mode.trim())) {
            return;
        }
        boolean maxSet = environment.containsProperty("contexa.datasource.hikari.maximum-pool-size")
                || environment.containsProperty("contexa.datasource.hikari.maximumPoolSize")
                || environment.containsProperty("CONTEXA_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE");
        boolean minSet = environment.containsProperty("contexa.datasource.hikari.minimum-idle")
                || environment.containsProperty("contexa.datasource.hikari.minimumIdle")
                || environment.containsProperty("CONTEXA_DATASOURCE_HIKARI_MINIMUM_IDLE");
        if (!maxSet && properties.getHikari().getMaximumPoolSize() == 48) {
            properties.getHikari().setMaximumPoolSize(DISTRIBUTED_DEFAULT_MAX_POOL_SIZE);
            if (!minSet && properties.getHikari().getMinimumIdle() == 8) {
                properties.getHikari().setMinimumIdle(DISTRIBUTED_DEFAULT_MIN_IDLE);
            } else if (properties.getHikari().getMinimumIdle() > DISTRIBUTED_DEFAULT_MAX_POOL_SIZE) {
                properties.getHikari().setMinimumIdle(DISTRIBUTED_DEFAULT_MAX_POOL_SIZE);
            }
            log.info("[Contexa] Distributed mode active without explicit contexa.datasource.hikari.maximum-pool-size; "
                    + "sizing pool '{}' to maximumPoolSize={}, minimumIdle={} to protect shared PostgreSQL max_connections.",
                    poolLabel, properties.getHikari().getMaximumPoolSize(), properties.getHikari().getMinimumIdle());
        }
    }

    @Bean(name = "contexaEntityManagerFactory", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaEntityManagerFactory")
    public LocalContainerEntityManagerFactoryBean contexaEntityManagerFactory(
            @Qualifier("contexaDataSource") DataSource dataSource,
            ObjectProvider<ContexaJpaManagedPackageProvider> packageProviders) {
        LocalContainerEntityManagerFactoryBean factoryBean = new LocalContainerEntityManagerFactoryBean();
        factoryBean.setDataSource(dataSource);
        factoryBean.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        factoryBean.setPersistenceUnitName("contexa");
        factoryBean.setPackagesToScan(packagesToScan(packageProviders));
        factoryBean.setJpaPropertyMap(jpaProperties());
        return factoryBean;
    }

    @Bean(name = "contexaTransactionManager", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaTransactionManager")
    public PlatformTransactionManager contexaTransactionManager(
            @Qualifier("contexaEntityManagerFactory") EntityManagerFactory entityManagerFactory,
            ContexaStores contexaStores) {
        return new RequestBoundJpaTransactionManager(entityManagerFactory, contexaStores.database());
    }

    @Bean(name = "contexaTransactionTemplate", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaTransactionTemplate")
    public TransactionTemplate contexaTransactionTemplate(
            @Qualifier("contexaTransactionManager") PlatformTransactionManager transactionManager) {
        return new TransactionTemplate(transactionManager);
    }

    @Bean
    @ConditionalOnMissingBean(TransactionTemplate.class)
    @ConditionalOnProperty(prefix = "contexa.datasource.isolation", name = "contexa-owned-application", havingValue = "true")
    public TransactionTemplate transactionTemplate(
            @Qualifier("contexaTransactionManager") PlatformTransactionManager transactionManager) {
        return new TransactionTemplate(transactionManager);
    }

    @Bean(name = "contexaJdbcTemplate", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaJdbcTemplate")
    public JdbcTemplate contexaJdbcTemplate(@Qualifier("contexaDataSource") DataSource dataSource) {
        JdbcTemplate jdbcTemplate = new JdbcTemplate(dataSource);

        jdbcTemplate.setQueryTimeout(30);
        jdbcTemplate.setFetchSize(100);
        jdbcTemplate.setMaxRows(1000);

        return jdbcTemplate;
    }

    @Bean
    @ConditionalOnMissingBean(JdbcTemplate.class)
    @ConditionalOnProperty(prefix = "contexa.datasource.isolation", name = "contexa-owned-application", havingValue = "true")
    public JdbcTemplate jdbcTemplate(@Qualifier("contexaDataSource") DataSource dataSource) {
        return contexaJdbcTemplate(dataSource);
    }

    @Override
    public void setEnvironment(Environment environment) {
        this.environment = environment;
    }

    private Map<String, Object> jpaProperties() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("hibernate.physical_naming_strategy",
                environment.getProperty(
                        "contexa.jpa.properties.hibernate.physical_naming_strategy",
                        "org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy"));
        properties.put("hibernate.implicit_naming_strategy",
                environment.getProperty(
                        "contexa.jpa.properties.hibernate.implicit_naming_strategy",
                        "org.springframework.boot.hibernate.SpringImplicitNamingStrategy"));
        String ddlAuto = environment.getProperty("contexa.jpa.hibernate.ddl-auto");
        if (StringUtils.hasText(ddlAuto)) {
            properties.put("hibernate.hbm2ddl.auto", ddlAuto);
        }
        String defaultSchema = environment.getProperty("contexa.jpa.properties.hibernate.default_schema");
        if (StringUtils.hasText(defaultSchema)) {
            properties.put("hibernate.default_schema", defaultSchema);
        }
        String dialect = configuredHibernateDialect();
        DatabaseDriver databaseDriver = contexaDatabaseDriver();
        if (!StringUtils.hasText(dialect) && databaseDriver == DatabaseDriver.POSTGRESQL && !schemaToolRuns(ddlAuto)) {
            properties.putAll(POSTGRESQL_DIALECT_WITHOUT_DATABASE);
            return properties;
        }
        if (!StringUtils.hasText(dialect)) {
            dialect = switch (databaseDriver) {
                case POSTGRESQL -> "org.hibernate.dialect.PostgreSQLDialect";
                case H2 -> "org.hibernate.dialect.H2Dialect";
                default -> null;
            };
        }
        if (StringUtils.hasText(dialect)) {
            properties.put("hibernate.dialect", dialect);
        }
        return properties;
    }

    private String configuredHibernateDialect() {
        String dialect = environment.getProperty("contexa.jpa.properties.hibernate.dialect");
        if (StringUtils.hasText(dialect)) {
            return dialect;
        }
        return environment.getProperty("contexa.jpa.database-platform");
    }

    private DatabaseDriver contexaDatabaseDriver() {
        String jdbcUrl = environment.getProperty("contexa.datasource.url");
        return StringUtils.hasText(jdbcUrl) ? DatabaseDriver.fromJdbcUrl(jdbcUrl) : DatabaseDriver.UNKNOWN;
    }

    /** A Hibernate schema tool reads and changes the database while the factory starts, whatever the dialect. */
    private static boolean schemaToolRuns(String ddlAuto) {
        return StringUtils.hasText(ddlAuto) && !"none".equalsIgnoreCase(ddlAuto.trim());
    }

    private String[] packagesToScan(ObjectProvider<ContexaJpaManagedPackageProvider> packageProviders) {
        Set<String> packages = new LinkedHashSet<>(DEFAULT_PACKAGES_TO_SCAN);
        if (includeOssOfficialEvidencePackage()) {
            packages.add(OSS_OFFICIAL_EVIDENCE_PACKAGE);
        }
        if (packageProviders != null) {
            packageProviders.orderedStream()
                    .map(ContexaJpaManagedPackageProvider::getPackagesToScan)
                    .filter(packageNames -> packageNames != null)
                    .flatMap(packageNames -> packageNames.stream())
                    .filter(StringUtils::hasText)
                    .map(String::trim)
                    .forEach(packages::add);
        }

        String configuredPackages = environment.getProperty("contexa.jpa.packages-to-scan");
        if (StringUtils.hasText(configuredPackages)) {
            Arrays.stream(configuredPackages.split(","))
                    .filter(StringUtils::hasText)
                    .map(String::trim)
                    .forEach(packages::add);
        }

        return packages.toArray(String[]::new);
    }

    private boolean includeOssOfficialEvidencePackage() {
        return environment == null
                || !environment.getProperty("contexa.enterprise.enabled", Boolean.class, false);
    }
}
