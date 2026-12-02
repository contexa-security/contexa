package io.contexa.autoconfigure.iam.admin;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.contexa.autoconfigure.core.CoreDataAutoConfiguration;
import io.contexa.contexacore.autonomous.handler.handler.SealedEvidenceCaptureHandler;
import io.contexa.contexacore.verification.evidence.CanonicalSecurityContextSerializer;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRepository;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRetentionScheduler;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.aop.AopAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import javax.sql.DataSource;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.DisplayName;

/**
 * R4a: the sealed evidence store, integrity and serializer beans live in their own auto-configuration, outside the
 * condition on the 12-metric runtime class, so capture, retention and the automatic inspection round keep their store
 * when the old official verification goes; the classes they need live outside the {@code official} package.
 */
class SealedEvidenceStoreAutoConfigurationTest {

    private static final String ENTERPRISE = "io.contexa.autoconfigure.enterprise.iam.IamEnterpriseAutoConfiguration";
    private static final String NEUTRAL_REPOSITORY =
            "io.contexa.contexaiam.admin.promptquality.evidence.JdbcSealedEvidencePackageRepository";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    AopAutoConfiguration.class,
                    SealedEvidenceStoreAutoConfiguration.class,
                    PqaSealedEvidenceAutoConfiguration.class))
            .withBean("contexaObjectMapper", ObjectMapper.class, ObjectMapper::new);

    @Test
    @DisplayName("Capture and retention have their store without the official verification configuration")
    void captureAndRetentionHaveTheirStoreWithoutTheOfficialVerificationConfiguration() {
        runner.withBean("contexaJdbcTemplate", JdbcTemplate.class, () -> new JdbcTemplate(mock(DataSource.class)))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBeanNamesForType(SealedEvidencePackageRepository.class))
                            .containsExactly("contexaPqaSealedEvidencePackageRepository");
                    assertThat(context.getBean(SealedEvidencePackageRepository.class).getClass().getName())
                            .isEqualTo(NEUTRAL_REPOSITORY);
                    assertThat(context.getBeanNamesForType(SealedEvidencePackageIntegrity.class))
                            .containsExactly("contexaPqaSealedEvidencePackageIntegrity");
                    assertThat(context.getBeanNamesForType(CanonicalSecurityContextSerializer.class))
                            .containsExactly("contexaPqaCanonicalSecurityContextSerializer");
                    assertThat(context).hasSingleBean(SealedEvidenceCaptureHandler.class);
                    assertThat(context).hasSingleBean(SealedEvidencePackageRetentionScheduler.class);
                });
    }

    /** The integrity that tells a package's state reads the packages around it from the store. */
    @Test
    @DisplayName("The integrity reads the chain of packages from the store")
    void theIntegrityReadsTheChainFromTheStore() {
        runner.withBean("contexaJdbcTemplate", JdbcTemplate.class, () -> new JdbcTemplate(mock(DataSource.class)))
                .withPropertyValues("contexa.pqa.oss.sealed-evidence.retention.clean-period=P7D")
                .run(context -> {
                    SealedEvidencePackageIntegrity integrity = context.getBean(SealedEvidencePackageIntegrity.class);
                    assertThat(ReflectionTestUtils.getField(integrity, "chain"))
                            .isSameAs(context.getBean(SealedEvidencePackageRepository.class));
                    assertThat(ReflectionTestUtils.getField(integrity, "keptAtLeast")).isEqualTo(Duration.ofDays(7));
                });
    }

    @Test
    @DisplayName("Without the Contexa JdbcTemplate there is no store and so no capture")
    void withoutTheContexaJdbcTemplateThereIsNoStoreAndSoNoCapture() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean(SealedEvidencePackageRepository.class);
            assertThat(context).doesNotHaveBean(SealedEvidenceCaptureHandler.class);
            assertThat(context).doesNotHaveBean(SealedEvidencePackageRetentionScheduler.class);
        });
    }

    @Test
    @DisplayName("An integrity and a serializer already there are kept")
    void integrityAndSerializerAlreadyThereAreKept() {
        runner.withBean("contexaJdbcTemplate", JdbcTemplate.class, () -> new JdbcTemplate(mock(DataSource.class)))
                .withBean("contexaOssSealedEvidencePackageIntegrity", SealedEvidencePackageIntegrity.class,
                        SealedEvidencePackageIntegrity::new)
                .withBean("contexaOssCanonicalSecurityContextSerializer", CanonicalSecurityContextSerializer.class,
                        () -> new CanonicalSecurityContextSerializer(new ObjectMapper()))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBeanNamesForType(SealedEvidencePackageIntegrity.class))
                            .containsExactly("contexaOssSealedEvidencePackageIntegrity");
                    assertThat(context.getBeanNamesForType(CanonicalSecurityContextSerializer.class))
                            .containsExactly("contexaOssCanonicalSecurityContextSerializer");
                    assertThat(context).hasSingleBean(SealedEvidencePackageRepository.class);
                });
    }

    @Test
    @DisplayName("The store comes after the data and enterprise configurations and before its consumers")
    void theStoreComesAfterTheDataAndEnterpriseConfigurationsAndBeforeItsConsumers() {
        AutoConfiguration store = SealedEvidenceStoreAutoConfiguration.class.getAnnotation(AutoConfiguration.class);
        assertThat(store.after()).contains(CoreDataAutoConfiguration.class);
        assertThat(store.afterName()).contains(ENTERPRISE);
        assertThat(PqaSealedEvidenceAutoConfiguration.class.getAnnotation(AutoConfiguration.class).after())
                .containsExactly(SealedEvidenceStoreAutoConfiguration.class);
        assertThat(PromptInspectionAutoConfiguration.class.getAnnotation(AutoConfiguration.class).after())
                .contains(SealedEvidenceStoreAutoConfiguration.class);
    }
}
