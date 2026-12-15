package app.foxlogin.spring;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class FoxLoginAutoConfigurationTest {

    private final WebApplicationContextRunner web = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(FoxLoginAutoConfiguration.class));

    @Test
    void failsAtStartupWithoutApplicationId() {
        web.run(ctx -> assertThat(ctx).hasFailed()
                .getFailure().hasStackTraceContaining("foxlogin.application-id"));
    }

    @Test
    void multiAppNeedsNoApplicationId() {
        web.withPropertyValues("foxlogin.multi-app=true").run(ctx -> assertThat(ctx).hasNotFailed()
                .hasSingleBean(FoxLoginAuth.class));
    }

    @Test
    void canBeDisabled() {
        web.withPropertyValues("foxlogin.enabled=false").run(ctx -> assertThat(ctx).hasNotFailed()
                .doesNotHaveBean(FoxLoginAuth.class));
    }

    @Test
    void notActiveOutsideServletApplications() {
        new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(FoxLoginAutoConfiguration.class))
                .run(ctx -> assertThat(ctx).hasNotFailed().doesNotHaveBean(FoxLoginAuth.class));
    }
}
