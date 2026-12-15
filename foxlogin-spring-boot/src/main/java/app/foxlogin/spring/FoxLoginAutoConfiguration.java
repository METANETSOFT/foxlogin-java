package app.foxlogin.spring;

import app.foxlogin.TokenVerifier;
import app.foxlogin.VerifyOptions;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * Auto-configuration of Fox Login for servlet Spring Boot applications: a {@link TokenVerifier},
 * the {@link VerifyOptions} from {@code foxlogin.*}, the {@link FoxLoginFilter}, the
 * {@link FoxLoginRequired} interceptor and the {@link FoxUser} argument resolver. Declare your own
 * bean of any of these types to replace it.
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(name = {"jakarta.servlet.Filter", "org.springframework.web.servlet.HandlerInterceptor"})
@ConditionalOnProperty(prefix = "foxlogin", name = "enabled", matchIfMissing = true)
@EnableConfigurationProperties(FoxLoginProperties.class)
public class FoxLoginAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public TokenVerifier foxLoginTokenVerifier() {
        return new TokenVerifier();
    }

    @Bean
    @ConditionalOnMissingBean
    public VerifyOptions foxLoginVerifyOptions(FoxLoginProperties p) {
        if (blankToNull(p.getApplicationId()) == null && !p.isMultiApp()) {
            // Fail at startup rather than answer every request with 401 missing_application_id.
            throw new IllegalStateException("Set foxlogin.application-id (or foxlogin.multi-app=true and check "
                    + "SessionClaims.app() yourself): every application of a region shares the signing key.");
        }
        VerifyOptions.Builder b = VerifyOptions.builder().applicationId(blankToNull(p.getApplicationId()))
                .multiApp(p.isMultiApp()).discoveryUrl(blankToNull(p.getDiscoveryUrl()))
                .issuer(blankToNull(p.getIssuer())).jwksUrl(blankToNull(p.getJwksUrl()))
                .algorithm(blankToNull(p.getAlgorithm()));
        if (p.getAllowedHosts() != null && !p.getAllowedHosts().isEmpty()) {
            b.allowedHosts(List.copyOf(p.getAllowedHosts()));
        }
        return b.build();
    }

    @Bean
    @ConditionalOnMissingBean
    public FoxLoginAuth foxLoginAuth(TokenVerifier verifier, VerifyOptions options, FoxLoginProperties p) {
        return new FoxLoginAuth(verifier, options, p.getCookieName());
    }

    @Bean
    @ConditionalOnMissingBean(name = "foxLoginFilterRegistration")
    public FilterRegistrationBean<FoxLoginFilter> foxLoginFilterRegistration(FoxLoginAuth auth, FoxLoginProperties p) {
        FilterRegistrationBean<FoxLoginFilter> reg = new FilterRegistrationBean<>(
                new FoxLoginFilter(auth, p.getProtectedPaths()));
        reg.setName("foxLoginFilter");
        reg.setOrder(Ordered.HIGHEST_PRECEDENCE + 50);
        return reg;
    }

    @Bean
    public WebMvcConfigurer foxLoginWebMvcConfigurer(ObjectProvider<FoxLoginAuth> auth) {
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                registry.addInterceptor(new FoxLoginInterceptor(auth.getObject()));
            }

            @Override
            public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                resolvers.add(new FoxUserArgumentResolver(auth.getObject()));
            }
        };
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
