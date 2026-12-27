package lab.crypto.auth;

import jakarta.servlet.DispatcherType;

import lab.crypto.audit.AuditLog;
import lab.crypto.auth.Actor.Role;
import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

/**
 * Spring Security 설정. 순서: 세션에서 로그인 정보 읽기 → {@link CallerFilter} → 아래의 주소별 규칙 → 컨트롤러.
 * 재암호화 작업은 웹 서버가 아니므로 이 설정을 쓰지 않는다.
 */
@Configuration
@ConditionalOnWebApplication
public class SecurityConfig {

    @Bean
    SecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, SecurityContextRepository contexts, Accounts accounts,
            LoginProperties props, AuditLog audit) throws Exception {
        return http
                .securityContext(c -> c.securityContextRepository(contexts))
                // CallerFilter 는 @Component 로 만들지 않는다. 그러면 체인 밖에서 한 번 더 실행된다
                .addFilterBefore(new CallerFilter(accounts, props, audit), AnonymousAuthenticationFilter.class)
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/health").permitAll()
                        .requestMatchers(HttpMethod.POST, CallerFilter.LOGIN).permitAll()
                        .requestMatchers(HttpMethod.POST, "/auth/logout").authenticated()
                        .requestMatchers("/api/records/**", "/api/records", "/api/tenants/**").hasRole(Role.MEMBER.name())
                        .requestMatchers("/api/settings").hasRole(Role.OPERATOR.name())
                        .anyRequest().denyAll()) // 새 주소는 여기에 역할을 적어야 열린다
                .exceptionHandling(e -> e.authenticationEntryPoint(
                                (request, response, cause) -> CallerFilter.writeError(response, CallerFilter.unauthenticated()))
                        .accessDeniedHandler((request, response, cause) -> {
                            LabException denied = new LabException(HttpStatus.FORBIDDEN, ReasonCode.FORBIDDEN_ROLE);
                            audit.begin("auth.role", (Actor) request.getAttribute(CallerFilter.ACTOR_ATTR))
                                    .target(request.getMethod() + " " + request.getRequestURI()).fail(denied).emit();
                            CallerFilter.writeError(response, denied);
                        }))
                // 거부한 요청을 기억하려고 세션을 만들지 않게 한다
                .requestCache(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                // 다른 사이트가 보낸 요청에는 쿠키가 붙지 않는다(SameSite=Strict). 화면을 붙일 때 다시 검토한다
                .csrf(AbstractHttpConfigurer::disable)
                .build();
    }
}
