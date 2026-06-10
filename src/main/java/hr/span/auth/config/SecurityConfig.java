package hr.span.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;

/**
 * A07 - ISPRAVLJENA sigurnosna konfiguracija.
 *
 * Zastite:
 *  - CWE-384: session fixation - po defaultu Spring Security migrira ID sesije nakon prijave
 *    (ne diramo, tj. NE postavljamo .none()).
 *  - CWE-613: pri odjavi invalidiramo sesiju i brisemo kolacic; timeout je u properties.
 *  - Prijava (s lozinkom + MFA) i throttling rijeseni su u AuthController-u radi jasnog MFA toka.
 *
 * Rute /login, /mfa i staticki resursi su javni; sve ostalo trazi punu (MFA) autentikaciju.
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/login/**", "/mfa", "/mfa/**", "/css/**").permitAll()
                        .anyRequest().authenticated())
                // Prijavu vodi AuthController; ovdje nema formLogin jer imamo dvostepeni (MFA) tok.
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .invalidateHttpSession(true)   // ISPRAVAK CWE-613
                        .deleteCookies("JSESSIONID")
                        .clearAuthentication(true)
                        .logoutSuccessUrl("/login?logout"))
                // CSRF bi u stvarnom sustavu ostao ukljucen; ovdje ga gasimo radi jednostavnosti demoa.
                .csrf(csrf -> csrf.disable());
        return http.build();
    }
}
