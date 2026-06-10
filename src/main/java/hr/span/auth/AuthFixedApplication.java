package hr.span.auth;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * OWASP A07:2025 - Authentication Failures: ISPRAVLJENA verzija.
 *
 * BCrypt lozinke (bez zadanih/hardkodiranih), throttling na neuspjele pokusaje,
 * jedinstvena poruka greske (bez enumeracije), MFA (TOTP) kao drugi faktor,
 * migracija ID-a sesije nakon prijave (anti session fixation), invalidacija pri odjavi.
 */
@SpringBootApplication
public class AuthFixedApplication {
    public static void main(String[] args) {
        SpringApplication.run(AuthFixedApplication.class, args);
    }
}
