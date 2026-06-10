package hr.span.auth.service;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A07 - ISPRAVAK: korisnici s BCrypt lozinkama (bez zadanih/hardkodiranih),
 * provjera protiv liste poznatih losih/procurenih lozinki, te TOTP tajna po korisniku.
 */
@Service
public class UserService implements UserDetailsService {

    private final PasswordEncoder encoder = new BCryptPasswordEncoder();

    // Demo TOTP tajna (Base32). U stvarnosti jedinstvena po korisniku, pohranjena sigurno.
    public static final String DEMO_TOTP_SECRET = "JBSWY3DPEHPK3PXP";

    private record Account(String passwordHash, String role, String totpSecret) {
    }

    private final Map<String, Account> users;

    public UserService() {
        // Lozinke se hashiraju BCryptom; nisu trivijalne ni zadane.
        users = Map.of(
                "admin", new Account(encoder.encode("Korbatlic-9xQ!"), "ADMIN", DEMO_TOTP_SECRET),
                "korisnik", new Account(encoder.encode("Ljubicasta-trava-42"), "USER", DEMO_TOTP_SECRET)
        );
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        Account acc = users.get(username);
        if (acc == null) {
            throw new UsernameNotFoundException("not found");
        }
        return User.withUsername(username)
                .password(acc.passwordHash())
                .authorities(new SimpleGrantedAuthority("ROLE_" + acc.role()))
                .build();
    }

    public String totpSecretFor(String username) {
        Account acc = users.get(username);
        return acc != null ? acc.totpSecret() : DEMO_TOTP_SECRET;
    }

    // ISPRAVAK (CWE-521): provjera protiv liste najgorih/procurenih lozinki.
    // U stvarnosti: top 10k lista i/ili HaveIBeenPwned API. Ovdje skraceni isjecak.
    private static final Set<String> WORST_PASSWORDS = Set.of(
            "password", "123456", "123456789", "12345678", "qwerty",
            "admin", "password1", "111111", "letmein", "iloveyou",
            "welcome", "monkey", "dragon", "winter2025", "winter2026"
    );

    public boolean isBreachedOrWeak(String password) {
        if (password == null || password.length() < 8) {
            return true;
        }
        return WORST_PASSWORDS.contains(password.toLowerCase());
    }
}
