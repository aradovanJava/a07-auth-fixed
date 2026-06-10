package hr.span.auth.service;

import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A07 - ISPRAVAK (CWE-307): ogranicavanje neuspjelih pokusaja prijave.
 *
 * Nakon MAX_ATTEMPTS neuspjeha, korisnik se privremeno zakljucava (LOCK_TIME).
 * Time se sprjecava brute force / credential stuffing, uz oprez da se ne stvori DoS
 * (kratko zakljucavanje + logiranje + alert administratoru u stvarnom sustavu).
 */
@Service
public class LoginAttemptService {

    private static final int MAX_ATTEMPTS = 5;
    private static final Duration LOCK_TIME = Duration.ofMinutes(15);

    private record Attempts(int count, Instant lockedUntil) {
    }

    private final Map<String, Attempts> cache = new ConcurrentHashMap<>();

    public boolean isBlocked(String key) {
        Attempts a = cache.get(key);
        if (a == null || a.lockedUntil() == null) {
            return false;
        }
        if (Instant.now().isAfter(a.lockedUntil())) {
            cache.remove(key);   // istekla blokada
            return false;
        }
        return true;
    }

    public void loginFailed(String key) {
        Attempts a = cache.getOrDefault(key, new Attempts(0, null));
        int count = a.count() + 1;
        Instant lockedUntil = count >= MAX_ATTEMPTS ? Instant.now().plus(LOCK_TIME) : null;
        cache.put(key, new Attempts(count, lockedUntil));
    }

    public void loginSucceeded(String key) {
        cache.remove(key);
    }
}
