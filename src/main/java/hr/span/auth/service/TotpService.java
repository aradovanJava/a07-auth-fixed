package hr.span.auth.service;

import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.time.Instant;

/**
 * A07 - ISPRAVAK (CWE-308): MFA kao drugi faktor putem TOTP-a (RFC 6238).
 *
 * Implementacija koristi iskljucivo JDK (HMAC-SHA1). Kompatibilna s Google Authenticator /
 * Authy aplikacijama. Tajna je radi demoa fiksna (vidi UserService), u stvarnosti je po korisniku.
 */
@Service
public class TotpService {

    private static final int TIME_STEP_SECONDS = 30;
    private static final int DIGITS = 6;

    /** Generira trenutni 6-znamenkasti kod za danu Base32 tajnu. */
    public String currentCode(String base32Secret) {
        return generate(base32Secret, Instant.now().getEpochSecond() / TIME_STEP_SECONDS);
    }

    /** Provjerava kod uz toleranciju +-1 vremenski prozor (clock skew). */
    public boolean verify(String base32Secret, String code) {
        if (code == null) {
            return false;
        }
        long counter = Instant.now().getEpochSecond() / TIME_STEP_SECONDS;
        for (long i = -1; i <= 1; i++) {
            if (generate(base32Secret, counter + i).equals(code.trim())) {
                return true;
            }
        }
        return false;
    }

    private String generate(String base32Secret, long counter) {
        try {
            byte[] key = base32Decode(base32Secret);
            byte[] data = ByteBuffer.allocate(8).putLong(counter).array();
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] hash = mac.doFinal(data);

            int offset = hash[hash.length - 1] & 0xF;
            int binary = ((hash[offset] & 0x7F) << 24)
                    | ((hash[offset + 1] & 0xFF) << 16)
                    | ((hash[offset + 2] & 0xFF) << 8)
                    | (hash[offset + 3] & 0xFF);
            int otp = binary % (int) Math.pow(10, DIGITS);
            return String.format("%0" + DIGITS + "d", otp);
        } catch (Exception e) {
            throw new IllegalStateException("TOTP generiranje nije uspjelo", e);
        }
    }

    // Minimalni Base32 dekoder (RFC 4648) za TOTP tajnu
    private byte[] base32Decode(String s) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        s = s.replace("=", "").toUpperCase();
        int bits = 0, value = 0, index = 0;
        byte[] out = new byte[s.length() * 5 / 8];
        for (int i = 0; i < s.length(); i++) {
            value = (value << 5) | alphabet.indexOf(s.charAt(i));
            bits += 5;
            if (bits >= 8) {
                out[index++] = (byte) ((value >>> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out;
    }
}
