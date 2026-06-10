package hr.span.auth.web;

import hr.span.auth.service.LoginAttemptService;
import hr.span.auth.service.TotpService;
import hr.span.auth.service.UserService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * A07 - ISPRAVLJENI tok prijave: lozinka -> MFA (TOTP), s throttlingom i bez enumeracije.
 */
@Controller
public class AuthController {

    private final UserService userService;
    private final TotpService totpService;
    private final LoginAttemptService attemptService;
    private final PasswordEncoder encoder = new BCryptPasswordEncoder();

    // Jedinstvena poruka za SVE neuspjehe (ISPRAVAK: bez enumeracije racuna)
    private static final String GENERIC_ERROR = "Neispravno korisničko ime ili lozinka.";

    public AuthController(UserService userService, TotpService totpService,
                          LoginAttemptService attemptService) {
        this.userService = userService;
        this.totpService = totpService;
        this.attemptService = attemptService;
    }

    @GetMapping("/login")
    public String login() {
        return "login";
    }

    @PostMapping("/login")
    public String doLogin(@RequestParam String username,
                          @RequestParam String password,
                          HttpServletRequest request,
                          Model model) {
        // ISPRAVAK (CWE-307): throttling - blokiraj nakon previse pokusaja
        if (attemptService.isBlocked(username)) {
            model.addAttribute("error", "Previše pokušaja. Pokušajte ponovno kasnije.");
            return "login";
        }

        boolean ok = false;
        try {
            UserDetails user = userService.loadUserByUsername(username);
            ok = encoder.matches(password, user.getPassword());
        } catch (UsernameNotFoundException e) {
            ok = false; // ista grana kao kriva lozinka -> bez enumeracije
        }

        if (!ok) {
            attemptService.loginFailed(username);
            model.addAttribute("error", GENERIC_ERROR);  // ista poruka za sve ishode
            return "login";
        }

        // Lozinka tocna -> trazi drugi faktor (MFA). Spremamo "pola-prijavljenog" korisnika u sesiju.
        HttpSession session = request.getSession();
        session.setAttribute("PRE_MFA_USER", username);
        return "redirect:/mfa";
    }

    @GetMapping("/mfa")
    public String mfaForm(HttpServletRequest request, Model model) {
        Object pre = request.getSession().getAttribute("PRE_MFA_USER");
        if (pre == null) {
            return "redirect:/login";
        }
        // Samo za demo: prikazujemo trenutni TOTP kod da polaznici ne moraju app.
        // U stvarnom sustavu kod NIKAD ne dolazi sa servera - generira ga uredjaj korisnika.
        String secret = userService.totpSecretFor((String) pre);
        model.addAttribute("demoCode", totpService.currentCode(secret));
        model.addAttribute("demoSecret", secret);
        return "mfa";
    }

    @PostMapping("/mfa")
    public String doMfa(@RequestParam String code, HttpServletRequest request, Model model) {
        HttpSession session = request.getSession();
        String username = (String) session.getAttribute("PRE_MFA_USER");
        if (username == null) {
            return "redirect:/login";
        }

        if (!totpService.verify(userService.totpSecretFor(username), code)) {
            model.addAttribute("error", "Neispravan MFA kod.");
            return "mfa";
        }

        // Oba faktora OK -> potpuna prijava.
        attemptService.loginSucceeded(username);

        // ISPRAVAK (CWE-384): migriramo sesiju (novi ID) nakon uspjesne prijave.
        session.removeAttribute("PRE_MFA_USER");
        request.changeSessionId();

        UserDetails user = userService.loadUserByUsername(username);
        Authentication auth = new UsernamePasswordAuthenticationToken(
                user, null, user.getAuthorities());
        SecurityContextHolder.getContext().setAuthentication(auth);
        // Spremi kontekst u sesiju da prezivi redirect
        new HttpSessionSecurityContextRepository()
                .saveContext(SecurityContextHolder.getContext(), request, null);

        return "redirect:/";
    }
}
