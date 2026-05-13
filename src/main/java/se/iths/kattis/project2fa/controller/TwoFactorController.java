package se.iths.kattis.project2fa.controller;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import se.iths.kattis.project2fa.model.AppUser;
import se.iths.kattis.project2fa.repository.UserRepository;
import se.iths.kattis.project2fa.service.TwoFactorService;

import java.util.List;

// bevisa att det är du, hanterar 2FA-verifiering
@Controller
public class TwoFactorController {

    private final UserRepository userRepository;
    private final TwoFactorService twoFactorService;

    public TwoFactorController(UserRepository userRepository, TwoFactorService twoFactorService) {
        this.userRepository = userRepository;
        this.twoFactorService = twoFactorService;
    }

    // Visa 2FA-sidan
    @GetMapping("/verify-2fa")
    public String showVerifyPage(Authentication authentication) {

        // koll om användaren är inloggad
        // så att inte vem som helst kan besöka /verify-2fa)
        if (authentication == null || !authentication.isAuthenticated()) {
            return "redirect:/login";
        }
        return "verify-2fa"; // Visa formuläret för att ange koden
    }

    // Ta emot koden
    @PostMapping("/verify-2fa")
    public String verifyCode(@RequestParam String code) {

        // SecurityContextHolder fungerar som en plats där Spring Security
        // sparar information om vem som är inloggad just nu
        // getContext().getAuthentication() hämtar inloggningsinformationen
        // för den användare som just nu gör anropet
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        // Hämta användarnamnet från sessionen
        String username = auth.getName();
        // hämta användaren i databasen för att få tag i deras hemliga nyckel
        // orElseThrow() kastas ett undantag om användaren inte hittas
        AppUser user = userRepository.findByUsername(username).orElseThrow();

        // Verifiera om den inskrivna koden matchar den nuvarande TOTP-koden
        // (TOTP = Time-based One-Time Password, förändras var 30:e sekund)
        boolean valid = twoFactorService.verifycode(user.getSecret(), code);

        if (valid) {
            // fix av säkerhetshål = användaren uppgraderas från ROLE_PRE_AUTH till ROLE_USER
            // man skapar ett nytt authentication-objekt med den riktiga rollen
            // och ersätter det gamla i SecurityContextHolder
            // UsernamePasswordAuthenticationToken = Springs sätt att skapa
            // ett authentication-objekt manuellt
            Authentication newAuth = new UsernamePasswordAuthenticationToken(
                    auth.getPrincipal(),
                    auth.getCredentials(),
                    List.of(new SimpleGrantedAuthority("ROLE_USER"))
            );
            SecurityContextHolder.getContext().setAuthentication(newAuth);

            return "redirect:/home"; // Om rätt kod, kommer då till startsidan
        }

        // Fel kod, kommer tillbaka med felmeddelande (?error i URL:en)
        return "redirect:/verify-2fa?error";
    }
}
