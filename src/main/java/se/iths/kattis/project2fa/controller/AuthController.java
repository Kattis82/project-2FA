package se.iths.kattis.project2fa.controller;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import se.iths.kattis.project2fa.model.AppUser;
import se.iths.kattis.project2fa.repository.UserRepository;
import se.iths.kattis.project2fa.service.TwoFactorService;
import se.iths.kattis.project2fa.service.UserService;

// vem är du?, hanterar registrering
@Controller
public class AuthController {

    private final UserService userService;
    private final TwoFactorService twoFactorService; // används för QR-kod
    private final UserRepository userRepository;

    public AuthController(UserService userService, TwoFactorService twoFactorService, UserRepository userRepository) {
        this.userService = userService;
        this.twoFactorService = twoFactorService;
        this.userRepository = userRepository;
    }

    // visa registreringsformuläret
    @GetMapping("/register")
    public String showRegisterForm() {
        return "register";
    }

    // formuläret skickas in
    @PostMapping("/register")
    public String register(@RequestParam String username, // Hämtar username från formuläret
                           @RequestParam String password, // Hämtar password från formuläret
                           @RequestParam(defaultValue = "false") boolean enable2FA, // checkbox true/false
                           Model model, // Används för att skicka data till HTML-mallen
                           HttpServletRequest request) {

        request.getSession().invalidate();
        // Skapa och spara användaren i databasen
        AppUser appUser = userService.register(username, password, enable2FA);

        if (enable2FA) {
            // Generera en QR-kod-URL som Google Authenticator kan läsa
            // URL:en innehåller appnamnet (hårdkodat i TwoFactorService= "Project-2FA"),
            // användarnamnet och den hemliga nyckeln
            String qrUrl = twoFactorService.generateQRUrl(appUser.getUsername(),
                    appUser.getSecret());
            // Skicka QR-URL:en till HTML-mallen via Model
            model.addAttribute("qr", qrUrl);
            model.addAttribute("username", username);

            // om user valde 2FA, visa QR-kods-sidan
            request.getSession().invalidate();
            return "qr-page";
        }

        // annars loggas in direkt
        return "redirect:/login";
    }


}
