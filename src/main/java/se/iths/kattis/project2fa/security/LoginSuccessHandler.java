package se.iths.kattis.project2fa.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component // Spring skapar och hanterar klassen automatiskt (en bean)
// AuthenticationSuccessHandler = Springs interface för att bestämma vad som
// händer när en användare loggar in korrekt (bestämmer vart man hamnar efter login)
public class LoginSuccessHandler implements AuthenticationSuccessHandler {


    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, // Webbläsarens HTTP-förfrågan
                                        HttpServletResponse response, // Svaret som skickas tillbaka
                                        Authentication authentication) // Innehåller info om den inloggade användare
            throws IOException, ServletException {

        // Hämta CustomUserDetails från authentication-objektet
        // getPrincipal() returnerar det inloggade användarobjektet
        // typomvandlar till CustomUserDetails för att komma åt isUsing2FA()
        CustomUserDetails user = (CustomUserDetails) authentication.getPrincipal();

        if (user.isUsing2FA()) {
            // Användaren har 2FA aktiverat och skickas till verifieringssidan
            response.sendRedirect("/verify-2fa");
        } else {
            // Ingen 2FA, går direkt till startsidan
            response.sendRedirect("/home");
        }

    }
}
