package se.iths.kattis.project2fa.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import se.iths.kattis.project2fa.service.CustomUserDetailsService;

@Configuration // klassen innehåller konfiguration (beans/inställningar)
@EnableWebSecurity // aktiverar Springs webbsäkerhetsfunktioner
// regler för vem som får besöka vad
public class SecurityConfig {

    private final CustomUserDetailsService userDetailsService;
    private final LoginSuccessHandler loginSuccessHandler;

    public SecurityConfig(CustomUserDetailsService userDetailsService, LoginSuccessHandler loginSuccessHandler) {
        this.userDetailsService = userDetailsService;
        this.loginSuccessHandler = loginSuccessHandler;
    }


    @Bean // Spring registrerar objektet och gör det tillgängligt i hela appen
    // kedja av filter som varje HTTP-förfrågan passerar igenom
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                // URL:er som kräver inloggning
                .authorizeHttpRequests(auth -> auth
                        // Dessa sidor är öppna för alla (t ex registreringsformuläret)
                        .requestMatchers("/register", "/qr-page", "/error", "/h2-console/**")
                        .permitAll()

                        // fix av säkerhetshål = /verify-2fa får besökas av både PRE_AUTH och USER
                        // PRE_AUTH = loggat in med lösenord men ej verifierat 2FA ännu
                        // USER = fullt inloggad
                        .requestMatchers("/verify-2fa").hasAnyRole("PRE_AUTH", "USER")

                        // Alla andra sidor kräver fullt inloggad (ROLE_USER)
                        // En användare med ROLE_PRE_AUTH blockeras här
                        .anyRequest().hasRole("USER")
                )
                // CSRF = skydd mot att illvilliga sidor skickar formulär i ditt namn
                // H2-konsolen fungerar inte med CSRF, så den stängs av
                .csrf(csrf -> csrf
                        .ignoringRequestMatchers("/h2-console/**")
                )
                // H2-konsolen visas i en iframe, men Spring blockerar iframes som standard
                // frameOptions().disable() = tillåter iframes
                .headers(headers -> headers
                        .frameOptions(frame -> frame.disable())

                )
                // Tala om för Spring vilken tjänst som laddar in användare från databasen
                .userDetailsService(userDetailsService)
                // Aktiverar inloggningsformuläret och kopplar till loginSuccessHandler
                .formLogin(form -> form
                        .successHandler(loginSuccessHandler) // Kör egen handler istället för standardomdirigering
                        .permitAll() // Inloggningssidan är öppen för alla
                )
                
                // inte visa en 403-sida när användare försöker nå en sida man inte har behörighet till
                // exceptionHandling = konfigurerar vad som händer när ett säkerhetsundantag inträffar
                // ex -> ex = lambda där man ställer in egen hanterare
                .exceptionHandling(ex -> ex
                        // accessDeniedHandler = anropas när en inloggad användare försöker nå en sida de inte
                        // har behörighet till, request = HTTP-förfrågan, response = svaret som skickas tillbaka
                        // accessDeniedException (krävs av interfacet)
                        .accessDeniedHandler((request, response, accessDeniedException) -> {
                            // hämta den inloggade användaren
                            Authentication auth = SecurityContextHolder.getContext().getAuthentication();

                            // auth != null = användaren har ett inloggningsobjekt
                            // getAuthorities() = hämtar användarens roller som en samling
                            // .stream() = gör samlingen strömmningsbar så man kan söka igenom den
                            if (auth != null && auth.getAuthorities().stream()
                                    // .anyMatch() = returnerar true om minst en roll uppfyller villkoret
                                    // a.getAuthority() = hämtar rollens namn som en sträng
                                    .anyMatch(a -> a.getAuthority().equals("ROLE_PRE_AUTH"))) {

                                // användaren har lösenord men inte verifierat 2FA, skickas till 2FA-sidan
                                response.sendRedirect("/verify-2fa");
                            } else {
                                // användaren är inte inloggad alls och skickas till inloggningssidan
                                response.sendRedirect("/login");
                            }
                        })

                );

        return http.build();
    }

    // BCryptPasswordEncoder = hashar lösenord säkert
    // Spring anropar denna automatiskt vid lösenordsjämförelse
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }


}
