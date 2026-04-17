package se.iths.kattis.project2fa.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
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
                        .requestMatchers("/register",
                                "/verify-2fa",
                                "/qr-page",
                                "/error",
                                "/h2-console/**")
                        .permitAll()
                        // Alla andra sidor kräver att man är inloggad
                        .anyRequest().authenticated()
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
