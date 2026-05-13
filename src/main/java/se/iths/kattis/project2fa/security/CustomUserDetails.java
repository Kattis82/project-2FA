package se.iths.kattis.project2fa.security;


import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import se.iths.kattis.project2fa.model.AppUser;

import java.util.List;

// Ärver från Springs inbyggda User-klass
// Spring Security jobbar alltid med UserDetails-objekt internt
// lägger till egenskapen: isUsing2FA
public class CustomUserDetails extends User {

    private final boolean use2FA;

    // Konstruktorn tar AppUser och gör den till Springs format
    public CustomUserDetails(AppUser user) {
        super(
                user.getUsername(),
                user.getPassword(),  // Lösenord (redan BCrypt-hashat)
                // Roller/behörigheter — alla användare får ROLE_USER
                // SimpleGrantedAuthority = Springs sätt att representera en roll
                // List.of(...) = en oföränderlig lista med exakt en roll
                // fix av säkerhetshål = Om användaren har 2FA ges en temporär roll
                // (ROLE_PRE_AUTH) som inte ger tillgång till skyddade sidor
                // Om ingen 2FA ges ROLE_USER direkt, fullt inloggad
                user.isUse2FA()
                        ? List.of(new SimpleGrantedAuthority("ROLE_PRE_AUTH")) // lagt till (fix säkerhetshål)
                        : List.of(new SimpleGrantedAuthority("ROLE_USER"))
        );
        this.use2FA = user.isUse2FA();

    }

    // Getter som LoginSuccessHandler använder för att avgöra vart användaren
    // ska skickas (logga in direkt eller via 2FA)
    public boolean isUsing2FA() {
        return use2FA;
    }
}
