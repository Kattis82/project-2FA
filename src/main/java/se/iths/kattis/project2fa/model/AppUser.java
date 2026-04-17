package se.iths.kattis.project2fa.model;

import jakarta.persistence.*;
import lombok.Getter;
import lombok.Setter;

// använder biblioteket: google-authenticator
// När användaren aktiverar 2FA, generera en unik, slumpmässig hemlig
// nyckel (secret) för användaren. Spara denna nyckel i din databas, krypterad.

@Entity
@Getter
@Setter
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true)
    private String username;
    // Lösenord (lagras krypterat via BCrypt)
    private String password;
    // Minns om användaren valde 2FA vid registrering
    private boolean use2FA;
    // hemlig nyckel som används för att generera/verifiera 2FA-koder
    // Varje användare har sin unika secret, Google Authenticator använder denna
    // för att räkna ut vilken 6-siffrig kod som gäller just nu.
    private String secret;


    public AppUser() {
    }

    public AppUser(String username, String password, boolean use2FA, String secret) {
        this.username = username;
        this.password = password;
        this.use2FA = use2FA;
        this.secret = secret;
    }
}
