package se.iths.kattis.project2fa.service;

import com.warrenstrange.googleauth.GoogleAuthenticator;
import com.warrenstrange.googleauth.GoogleAuthenticatorKey;
import com.warrenstrange.googleauth.GoogleAuthenticatorQRGenerator;
import org.springframework.stereotype.Service;

@Service
public class TwoFactorService {

    // skapar ett objekt från biblioteket googleauth
    // objektet kan skapa secrets, generera QR-format och verifiera koder
    private final GoogleAuthenticator googleAuth = new GoogleAuthenticator();


    // metod som genererar en secret
    public String generateSecret() {
        // skapar en ny secret, denna secret kopplar mobilen till servern
        // och används varje gång user loggar in

        // createCredentials() skapar en ny unik hemlig nyckel (secret),
        // denna är basen för hela 2FA och delas en gång via QR-koden
        // och används sedan varje gång användaren loggar in
        GoogleAuthenticatorKey key = googleAuth.createCredentials();
        // getKey() returnerar secret-strängen
        return key.getKey();
    }

    // metod som genererar QR-kod
    public String generateQRUrl(String username, String secret) {
        // getOtpAuthURL () skapar en URL i ett format som Authenticator-appar förstår
        return GoogleAuthenticatorQRGenerator
                .getOtpAuthURL(
                        "Project-2FA", // Appnamnet som visas i mobilappen, hårdkodat
                        username,  // kontoetikett i mobilappen
                        // GoogleAuthenticatorKey.Builder är ett builder pattern
                        // för att skapa ett nyckelobjekt av secret-strängen,
                        // så att getOtpAuthURL() får rätt datatyp
                        new GoogleAuthenticatorKey
                                .Builder(secret)
                                .build()
                );
    }

    // secret = användarens hemliga nyckel från databasen
    // code = den 6-siffriga koden som användaren skrivit in
    public boolean verifycode(String secret, String code) {

        // formuläret skickar koden som text (String), men
        // authorize() kräver ett heltal (int) — därav omvandlingen
        int verificationCode =
                Integer.parseInt(code);

        // authorize() räknar ut vilken kod som är giltig just nu (baserat på
        // secret + aktuell tid) och jämför med den inskrivna koden
        // returnerar true om de matchar, annars false
        return googleAuth.authorize(
                secret,
                verificationCode
        );
    }
}
