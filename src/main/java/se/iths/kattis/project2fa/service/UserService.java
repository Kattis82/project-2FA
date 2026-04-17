package se.iths.kattis.project2fa.service;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import se.iths.kattis.project2fa.model.AppUser;
import se.iths.kattis.project2fa.repository.UserRepository;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;  // används för att hasha lösenord, aldrig spara plaintext password
    private final TwoFactorService twoFactorService;  // kopplar in 2FA-logiken

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder, TwoFactorService twoFactorService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.twoFactorService = twoFactorService;
    }

    // metod som tar emot data från registreringsformulär
    public AppUser register(String username, String password,
                            boolean enable2FA) {
        // skapar user
        AppUser appUser = new AppUser();
        appUser.setUsername(username);  // sätter username
        appUser.setPassword(passwordEncoder.encode(password)); // hashar lösenord
        appUser.setUse2FA(enable2FA);  // sparar om user vill ha 2FA

        // om user valde 2FA genereras secret
        String secret = null;
        if (enable2FA) {
            secret = twoFactorService.generateSecret();
            // sparar secret
            appUser.setSecret(secret);
        }
        // user sparas i databasen
        return userRepository.save(appUser);
    }
}