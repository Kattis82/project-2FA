package se.iths.kattis.project2fa.service;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import se.iths.kattis.project2fa.model.AppUser;
import se.iths.kattis.project2fa.repository.UserRepository;
import se.iths.kattis.project2fa.security.CustomUserDetails;

@Service
// Klassen implementerar UserDetailsService = Springs interface för att ladda användare
// Spring Security anropar loadUserByUsername() automatiskt när någon försöker logga in
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    // Spring Security anropar metoden med det användarnamn som
    // skrevs in i inloggningsformuläret
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        AppUser user = userRepository.findByUsername(username).orElseThrow(() ->
                new UsernameNotFoundException("User not found"));


        // Typomvandla AppUser till CustomUserDetails som Spring Security förstår
        return new CustomUserDetails(user);
    }
}
