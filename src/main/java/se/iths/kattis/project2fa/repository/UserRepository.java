package se.iths.kattis.project2fa.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import se.iths.kattis.project2fa.model.AppUser;

import java.util.Optional;

public interface UserRepository extends JpaRepository<AppUser, Long> {
    // Metod som hämtar användare via username
    // Optional returnerar antingen en användare eller ingenting (empty)
    Optional<AppUser> findByUsername(String username);
}
