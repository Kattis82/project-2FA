package se.iths.kattis.project2fa.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

// visar startsidan
@Controller
public class HomeController {

    @GetMapping("/home")
    public String home() {
        return "home";
    }
}
