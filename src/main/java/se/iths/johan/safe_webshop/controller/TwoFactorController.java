package se.iths.johan.safe_webshop.controller;

import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import se.iths.johan.safe_webshop.model.AppUser;
import se.iths.johan.safe_webshop.service.AppUserService;

@Controller
public class TwoFactorController {

    private final AppUserService service;

    public TwoFactorController(AppUserService service) {
        this.service = service;
    }

    @GetMapping("/verify-2fa")
    public String show2faPage() {
        return "verify-2fa";
    }

    @PostMapping("/verify-2fa")
    public String verify2fa(@RequestParam String code,
                            HttpSession session) {

        Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();

        String username = authentication.getName();

        AppUser user = service.findByUsername(username);

        System.out.println("SECRET: " + user.getSecret());
        System.out.println("Code from user: " + code);

        boolean valid = service.verifyCode(user.getSecret(), code);

        System.out.println("Is valid: " + valid);

        if (valid) {
            session.setAttribute("2fa_verified", true);
            return "redirect:/";
        }
        return "verify-2fa";
    }
}
