package se.iths.johan.safe_webshop.controller;

import jakarta.servlet.http.HttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import se.iths.johan.safe_webshop.model.AppUser;
import se.iths.johan.safe_webshop.service.AppUserService;

import java.util.ArrayList;
import java.util.List;

import static se.iths.johan.safe_webshop.config.CustomAuthorizationManager.FACTOR_TOTP;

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

        String username = (String) session.getAttribute("username");

        AppUser user = service.findByUsername(username);

        System.out.println("SECRET: " + user.getSecret());
        System.out.println("Code from user: " + code);

        boolean valid = service.verifyCode(user.getSecret(), code);

        System.out.println("Is valid: " + valid);

        if (valid) {

            Authentication current =
                    SecurityContextHolder.getContext().getAuthentication();

            List<SimpleGrantedAuthority> updatedAuthorities =
                    new ArrayList<>();
            current.getAuthorities()
                    .forEach(auth ->
                            updatedAuthorities.add(
                                    new SimpleGrantedAuthority(auth.getAuthority())
                            )
                    );

            updatedAuthorities.add(
                    new SimpleGrantedAuthority(FACTOR_TOTP)
            );

            Authentication newAuth =
                    new UsernamePasswordAuthenticationToken(
                            current.getPrincipal(),
                            current.getCredentials(),
                            updatedAuthorities
                    );

            SecurityContextHolder.getContext()
                    .setAuthentication(newAuth);

            session.setAttribute("2fa_verified", true);

            return "redirect:/";
        }
        return "verify-2fa";
    }
}
