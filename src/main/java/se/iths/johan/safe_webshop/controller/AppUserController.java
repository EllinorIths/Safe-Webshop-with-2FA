package se.iths.johan.safe_webshop.controller;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import se.iths.johan.safe_webshop.model.AppUser;
import se.iths.johan.safe_webshop.service.AppUserService;
import se.iths.johan.safe_webshop.service.QrCodeService;

@Controller
@RequestMapping("")
public class AppUserController {
    private final AppUserService service;

    public AppUserController(AppUserService service) {
        this.service = service;
    }


    @GetMapping("/register")
    public String registerUserForm(Model model) {
        model.addAttribute("register", new AppUser());
        return "appuser/user-register-page";
    }

    @PostMapping("/register")
    public String registerUser(@ModelAttribute("register") AppUser user, Model model, QrCodeService qrCodeService) {

        AppUser saved = service.createUser(
                user.getUsername(),
                user.getPassword(),
                user.getConsent(),
                user.isTwoFactorEnabled()
        );


        if (saved.isTwoFactorEnabled()) {

            String qrText = service.getQrCodeUrl(saved.getSecret(), saved.getUsername());
            String qrImage = qrCodeService.generateQrImage(qrText);

            model.addAttribute("qrImage", qrImage);
            model.addAttribute("secret", saved.getSecret());
            System.out.println("Secret: " + saved.getSecret());

            return "qr";
        }

        return "redirect:/";
    }

}
