package se.iths.johan.safe_webshop.config;


import jakarta.servlet.http.HttpSession;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.ott.RedirectOneTimeTokenGenerationSuccessHandler;
import se.iths.johan.safe_webshop.model.AppUser;
import se.iths.johan.safe_webshop.repository.AppUserRepository;
import se.iths.johan.safe_webshop.security.OttSuccessHandler;
import se.iths.johan.safe_webshop.service.AppUserService;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    public BCryptPasswordEncoder bCryptPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }


    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
                                                   OttSuccessHandler ottSuccessHandler,
                                                   AppUserService service,
                                                   CustomAuthorizationManager customAuthorizationManager) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/login", "/cookies", "/privacy", "/consent", "/register", "/ott/sent", "/login/ott", "/ott/generate", "/ott/trigger", "/verify-2fa").permitAll()
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        .anyRequest().access(customAuthorizationManager)
                )
                .formLogin(form -> form
                                .loginPage("/login")
//                                .defaultSuccessUrl("/ott/sent", true)
                                .permitAll()
                                .successHandler(successHandler(service))
//                )
//                .oneTimeTokenLogin(ott -> ott
//                        .tokenGenerationSuccessHandler(ottSuccessHandler)
//                        .loginPage("/login/ott")
//                        .tokenGeneratingUrl("/ott/generate")
                ).logout(logout -> logout
                        .logoutSuccessUrl("/")
                        .permitAll()
                );

        return http.build();

    }

    @Bean
    public UserDetailsService userDetailsService(AppUserRepository appUserRepository, HttpSession httpSession) {
        return username -> {
            AppUser appUser = appUserRepository.findByUsername(username)
                    .orElseThrow(() -> new UsernameNotFoundException("Username not found"));
            httpSession.setAttribute("2fa_enabled", appUser.isTwoFactorEnabled());

            return User.builder()
                    .username(appUser.getUsername())
                    .password(appUser.getPassword())
                    .roles(appUser.getRole())
                    .build();
        };
    }


    @Bean
    public RedirectOneTimeTokenGenerationSuccessHandler redirectOneTimeTokenGenerationSuccessHandler() {
        return new RedirectOneTimeTokenGenerationSuccessHandler("/ott/sent");
    }

    @Bean
    public AuthenticationSuccessHandler successHandler(AppUserService service) {
        return (request, response, authentication) -> {

            String username = authentication.getName();
            AppUser user = service.findByUsername(username);

            if (user.isTwoFactorEnabled()) {
                request.getSession().setAttribute("username", username);
                response.sendRedirect("/verify-2fa");
            } else {
                response.sendRedirect("/");
            }
        };
    }

}
