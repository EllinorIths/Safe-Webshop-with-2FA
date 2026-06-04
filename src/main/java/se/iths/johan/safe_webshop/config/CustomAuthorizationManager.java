package se.iths.johan.safe_webshop.config;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.stereotype.Component;

import java.util.function.Supplier;

@Component
public class CustomAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    public static final String FACTOR_TOTP = "FACTOR_TOTP";

    private final Logger log = (Logger) LoggerFactory.getLogger(this.getClass());

    private final AuthorizationManager<RequestAuthorizationContext> mfa = AuthorityAuthorizationManager
            .hasAuthority(FACTOR_TOTP);

    @Override
    public AuthorizationResult authorize(Supplier<? extends Authentication> authentication,
                                         RequestAuthorizationContext context) {

        HttpServletRequest request = context.getRequest();

        String path = request.getRequestURI();

        log.info("Checking path: {}", path);

        if (path.equals("/verify-2fa")) {
            return new AuthorizationDecision(true);
        }

        Authentication auth = authentication.get();

        if (auth == null || !auth.isAuthenticated()) {
            return new AuthorizationDecision(false);
        }
        return mfa.authorize(authentication, context);
    }

}
