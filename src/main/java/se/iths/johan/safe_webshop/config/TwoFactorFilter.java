package se.iths.johan.safe_webshop.config;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.io.IOException;


public class TwoFactorFilter implements Filter {

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        String path = req.getRequestURI();

        if (path.startsWith("/verify-2fa") ||
                path.startsWith("/login") ||
                path.startsWith("/register") ||
                path.startsWith("/css") ||
                path.startsWith("/js") ||
                path.startsWith("/")) {

            chain.doFilter(request, response);
            return;
        }

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();

        if (auth == null || !auth.isAuthenticated() || auth.getPrincipal().equals("anonymousUser")) {
            chain.doFilter(request, response);
            return;
        }

        HttpSession session = req.getSession(false);

        if (session != null) {
            Boolean verified = (Boolean) session.getAttribute("2fa_verified");

            if (verified != null || !verified) {
                res.sendRedirect("/verify-2fa");
                return;
            }
        }

        chain.doFilter(request, response);
    }
}
