package com.example.kafkademo.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import com.example.kafkademo.service.CustomUserDetailsService;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    @Autowired
    private JwtTokenProvider tokenProvider;

    @Autowired
    private CustomUserDetailsService userDetailsService;

    // Список публичных endpoints
    private static final List<String> PUBLIC_ENDPOINTS = Arrays.asList(
            "/api/v2.0/creators",
            "/api/v2.0/login"
    );

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws IOException, ServletException {

        String path = request.getServletPath();
        String method = request.getMethod();

        // Проверяем, является ли запрос публичным
        boolean isPublicEndpoint = false;
        for (String publicEndpoint : PUBLIC_ENDPOINTS) {
            if (path.equals(publicEndpoint) && method.equals("POST")) {
                isPublicEndpoint = true;
                break;
            }
        }

        // Для публичных endpoints - просто пропускаем без аутентификации
        if (isPublicEndpoint) {
            chain.doFilter(request, response);
            return;
        }

        // Для защищенных endpoints - проверяем токен
        String token = extractToken(request);
        if (token != null && tokenProvider.validateToken(token)) {
            String login = tokenProvider.getLoginFromToken(token);
            UserDetails userDetails = userDetailsService.loadUserByUsername(login);
            UsernamePasswordAuthenticationToken auth =
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());
            auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            SecurityContextHolder.getContext().setAuthentication(auth);
            chain.doFilter(request, response);
        } else {
            // Если токен отсутствует или невалидный - не устанавливаем аутентификацию
            // и не блокируем запрос, пусть дальше обрабатывается
            chain.doFilter(request, response);
        }
    }

    private String extractToken(HttpServletRequest request) {
        String bearer = request.getHeader("Authorization");
        if (bearer != null && bearer.startsWith("Bearer ")) {
            return bearer.substring(7);
        }
        return null;
    }
}