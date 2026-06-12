package com.ss13.hrm_security.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.SignatureException;
import io.jsonwebtoken.UnsupportedJwtException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

@Component
public class JwtProvider {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.expiration:86400000}")
    private long jwtExpirationInMs;

    public String generateToken(Authentication authentication) {
        UserPrincipal userPrincipal = (UserPrincipal) authentication.getPrincipal();

        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + jwtExpirationInMs);

        Map<String, Object> claims = new HashMap<>();
        claims.put("role", userPrincipal.getUser().getRole());

        return Jwts.builder()
                .setClaims(claims)
                .setSubject(userPrincipal.getUsername())
                .setIssuedAt(now)
                .setExpiration(expiryDate)
                .signWith(SignatureAlgorithm.HS512, jwtSecret)
                .compact();
    }
    public String getUsernameFromToken(String token) {
        Claims claims = Jwts.parser()
                .setSigningKey(jwtSecret)
                .parseClaimsJws(token)
                .getBody();
        return claims.getSubject();
    }
    public boolean validateToken(String token, HttpServletRequest request) {
        try {
            Jwts.parser().setSigningKey(jwtSecret).parseClaimsJws(token);
            return true;
        } catch (SignatureException e) {
            request.setAttribute("jwt_exception_message", e.getMessage());
            System.out.println("Chữ ký JWT không khớp/hợp lệ: " + e.getMessage());
        } catch (MalformedJwtException e) {
            request.setAttribute("jwt_exception_message", e.getMessage());
            System.out.println("Định dạng chuỗi JWT không hợp lệ: " + e.getMessage());
        } catch (ExpiredJwtException e) {
            request.setAttribute("jwt_exception_message", e.getMessage());
            System.out.println("Token JWT này đã hết hạn sử dụng: " + e.getMessage());
        } catch (UnsupportedJwtException e) {
            request.setAttribute("jwt_exception_message", e.getMessage());
            System.out.println("Hệ thống không hỗ trợ cấu trúc Token này: " + e.getMessage());
        } catch (IllegalArgumentException e) {
            request.setAttribute("jwt_exception_message", e.getMessage());
            System.out.println("Dữ liệu Claims truyền vào bị trống: " + e.getMessage());
        }
        return false;
    }
}