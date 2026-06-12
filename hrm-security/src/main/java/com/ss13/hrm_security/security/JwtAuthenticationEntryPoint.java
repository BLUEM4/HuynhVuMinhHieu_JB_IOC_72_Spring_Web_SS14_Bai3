package com.ss13.hrm_security.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException authException)
            throws IOException, ServletException {

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED); // Trả về mã 401
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");

        String jwtError = (String) request.getAttribute("jwt_exception_message");
        String finalMessage = "Lỗi xác thực Token";

        if (jwtError != null) {
            finalMessage += ": " + jwtError;
        } else {
            finalMessage += ": " + authException.getMessage();
        }

        Map<String, Object> errorDetails = new LinkedHashMap<>();
        errorDetails.put("code", 401);
        errorDetails.put("message", finalMessage);
        errorDetails.put("status", "FAIL");

        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.writeValue(response.getOutputStream(), errorDetails);
    }
}