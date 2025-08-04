package com.example.authentication.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Date;

@Component
public class JwtUtil {
    @Value("{jwt.secret}")
    private String secret;

    @Value("${jwt.expiration}")
    private long expiration;

        // private Key getSignKey() {
        //     byte[] keyBytes = Decoders.BASE64.decode(secret);
        //     return Keys.hmacShaKeyFor(keyBytes);
        // }

    private Key getSignKey() {
        return Keys.secretKeyFor(SignatureAlgorithm.HS256);
    }

        public String generateToken(String username){
            System.out.println("My secrete key: " + getSignKey());
            return Jwts.builder()
                    .setSubject(username)
                    .setIssuedAt(new Date())
                    .setExpiration(new Date(System.currentTimeMillis() + expiration))
                    .signWith(getSignKey(), SignatureAlgorithm.HS256)
                    .compact();
        }

    public String extractUsername(String token) {
        return Jwts.parser().setSigningKey(secret).parseClaimsJws(token).getBody().getSubject();
    }

    public boolean validateToken(String token){
        try{
            Jwts.parser().setSigningKey(secret).parseClaimsJws(token);
            return true;
        }catch(Exception e){
            return false;
        }
    }
}
