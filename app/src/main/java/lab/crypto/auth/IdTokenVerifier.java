package lab.crypto.auth;

import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import lab.crypto.web.LabException;
import lab.crypto.web.ReasonCode;

import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

/**
 * 본인확인 기관이 서명한 결과(ID 토큰)를 검사한다. 앱은 공개 키만 가지므로 검사만 할 수 있고 만들 수는 없다.
 * 서명 방식은 RS256 하나로 고정한다. 토큰에 적힌 방식(alg)을 믿으면 서명 없는 토큰도 통과할 수 있다.
 */
@Component
public class IdTokenVerifier {

    /** 검사를 통과한 결과. tokenId 는 한 번만 쓰는 번호다. */
    record Verified(String actorId, String tokenId, Instant issuedAt, Instant expiresAt) {
    }

    private final LoginProperties props;
    private final NimbusJwtDecoder decoder; // 공개 키를 설정하지 않았으면 null. 이때는 모두 거부한다

    public IdTokenVerifier(LoginProperties props) throws Exception {
        this.props = props;
        if (props.publicKey() == null || props.publicKey().isBlank()) {
            this.decoder = null;
            return;
        }
        RSAPublicKey key = (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(props.publicKey())));
        this.decoder = NimbusJwtDecoder.withPublicKey(key).signatureAlgorithm(SignatureAlgorithm.RS256).build();
        // 시간은 아래에서 따로 확인한다. 기본 검사는 만료 시각이 없어도 통과시키고 60초를 더 봐준다
        this.decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtIssuerValidator(props.issuer()),
                new JwtClaimValidator<List<String>>("aud", aud -> aud != null && aud.contains(props.audience()))));
    }

    Verified verify(String token) {
        Jwt jwt;
        try {
            if (decoder == null || token == null) {
                throw invalid();
            }
            jwt = decoder.decode(token);
        } catch (JwtException e) {
            throw invalid();
        }
        Instant now = Instant.now();
        Instant expiresAt = jwt.getExpiresAt();
        if (expiresAt == null || expiresAt.isAfter(now.plus(props.maxTokenLife())) || !usable(jwt.getSubject()) || !usable(jwt.getId())) {
            throw invalid();
        }
        if (!now.isBefore(expiresAt)) {
            throw new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TOKEN_EXPIRED);
        }
        return new Verified(jwt.getSubject(), jwt.getId(), jwt.getIssuedAt(), expiresAt);
    }

    private static boolean usable(String value) {
        return value != null && !value.isBlank() && value.length() <= 64;
    }

    private static LabException invalid() {
        return new LabException(HttpStatus.UNAUTHORIZED, ReasonCode.LOGIN_TOKEN_INVALID);
    }
}
