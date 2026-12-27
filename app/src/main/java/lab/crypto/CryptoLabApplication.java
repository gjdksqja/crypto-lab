package lab.crypto;

import java.security.Security;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class) // 아이디와 비밀번호 로그인은 쓰지 않는다
@ConfigurationPropertiesScan
@EnableScheduling
public class CryptoLabApplication {

    public static void main(String[] args) {
        // Java 는 주소를 못 찾은 결과도 10초 기억한다. 키 서버가 복구돼도 그동안 계속 503 이 나서 기억하지 않게 한다.
        // 주소를 처음 찾기 전에 정해야 한다. -Dsun.net.inetaddr.negative.ttl 은 java.security 기본값에 밀려 효과가 없다.
        Security.setProperty("networkaddress.cache.negative.ttl", "0");
        ConfigurableApplicationContext context = SpringApplication.run(CryptoLabApplication.class, args);
        if (context.getEnvironment().containsProperty("lab.job")) { // 한 번 실행하고 끝나는 작업. 웹 서버로 남지 않는다
            System.exit(SpringApplication.exit(context));
        }
    }
}
