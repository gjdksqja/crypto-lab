package lab.crypto;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CryptoLabApplication {

    public static void main(String[] args) {
        SpringApplication.run(CryptoLabApplication.class, args);
    }
}
