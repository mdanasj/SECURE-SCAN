package com.securescan.securescan;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableAsync;
import com.securescan.securescan.config.AppProperties;

@SpringBootApplication
@EnableAsync
@EnableConfigurationProperties(AppProperties.class)
public class SecurescanApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurescanApplication.class, args);
    }
}
