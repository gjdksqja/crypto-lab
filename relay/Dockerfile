# 앱과 같은 방식으로 빌드한다 (설명은 app/Dockerfile)
FROM gradle:9-jdk21 AS build
WORKDIR /src
RUN --mount=type=secret,id=build_extra_ca \
    if [ -s /run/secrets/build_extra_ca ]; then \
      keytool -importcert -noprompt -cacerts -storepass changeit -alias build-extra-ca -file /run/secrets/build_extra_ca; \
    fi
COPY settings.gradle build.gradle ./
RUN gradle --no-daemon -q dependencies > /dev/null
COPY src ./src
RUN gradle --no-daemon -q test bootJar

FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 app
COPY --from=build /src/build/libs/relay.jar /app/relay.jar
USER app
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/relay.jar"]
