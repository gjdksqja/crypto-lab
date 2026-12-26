# 빌드: Gradle 이미지 안에서 (호스트에 Gradle 설치 불필요)
FROM gradle:9-jdk21 AS build
WORKDIR /src
# PC의 백신이 HTTPS를 검사하면 라이브러리 다운로드 인증서의 발급자가 바뀐다. 그 루트 인증서를 이 빌드 단계의 Java에만 등록한다.
# 파일이 비어 있으면 건너뛴다. 인증서 검증은 끄지 않으며, 아래 실행 이미지에는 들어가지 않는다.
RUN --mount=type=secret,id=build_extra_ca \
    if [ -s /run/secrets/build_extra_ca ]; then \
      keytool -importcert -noprompt -cacerts -storepass changeit -alias build-extra-ca -file /run/secrets/build_extra_ca; \
    fi
COPY settings.gradle build.gradle ./
RUN gradle --no-daemon -q dependencies > /dev/null
COPY src ./src
RUN gradle --no-daemon -q test bootJar

# 실행: JRE만, root가 아닌 사용자
FROM eclipse-temurin:21-jre
RUN useradd --system --uid 10001 app
COPY --from=build /src/build/libs/app.jar /app/app.jar
USER app
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
