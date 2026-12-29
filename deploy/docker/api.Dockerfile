FROM eclipse-temurin:21.0.13.1_2-jdk-noble@sha256:94b1944cddd1829ecf6adec6f7b0dd9eb8727320d91309cf053ee9429baf5630 AS build
WORKDIR /app
COPY mvnw pom.xml ./
COPY .mvn ./.mvn
COPY src/main ./src/main
RUN --mount=type=cache,id=carecontinuo-api-maven,target=/root/.m2 \
    chmod +x mvnw && ./mvnw -B -Dmaven.test.skip=true -Dmaven.resolver.transport=wagon -Dmaven.wagon.http.retryHandler.count=3 package \
    && mkdir /app/build-inputs \
    && find /root/.m2/repository -type f \( -name '*.jar' -o -name '*.pom' \) -print0 > /app/build-inputs/maven-files.list \
    && sort -z /app/build-inputs/maven-files.list -o /app/build-inputs/maven-files.list \
    && xargs -0 sha256sum < /app/build-inputs/maven-files.list > /app/build-inputs/maven-artifacts.sha256 \
    && test -s /app/build-inputs/maven-artifacts.sha256

FROM eclipse-temurin:21.0.13.1_2-jre-alpine-3.24@sha256:5d7689f47d670aca766b9503a70bccc2d73b4eb9221ae8f714ae958313c4ce70
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' 'openssl>=3.5.9-r2' curl
WORKDIR /app
COPY --from=build /app/target/carecontinuo-api.jar /app/carecontinuo.jar
USER 65534:65534
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/carecontinuo.jar"]
