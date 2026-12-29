FROM eclipse-temurin:21.0.13.1_2-jdk-alpine-3.24@sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13 AS build
# Same supported Temurin 21 patch version; patch OS before Maven and retain
# GNU tools used by the wrapper and exact dependency inventory.
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2' curl coreutils findutils python3
WORKDIR /app
COPY mvnw pom.xml ./
COPY .mvn ./.mvn
COPY deploy/preprod/maven_tool.py deploy/preprod/maven-toolchain-3.10.3.json ./deploy/preprod/
COPY src/main ./src/main
RUN chmod +x mvnw && mkdir /app/build-inputs \
    && python3 -B deploy/preprod/maven_tool.py --work /app/build-inputs/maven-tool --mode package \
    && find /app/build-inputs/maven-tool/repository -type f \( -name '*.jar' -o -name '*.pom' \) -print0 > /app/build-inputs/maven-files.list \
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
