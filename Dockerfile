# Eclipse Temurin official Java 21 JRE; verified linux/amd64 manifest, see security/container/base-images.json.
FROM eclipse-temurin:21-jre-jammy@sha256:48841ca9a17ccf207f8dcdb68fb35032e1994620c3a2458868ffbcd5afe9c3ba
WORKDIR /app
COPY --chmod=0444 target/securetask-0.0.1-SNAPSHOT.jar /app/app.jar
RUN chmod 0555 /app
ENV SERVER_ADDRESS=0.0.0.0
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["java", "-Djava.io.tmpdir=/tmp", "-jar", "/app/app.jar"]
