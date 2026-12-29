cat > README.md <<'EOF'
# SecureTask — DevSecOps

Academic project: DevSecOps and Software Supply Chain Security.

## Team

- Salah Eddine Boudans
- Noha

## Objective

Build a secure CI/CD pipeline around a Spring Boot REST API,
integrating automated security controls and artifact verification.

## Technology Stack

- Java 21
- Spring Boot 4.2.1
- Maven Wrapper
- Spring Data JPA
- H2 Database
- Docker
- GitHub Actions

## Build and Test

    ./mvnw clean verify

## Run

    java -jar target/securetask-0.0.1-SNAPSHOT.jar

## Security Tools

- Semgrep — SAST
- Gitleaks — Secret Scanning
- Trivy — SCA and Container Security
- Syft — SBOM Generation
- GitHub Artifact Attestations — Artifact Provenance

## Project Status

Initial Spring Boot project configured. Application development
and DevSecOps integration are in progress.
EOF