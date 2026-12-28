# ---- Estágio de build ----
FROM rust:1.97.1 AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
RUN cargo build --release

# ---- Estágio de execução ----
FROM debian:bookworm-slim
WORKDIR /app

# CA certs + OpenSSL (necessários para o reqwest falar com a API do Mercado Pago via HTTPS)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/editora-mdh-catalogo ./
COPY catalogo_mdh.json ./
COPY CAPAS_COLECAO_CCC_MDH ./CAPAS_COLECAO_CCC_MDH
COPY CAPAS_EDITORA_MDH ./CAPAS_EDITORA_MDH
COPY PDFS_COLECAO_CCC_MDH ./PDFS_COLECAO_CCC_MDH
COPY PDFS_EDITORA_MDH ./PDFS_EDITORA_MDH

ENV PORT=3000
EXPOSE 3000
CMD ["./editora-mdh-catalogo"]
