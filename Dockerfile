# pqctsa のコンテナイメージ。手順は docs/docker.md。
# 試験用・実証用。鍵と証明書はイメージに入れず、実行時にマウントする。
#
#   docker build -t pqctsa .
#
# ビルド：公式の Rust イメージ（Debian 13）。SLH-DSA も使えるようにする
FROM rust:1.100.1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY pqhsm ./pqhsm
COPY mldsa-lc ./mldsa-lc
COPY src ./src
RUN cargo build --release --locked --features slh-dsa --bin pqctsa \
 && mkdir -p /out/var/lib/pqctsa

# 実行：distroless（シェルもパッケージ管理もない最小のイメージ）。root ではない利用者（65532）で動かす
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/pqctsa /usr/local/bin/pqctsa
# 採番の状態を置く場所（書き込めるのはここだけ）。ボリュームにして、コンテナを作り直しても残す
COPY --from=build --chown=65532:65532 /out/var/lib/pqctsa /var/lib/pqctsa
VOLUME ["/var/lib/pqctsa"]
EXPOSE 3180
ENTRYPOINT ["/usr/local/bin/pqctsa"]
CMD ["serve", "-config", "/etc/pqctsa/tsa.toml", "-listen", "0.0.0.0:3180"]
