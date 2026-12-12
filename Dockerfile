# RootTrail - a DNS hierarchy and a validating recursive resolver in one image.
#
#   docker build -t roottrail .
#   docker run --rm -it -p 1053:1053/udp -p 1053:1053/tcp \
#       -p 8053:8053 -p 8853:8853 -p 8443:8443 roottrail
#
# Then, from the host:
#   dig @127.0.0.1 -p 1053 www.bnmit.in
#   open http://127.0.0.1:8053/
#
# Build and run stages are separate so the image carries a JRE and class
# files, not a JDK and sources - except that keytool, which generates the
# TLS certificate for DoT and DoH, lives in the JDK. The runtime image
# therefore uses the JDK too; keeping DoT working is worth the extra size.

# ---------- build ----------
FROM eclipse-temurin:17-jdk AS build
WORKDIR /src
COPY src ./src
RUN mkdir -p out && javac -d out src/roottrail/*.java && \
    cp src/dashboard.html out/

# ---------- run ----------
FROM eclipse-temurin:17-jdk
LABEL org.opencontainers.image.title="RootTrail" \
      org.opencontainers.image.description="Recursive DNS resolver with DNSSEC validation, DoT/DoH and a live dashboard, written on raw Java sockets" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY --from=build /src/out ./out
COPY zones ./zones
COPY model ./model
COPY blocklist.txt ./blocklist.txt
COPY src/dashboard.html ./src/dashboard.html
COPY docker/start.sh ./start.sh
RUN chmod +x ./start.sh

# 1053 resolver (udp+tcp) · 8053 dashboard · 8853 DoT · 8443 DoH
EXPOSE 1053/udp 1053/tcp 8053/tcp 8853/tcp 8443/tcp

HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 \
  CMD java -cp out roottrail.Dig www.bnmit.in A +short | grep -q 10.10.1.10

ENTRYPOINT ["./start.sh"]
