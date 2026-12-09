# OpenVPN benchmark image (server and client use the same image).
# alpine:edge ships OpenVPN 2.7.x linked against OpenSSL 3.5, which provides the
# ML-KEM key-exchange groups and ML-DSA certificates used in the post-quantum modes.
FROM alpine:edge

RUN apk add --no-cache openvpn openssl tcpdump python3 iproute2 iputils procps

COPY container_scripts/ /bench/
RUN chmod +x /bench/*.sh

# The container just stays up; the OpenVPN server/client are started per mode by
# the host orchestrator (run_benchmark.py) through `docker exec`.
CMD ["sleep", "infinity"]
