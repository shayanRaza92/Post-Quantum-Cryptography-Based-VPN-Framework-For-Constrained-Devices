# strongSwan 6.x benchmark image (gateway and client use the same image).
# alpine:edge ships strongSwan 6.1.x linked against OpenSSL 3.5, which is what
# provides ML-KEM (FIPS 203) key exchange through the openssl plugin.
FROM alpine:edge

RUN apk add --no-cache strongswan openssl tcpdump python3 iproute2 iputils procps

# Benchmark helper scripts are copied in; swanctl configs and certs are
# generated at run time into /etc/swanctl by gen_certs.sh / the orchestrator.
COPY container_scripts/ /bench/
RUN chmod +x /bench/*.sh

# charon is started by start_charon.sh so we can wait until the VICI socket is up.
CMD ["/bench/start_charon.sh"]
