# Minimal scratch image for the static safereq_echo binary.
FROM scratch
COPY build/safereq_echo /safereq_echo
EXPOSE 8080 8081
ENTRYPOINT ["/safereq_echo", "--listen", "0.0.0.0:8080", "--control", "0.0.0.0:8081"]
