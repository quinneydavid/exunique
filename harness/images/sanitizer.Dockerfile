# Minimal scratch image for the static safereq_sanitizer binary.
FROM scratch
COPY build/safereq_sanitizer /safereq_sanitizer
EXPOSE 8080
ENTRYPOINT ["/safereq_sanitizer"]
CMD ["--listen", "0.0.0.0:8080", "--upstream", "echo:8080"]
