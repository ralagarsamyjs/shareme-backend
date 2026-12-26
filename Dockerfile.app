FROM python:3.12.8

# Injected by BuildKit: "amd64" or "arm64"
ARG TARGETARCH

# Install system dependencies:
#   - gdb/binutils: core/minidump analysis (also provides a container-native addr2line)
RUN apt-get update && apt-get install -y --no-install-recommends \
    gdb binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN python -m venv /app/.venv && \
    /app/.venv/bin/python -m ensurepip --upgrade && \
    /app/.venv/bin/pip install --no-cache-dir --upgrade pip setuptools wheel && \
    for i in 1 2 3 4 5; do \
        /app/.venv/bin/pip install --retries 10 --timeout 300 -r requirements.txt && break || \
        echo "Attempt $i failed, retrying in 10s..." && sleep 10; \
    done && \
    touch /app/.venv/.requirements-installed

COPY app ./app
COPY tools ./tools
COPY tests ./tests

# Ensure tools/breakpad-native/{arch}/bin/addr2line is the container-native binary.
# Copying from the system binutils guarantees the binary is linked against libraries
# that exist in this image.  This always overwrites so a manually copied binary from
# another machine (which may have a different libbfd) can never end up in the image.
RUN case "$TARGETARCH" in \
        amd64) ARCH_DIR="x86_64"  ;; \
        arm64) ARCH_DIR="aarch64" ;; \
        *)     ARCH_DIR="$TARGETARCH" ;; \
    esac && \
    mkdir -p "/app/tools/breakpad-native/${ARCH_DIR}/bin" && \
    cp /usr/bin/addr2line "/app/tools/breakpad-native/${ARCH_DIR}/bin/addr2line" && \
    chmod +x "/app/tools/breakpad-native/${ARCH_DIR}/bin/addr2line"
COPY run_app.sh setup.sh ./
COPY version.txt ./
RUN chmod +x run_app.sh setup.sh

ENV VIRTUAL_ENV=/app/.venv
ENV PATH="/app/.venv/bin:$PATH"
ENV SKIP_REQUIREMENTS_INSTALL=1
ENV SKIP_SYSTEM_PROVISIONING=1


EXPOSE 8000
CMD ["bash", "./run_app.sh"]
