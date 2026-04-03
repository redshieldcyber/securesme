# Stage 1: Build dependencies
FROM python:3.11-slim-bookworm AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Final Runtime
FROM python:3.11-slim-bookworm
WORKDIR /app

# Pin tool versions — bump ARGs intentionally when upgrading
ARG NUCLEI_VERSION=3.3.2
ARG SUBFINDER_VERSION=2.6.6
ARG HTTPX_VERSION=1.6.10

# Install runtime tools
RUN apt-get update && apt-get install -y golang

RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
 && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@latest

ENV PATH="/root/go/bin:${PATH}"

# Copy python packages and code
COPY --from=builder /install /usr/local
COPY . .

# Security: Run as non-root
RUN useradd -m securesme

# Create the data directory and set permissions
RUN mkdir -p /app/data && chown -R securesme:securesme /app

USER securesme

EXPOSE 5000

# Default command (docker-compose overrides this per service)
CMD ["sh", "-c", "python init_db.py && gunicorn --bind 0.0.0.0:5000 --workers 2 --timeout 120 app:app"]