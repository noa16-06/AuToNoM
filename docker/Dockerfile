FROM golang:1.26-bookworm AS tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.16.0 \
 && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0 \
 && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
 && go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0 \
 && go install github.com/ffuf/ffuf/v2@v2.3.0
RUN git clone --depth 1 --branch v10.5.4 \
      https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
 && rm -rf /opt/nuclei-templates/.git

FROM golang:1.26-bookworm AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /autonome ./cmd/autonome

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates nmap \
 && rm -rf /var/lib/apt/lists/*
COPY --from=tools /go/bin/ /usr/local/bin/
COPY --from=tools /opt/nuclei-templates /opt/nuclei-templates
COPY --from=build /autonome /usr/local/bin/autonome
ENV HOME=/tmp \
    AUTONOME_ENGAGEMENTS=/work/engagements \
    AUTONOME_NUCLEI_TEMPLATES=/opt/nuclei-templates
USER 1000:1000
ENTRYPOINT ["autonome", "mcp"]
