# Chaincode as a service image for test-network deployCCAAS.
# Built from build/cc (scripts/fabric.sh), which carries the vendored deps.
FROM golang:1.26-alpine AS build
ENV GOTOOLCHAIN=auto CGO_ENABLED=0
WORKDIR /src
COPY . .
RUN go build -mod=vendor -o /zkeudr .

FROM alpine:3
COPY --from=build /zkeudr /zkeudr
ARG CC_SERVER_PORT=9999
EXPOSE ${CC_SERVER_PORT}
CMD ["/zkeudr"]
