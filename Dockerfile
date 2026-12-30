FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /spurt .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /spurt /usr/local/bin/spurt
ENTRYPOINT ["spurt"]
