FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /dma .

FROM scratch
COPY --from=build /dma /dma
ENTRYPOINT ["/dma"]
