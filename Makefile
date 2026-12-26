.PHONY: web test build build-all clean

web:
	cd frontend && npm run build

test:
	go test -v ./...

build: web
	CGO_ENABLED=0 go build -ldflags="-s -w" -o bin/daepulse ./cmd/daepulse

build-all: web
	mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o bin/daepulse-linux-amd64 ./cmd/daepulse
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o bin/daepulse-linux-arm64 ./cmd/daepulse

clean:
	rm -rf bin/ internal/web/dist/*
	touch internal/web/dist/.gitkeep
