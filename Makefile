.PHONY: build run test vet fmt docker-build clean

build:
	go build -o bin/jarvis-server ./cmd/server

run: build
	./bin/jarvis-server

test:
	go test ./... -v

vet:
	go vet ./...

fmt:
	gofmt -w .

docker-build:
	docker build -t jarvis-security:latest .

clean:
	rm -rf bin/
