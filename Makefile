BIN := spurt

.PHONY: all build run clean fmt vet

all: build
build:
	go build -trimpath -ldflags "-s -w" -o $(BIN) .
run: build
	./$(BIN)
fmt:
	gofmt -w .
vet:
	go vet ./...
clean:
	rm -f $(BIN)
