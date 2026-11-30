BINARY := autorecon

.PHONY: build install fmt vet test clean

build:
	go build -o $(BINARY) .

install:
	go install .

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test ./...

clean:
	rm -f $(BINARY)
