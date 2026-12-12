.PHONY: build test fmt-check
build:
	CGO_ENABLED=0 go build -trimpath -o kalkan ./cmd/kalkan
fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
test: fmt-check
	go vet ./...
	go test ./...
