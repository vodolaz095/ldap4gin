tools:
	which staticcheck # go install honnef.co/go/tools/cmd/staticcheck@latest
	which golint # go install golang.org/x/lint/golint@latest
	which govulncheck # go install golang.org/x/vuln/cmd/govulncheck@latest
	which tparse # go install github.com/mfridman/tparse@latest

golint:
	which golint
	golint

# https://go.dev/blog/govulncheck
# install it by go install golang.org/x/vuln/cmd/govulncheck@latest
vuln:
	which govulncheck
	govulncheck ./...

deps:
	# install all dependencies required for running application

	# reveal golang information
	go version
	go env

	# installing golang dependencies using golang modules
	go mod download # download modules
	go mod verify # ensure dependencies are present
	go mod tidy # ensure go.mod is sane


staticcheck:
	# go install honnef.co/go/tools/cmd/staticcheck@latest
	staticcheck ./...


start: run

run:
	cd example && go run example.go

test: check

lint:
	gofmt  -w=true -s=true -l=true ./
	golint ./...
	go vet ./...
	staticcheck ./...

check: tools lint vuln
	go test -v ./...

clean:
	go clean
