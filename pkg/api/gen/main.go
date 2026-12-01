//go:generate go run -tags swarfcodegen .

package main

import (
	"os"

	jsg "github.com/alanshaw/dag-json-gen"
	"github.com/fil-forge/swarf/pkg/api"
	cbg "github.com/whyrusleeping/cbor-gen"
)

const buildTag = "//go:build !swarfcodegen\n\n"

func tag(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, append([]byte(buildTag), data...), 0644); err != nil {
		panic(err)
	}
}

func main() {
	const (
		jsonFile = "../json_gen.go"
		cborFile = "../cbor_gen.go"
	)
	if err := jsg.WriteMapEncodersToFile(jsonFile, "api", api.Revocation{}, api.FirehoseRevocation{}); err != nil {
		panic(err)
	}
	if err := cbg.WriteMapEncodersToFile(cborFile, "api", api.Revocation{}); err != nil {
		panic(err)
	}
	tag(jsonFile)
	tag(cborFile)
}
