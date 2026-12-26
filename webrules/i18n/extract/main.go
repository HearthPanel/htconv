// SPDX-License-Identifier: Apache-2.0

// Command extract writes the translation catalog of the core strings, keeping the marks of the current one:
//
//	go run ./extract <source directory>… <messages.json>
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/HearthPanel/htconv/webrules/i18n/catalog"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: extract <source dir>… <messages.json>")
		os.Exit(2)
	}
	n := len(os.Args) - 1
	var prev []catalog.Message
	if raw, err := os.ReadFile(os.Args[n]); err == nil {
		if err := json.Unmarshal(raw, &prev); err != nil {
			fmt.Fprintln(os.Stderr, os.Args[n]+":", err)
			os.Exit(1)
		}
	}
	msgs, err := catalog.Extract(prev, os.Args[1:n]...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(os.Args[n], catalog.JSON(msgs), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
