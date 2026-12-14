// SPDX-License-Identifier: Apache-2.0

// Command htconv — .htaccess ⇄ nginx rules converter (the webrules package) for the command line.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/HearthPanel/htconv/webrules/convcli"
)

var version = "dev" // set at build time: -ldflags "-X main.version=…"

// getenv is os.Getenv; tests replace it so the language does not depend on the machine locale. Messages follow
// LC_ALL / LC_MESSAGES / LANG (a ru locale gives Russian, none gives English); --lang ru|en overrides.
var getenv = os.Getenv

const usage = `htconv %s — .htaccess ⇄ nginx rules converter

Usage:
  htconv convert --from apache --to nginx [flags] PATH|-
  htconv convert --from nginx --to apache [flags] PATH|-
  htconv version

PATH for --from apache is an .htaccess file or a site directory (all .htaccess files inside are read and
converted into one block of nginx server-level directives). Notes about what could not be converted
exactly go to standard error. Messages are in English, or in Russian with a ru locale or --lang ru
(converter notes are in Russian for now). Run "htconv convert -h" for the flags.
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, usage, version)
		return 2
	}
	switch args[0] {
	case "convert":
		return convcli.Run(convcli.LangFromEnv(convcli.EN, getenv), "convert", args[1:], stdin, stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "htconv %s\n", version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprintf(stdout, usage, version)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n"+usage, args[0], version)
	return 2
}
