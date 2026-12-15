// SPDX-License-Identifier: Apache-2.0

// Command htconv — .htaccess ⇄ nginx rules converter (the webrules package) for the command line.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/HearthPanel/htconv/webrules/convcli"
	"github.com/HearthPanel/htconv/webrules/i18n"
)

var version = "dev" // set at build time: -ldflags "-X main.version=…"

// getenv is os.Getenv; tests replace it so the language does not depend on the machine locale. Messages, notes and
// output comments follow LC_ALL / LC_MESSAGES / LANG (a locale with a dictionary gives that language, none gives
// English); --lang overrides.
var getenv = os.Getenv

func usage(lang convcli.Lang) string {
	return fmt.Sprintf(i18n.CLI(lang, "usage"), version, strings.ReplaceAll(convcli.Langs(), ", ", "|"))
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lang := convcli.LangFromEnv(convcli.EN, getenv)
	if len(args) == 0 {
		fmt.Fprint(stderr, usage(lang))
		return 2
	}
	switch args[0] {
	case "convert":
		return convcli.Run(lang, "convert", args[1:], stdin, stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "htconv %s\n", version)
		return 0
	case "help", "-h", "--help", "--lang":
		fmt.Fprint(stdout, usage(convcli.PickLang(lang, args, stderr)))
		return 0
	}
	if strings.HasPrefix(args[0], "--lang=") {
		fmt.Fprint(stdout, usage(convcli.PickLang(lang, args, stderr)))
		return 0
	}
	lang = convcli.PickLang(lang, args, stderr)
	fmt.Fprintf(stderr, i18n.CLI(lang, "unknownCmd")+"\n\n%s", args[0], usage(lang))
	return 2
}
