// SPDX-License-Identifier: Apache-2.0

package webrules

import (
	"cmp"
	"slices"
	"strings"
)

// ProtectedPlace is a place that asks for a password in .htaccess: a directory, or the files of <Files> / <FilesMatch> in it.
type ProtectedPlace struct {
	Path    string // URL path of the directory: "/" or "/sub/"
	Files   string // the files of the section; empty: the whole directory
	Pattern bool   // Files is an expression or a mask, not a name
}

// ProtectedPlaces lists the places with a password whatever happens to them in the translation (Options.PanelAuth leaves the
// passwords out): the panel compares the list with the site's nginx before the password of the whole site is removed.
func ProtectedPlaces(dirs []*Dir) []ProtectedPlace {
	var res []ProtectedPlace
	for _, d := range dirs {
		if d.Auth.Valid > 0 {
			res = append(res, ProtectedPlace{Path: d.Path})
		}
		for _, a := range d.IfAuths {
			if a.Valid > a.Off {
				res = append(res, ProtectedPlace{Path: d.Path, Files: a.Files, Pattern: a.Files != "" && (a.Regex || strings.ContainsAny(a.Files, "*?["))})
			}
		}
	}
	slices.SortFunc(res, func(x, y ProtectedPlace) int {
		return cmp.Or(cmp.Compare(x.Path, y.Path), cmp.Compare(x.Files, y.Files))
	})
	return slices.Compact(res)
}
