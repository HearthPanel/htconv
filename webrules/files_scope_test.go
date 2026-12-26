// SPDX-License-Identifier: Apache-2.0

package webrules

import "testing"

// A directive inside <Files>/<FilesMatch> that does not keep the file scope is not converted (with a note), as
// inside <If>: RewriteEngine Off for images used to turn off every rewrite rule of the directory (inner pages
// answered 404), and ErrorDocument, Options +Indexes, AddDefaultCharset, FileETag None acted on all addresses.
func TestFilesScopeOnly(t *testing.T) {
	r := conv(t, Options{}, "/", `RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^ index.php [L]
<FilesMatch "\.(png|jpe?g)$">
    RewriteEngine Off
    ErrorDocument 404 /img404.png
    Options +Indexes
    AddDefaultCharset windows-1251
    FileETag None
    DirectoryIndex pic.png
    Header set Cache-Control "max-age=60"
</FilesMatch>
`)
	has(t, r, "index.php", `max-age=60`)
	hasNot(t, r, "autoindex", "img404", "windows-1251", "etag off", "pic.png")
	for _, n := range []string{"RewriteEngine", "ErrorDocument", "Options", "AddDefaultCharset", "FileETag", "DirectoryIndex"} {
		hasNote(t, r, n+" inside <Files> is not converted")
	}
	if noteWith(r, "Header inside <Files>") != 0 {
		t.Error("Header keeps the file scope and must be converted")
	}
}
