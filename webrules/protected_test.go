package webrules

import (
	"slices"
	"testing"
)

func TestProtectedPlaces(t *testing.T) {
	const auth = "AuthType Basic\nAuthName X\nAuthUserFile /p\n"
	var dirs []*Dir
	for _, f := range [][2]string{
		{"/sub", auth + "Require valid-user"},
		{"/sub/open", "Require all granted"},
		{"/plain", "Options -Indexes"},
		{"/", "<Files wp-login.php>\n" + auth + "Require valid-user\n</Files>\n<FilesMatch \"\\.sql$\">\n" + auth + "Require user anna\n</FilesMatch>"},
	} {
		ds, err := ParseApache(f[1])
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, LoadApache(f[0], f[0]+"/.htaccess", ds))
	}
	want := []ProtectedPlace{{"/", `\.sql$`, true}, {"/", "wp-login.php", false}, {"/sub/", "", false}}
	if got := ProtectedPlaces(dirs); !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}
