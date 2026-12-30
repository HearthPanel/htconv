package webrules

import (
	"slices"
	"strings"
	"testing"
)

func deniedIn(t *testing.T, files ...[2]string) map[string][]string {
	t.Helper()
	var dirs []*Dir
	for _, f := range files {
		ds, err := ParseApache(f[1])
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, LoadApache(f[0], f[0]+"/.htaccess", ds))
	}
	res := map[string][]string{}
	for _, p := range DeniedPlaces(dirs) {
		key := p.Path + " " + p.Files
		if p.Pattern {
			key += " *"
		}
		res[key] = p.Check
	}
	return res
}

func TestDeniedPlaces(t *testing.T) {
	got := deniedIn(t,
		[2]string{"/new", "Require all denied"},
		[2]string{"/new/a", "Require all granted"},
		[2]string{"/new/a/deep", "Require all denied"},
		[2]string{"/old", "Order deny,allow\nDeny from all"},
		[2]string{"/old/a", "Require all granted"}, // another module: does not lift Deny
		[2]string{"/assets", "Order allow,deny\nDeny from all\n<FilesMatch \"\\.(css|js)$\">\nAllow from all\n</FilesMatch>"},
		[2]string{"/office", "Require ip 203.0.113.0/24"},
		[2]string{"/bans", "Order allow,deny\nAllow from all\nDeny from 203.0.113.7"},
		[2]string{"/login", "AuthType Basic\nAuthName X\nAuthUserFile /p\nRequire valid-user"},
		[2]string{"/uploads", "php_flag engine off"},
		[2]string{"/", "Options -Indexes\n<Files xmlrpc.php>\nRequire all denied\n</Files>\n<FilesMatch \"\\.(sql|log)$\">\nRequire all denied\n</FilesMatch>\n" +
			"<Files \".ht*\">\nRequire all denied\n</Files>\n<If \"%{HTTP_USER_AGENT} == 'x'\">\nRequire all denied\n</If>"},
	)
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"/ .ht* *", `/ \.(sql|log)$ *`, "/ xmlrpc.php", "/assets/ ", "/new/ ", "/new/a/deep/ ", "/office/ ", "/old/ "}
	if !slices.Equal(keys, want) {
		t.Fatalf("got %q\nwant %q", keys, want)
	}
	for place, check := range map[string][]string{
		"/ xmlrpc.php":     {"/xmlrpc.php"},
		"/ .ht* *":         {"/.htx"},
		`/ \.(sql|log)$ *`: {"/x.sql", "/x.log"},
		"/new/ ":           {"/new/", "/new/index.php", "/new/x.html", "/new/x.jpg", "/new/x.css", "/new/x.js", "/new/x.zip"},
		"/old/ ":           {"/old/", "/old/a/x.php", "/old/index.php", "/old/x.html", "/old/x.jpg", "/old/x.css", "/old/x.js", "/old/x.zip"},
		"/assets/ ":        {"/assets/", "/assets/a/x.php", "/assets/index.php", "/assets/x.html", "/assets/x.jpg", "/assets/x.zip"},
	} {
		if !slices.Equal(got[place], check) {
			t.Errorf("%s: got %q, want %q", place, got[place], check)
		}
	}
}

func TestDeniedPlacesWithLaterGrant(t *testing.T) {
	// Matomo: everything is closed, then static files are open; and a section that is lifted as a whole is no denial.
	got := deniedIn(t,
		[2]string{"/m", "<Files \"*\">\nRequire all denied\n</Files>\n<Files ~ \"\\.(html|css|js|jpg)$\">\nRequire all granted\n</Files>"},
		[2]string{"/n", "<Files x.txt>\nRequire all denied\n</Files>\n<Files \"*.txt\">\nRequire all granted\n</Files>"},
	)
	if len(got) != 1 || !slices.Equal(got["/m/ * *"], []string{"/m/xx", "/m/index.php", "/m/x.zip"}) {
		t.Errorf("got %q", got)
	}
}

func TestFileExamples(t *testing.T) {
	drupal := `\.(engine|inc|install|module|sh|.*sql|theme|twig|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Root)$`
	for _, c := range []struct {
		files string
		re    bool
		want  []string // are among the names
		none  bool
	}{
		{files: drupal, re: true, none: true},
		{files: strings.Replace(drupal, "(?!well-known)", "", 1), re: true, want: []string{"x.engine", "x.yml", ".x", "Entriesx", "Root"}},
		{files: `^\.(?i:env|git)`, re: true, want: []string{".env", ".git"}},
		{files: `(?i)^config\.PHP$`, re: true, want: []string{"config.php"}},
		{files: "readme.*", want: []string{"readme.x"}},
		{files: "*", want: []string{"index.php", "x.html"}},
		{files: `^(((a{1000}){1000}))$`, re: true, none: true},
	} {
		got := fileExamples(c.files, c.re)
		if c.none != (len(got) == 0) || len(got) > maxExamples+len(kindNames) {
			t.Errorf("%s: %q", c.files, got)
		}
		for _, w := range c.want {
			if !slices.Contains(got, w) {
				t.Errorf("%s: no %q in %q", c.files, w, got)
			}
		}
		for _, n := range got {
			if !fileMatches(c.files, c.re, n) {
				t.Errorf("%s does not match %q", c.files, n)
			}
		}
	}
}
