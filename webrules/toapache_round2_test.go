package webrules

import (
	"strings"
	"testing"
)

// nginxTwice — nginx → .htaccess → nginx → .htaccess: the second .htaccess comes from ToNginx's own output
func nginxTwice(t *testing.T, src string) (a1, a2 Result) {
	t.Helper()
	a1 = toA(t, src, ApacheOptions{File: "site.conf"})
	ds, err := ParseApache(a1.Text)
	if err != nil {
		t.Fatal(err)
	}
	n := ToNginx([]*Dir{LoadApache("/", ".htaccess", ds)}, Options{})
	return a1, toA(t, n.Text, ApacheOptions{File: "round.conf"})
}

// A password lifted by location comes back from $hp_auth with the subrequest block: DirectoryIndex looks up a
// missing /files/index.php, and the root password must not turn the directory listing into a 401
func TestRound2AuthSubrequest(t *testing.T) {
	_, a2 := nginxTwice(t, "auth_basic \"site\";\nauth_basic_user_file /etc/pw;\n"+
		"location /files/ { autoindex on; auth_basic off; }\nlocation ~ \\.php$ { return 403; }\n")
	has(t, a2, `<If "`+subreqIfExpr+`">`)
}

// expires by location comes back from "if ($hp_e_HP_LOC …) { set $hp_exp …; }" as Header Cache-Control by the label
func TestRound2LocationExpires(t *testing.T) {
	_, a2 := nginxTwice(t, "location ~* \\.txt$ { expires 1d; add_header X-T 1; }\n")
	has(t, a2, `Header always set Cache-Control max-age=86400 "expr=((%{ENV:HP_LOC} == 'loc1' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc1')) && %{REQUEST_STATUS} =~ /^(20[0146]|30[1-478])$/"`,
		`Header unset Expires "expr=(%{ENV:HP_LOC} == 'loc1' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc1')"`)
	for _, n := range a2.Notes {
		if strings.Contains(n.Text, "cache expiry") {
			t.Errorf("note: %s", n.Text)
		}
	}
}

// The label of the request before an internal redirect counts only when this pass set none: the error page has a
// location of its own, so the header of the location that gave the 404 is not sent with it
func TestRound2LabelAfterErrorPage(t *testing.T) {
	_, a2 := nginxTwice(t, "location /api/ { add_header Cache-Control no-store always; }\nerror_page 404 /404.html;\n"+
		"location = /404.html { add_header X-Err nf always; }\n")
	has(t, a2, `Header always add Cache-Control no-store "expr=(%{ENV:HP_LOC} == 'loc1' || -z %{ENV:HP_LOC} && %{ENV:REDIRECT_HP_LOC} == 'loc1')"`)
	if strings.Contains(a2.Text, "|| %{ENV:REDIRECT_HP_LOC}") {
		t.Errorf("tag before the redirect without its own check:\n%s", a2.Text)
	}
}
