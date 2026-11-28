package dbscan

import (
	"strings"
	"testing"

	"github.com/encodia/wpatrol/internal/findings"
)

func TestScan(t *testing.T) {
	obf := "var " + strings.Repeat("_0x1a2b3c=_0x4d5e6f+_0x7a8b9c;", 5)
	cases := []struct {
		name, value string
		want        findings.Severity // -1: nothing found
	}{
		{"eval of atob", `<script>eval(atob("ZG9jdW1lbnQud3JpdGU="));</script>`, findings.High},
		{"document.write unescape", `<script>document.write(unescape('%3Cscript%20src'));</script>`, findings.High},
		{"packer", `eval(function(p,a,c,k,e,d){e=function(c){return c}})`, findings.High},
		{"char codes", `String.fromCharCode(104,116,116,112,115,58,47,47,101,118,105,108,46,101,120,97,109,112,108,101,46,99,111,109)`, findings.High},
		{"script from an IP", `<script type="text/javascript" src="//203.0.113.56/js/x.js"></script>`, findings.High},
		{"conditional redirect", `<script>if(document.referrer.indexOf("google")>-1){window.location.href="https://spam.example"}</script>`, findings.Medium},
		{"obfuscator", obf, findings.High},
		{"hidden iframe", `<iframe src="https://evil.example/x" width="0" height="0" style="display:none"></iframe>`, findings.Medium},
		{"PHP backdoor in an option", `<?php @eval(base64_decode('ZWNobyAxOw=='));`, findings.Critical},

		// Legitimate content seen on real sites.
		{"Google Analytics", `<script async src="https://www.googletagmanager.com/gtag/js?id=G-XXXX"></script><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config','G-XXXX');</script>`, -1},
		{"GTM noscript", `<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=GTM-XXXX" height="0" width="0" style="display:none;visibility:hidden"></iframe></noscript>`, -1},
		{"Facebook pixel", `<script>!function(f,b,e,v,n,t,s){if(f.fbq)return;n=f.fbq=function(){n.callMethod?n.callMethod.apply(n,arguments):n.queue.push(arguments)};t=b.createElement(e);t.async=!0;t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}(window,document,'script','https://connect.facebook.net/en_US/fbevents.js');fbq('init','123');</script>`, -1},
		{"YouTube embed", `<iframe width="560" height="315" src="https://www.youtube.com/embed/xyz" allowfullscreen></iframe>`, -1},
		{"language redirect without condition on the visitor", `<script>window.location.href = "/it/";</script>`, -1},
		{"text about eval", `<p>Never use eval() with untrusted input; atob() decodes base64.</p>`, -1},
		{"short fromCharCode", `String.fromCharCode(65,66)`, -1},
	}
	for _, c := range cases {
		inj, ok := Scan(c.value, phpSigStub)
		switch {
		case c.want < 0 && ok:
			t.Errorf("%s: false positive %q (%s)", c.name, inj.What, inj.Excerpt)
		case c.want >= 0 && !ok:
			t.Errorf("%s: not found", c.name)
		case ok && inj.Severity != c.want:
			t.Errorf("%s: %s, want %s (%s)", c.name, inj.Severity, c.want, inj.What)
		}
	}
}

// phpSigStub stands for the content-malware signatures.
func phpSigStub(b []byte) string {
	if strings.Contains(strings.ToLower(string(b)), "eval(base64_decode") {
		return "code decoded and executed with eval/assert"
	}
	return ""
}

func TestExcerpt(t *testing.T) {
	s := strings.Repeat("à", 50) + "eval(atob('x'))" + strings.Repeat("é", 50)
	e := excerpt(s, strings.Index(s, "eval"))
	if !strings.Contains(e, "eval(atob") || !strings.HasPrefix(e, "…") || !strings.HasSuffix(e, "…") {
		t.Errorf("excerpt: %q", e)
	}
}
