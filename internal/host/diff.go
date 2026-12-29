package host

import (
	"fmt"
	"strings"
)

// ref écrit une référence facultative, « - » si elle est vide.
func ref(id *int64) string {
	if id == nil {
		return "-"
	}
	return fmt.Sprint(*id)
}

// Diff décrit ce qui change de old à new, pour le journal : « champ: avant →
// après », les champs portant leur nom JSON. L'identifiant et la version ne sont
// pas des changements.
func Diff(old, new Host) string {
	var out []string
	add := func(field string, before, after any) {
		a, b := fmt.Sprint(before), fmt.Sprint(after)
		if a != b {
			out = append(out, fmt.Sprintf("%s: %s → %s", field, a, b))
		}
	}
	add("domains", strings.Join(old.Domains, ", "), strings.Join(new.Domains, ", "))
	add("kind", old.Kind, new.Kind)
	add("redirectUrl", old.RedirectURL, new.RedirectURL)
	add("redirectCode", old.RedirectCode, new.RedirectCode)
	add("keepPath", old.KeepPath, new.KeepPath)
	add("scheme", old.Scheme, new.Scheme)
	add("targetHost", old.TargetHost, new.TargetHost)
	add("targetPort", old.TargetPort, new.TargetPort)
	add("tls", old.TLS, new.TLS)
	add("forceHttps", old.ForceHTTPS, new.ForceHTTPS)
	add("hsts", old.HSTS, new.HSTS)
	add("http3", old.HTTP3, new.HTTP3)
	add("skipTargetVerify", old.SkipTargetVerify, new.SkipTargetVerify)
	add("enabled", old.Enabled, new.Enabled)
	add("dnsAccountId", ref(old.DNSAccountID), ref(new.DNSAccountID))
	add("certificateId", ref(old.CertificateID), ref(new.CertificateID))
	add("connectorId", ref(old.ConnectorID), ref(new.ConnectorID))
	add("waf", old.WAF, new.WAF)
	add("wafBodyMib", old.WAFBodyMiB, new.WAFBodyMiB)
	add("wafFileMib", old.WAFFileMiB, new.WAFFileMiB)
	add("wafMethods", old.WAFMethods, new.WAFMethods)
	add("wafBinary", old.WAFBinary, new.WAFBinary)
	add("wafExclusions", old.WAFExclusions, new.WAFExclusions)
	add("wafPaths", old.WAFPaths, new.WAFPaths)
	add("crowdsec", old.CrowdSec, new.CrowdSec)
	add("crowdsecPaths", old.CrowdSecPaths, new.CrowdSecPaths)
	add("access", old.Access, new.Access)
	add("accessGroups", old.AccessGroups, new.AccessGroups)
	add("accessMembers", old.AccessMembers, new.AccessMembers)
	add("accessPasskey", old.AccessPasskey, new.AccessPasskey)
	add("accessPaths", old.AccessPaths, new.AccessPaths)
	add("log", old.Log, new.Log)
	add("pageTitle", old.Title, new.Title)
	add("pageMessage", old.Message, new.Message)
	if old.HTML != new.HTML { // trop long pour le journal : sa taille suffit
		out = append(out, fmt.Sprintf("pageHtml: %d o → %d o", len(old.HTML), len(new.HTML)))
	}
	return strings.Join(out, "; ")
}
