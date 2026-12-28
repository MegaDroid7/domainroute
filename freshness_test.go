package main

import (
	"testing"
	"time"
)

func TestFreshness(t *testing.T) {
	const api = "/runetfreedom/russia-blocked-geosite/releases/download/202612281700/russia-blocked-geosite.dat"
	if got := releaseTag(api); got != "202612281700" {
		t.Fatalf("tag %q", got)
	}
	if got := releaseTag("/itdoginfo/allow-domains/main/Russia/inside-raw.lst"); got != "" {
		t.Fatalf("unexpected tag %q", got)
	}
	if _, ok := tagTime("v1.2.3"); ok {
		t.Fatal("version tag parsed as timestamp")
	}
	now := time.Now()
	old := now.Add(-72 * time.Hour).Format("200601021504")
	if freshness(old, now) == "" {
		t.Fatal("stale release tag not flagged")
	}
	if s := freshness(now.Format("200601021504"), now); s != "" {
		t.Fatalf("fresh release flagged: %s", s)
	}
	if freshness("", now.Add(-8*24*time.Hour)) == "" {
		t.Fatal("unchanged content not flagged")
	}
	if s := freshness("", now.Add(-time.Hour)); s != "" {
		t.Fatalf("recent content flagged: %s", s)
	}
	if s := freshness("", time.Time{}); s != "" {
		t.Fatalf("empty state flagged: %s", s)
	}
}
