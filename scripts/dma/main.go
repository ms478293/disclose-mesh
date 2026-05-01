// DISCLOSE-MESH Agent (DMA) — small Go binary companies install for utility:
//   - cert expiry monitoring
//   - DMARC parsing
//   - SBOM scan against OSV
//   - DISCLOSE-MESH feed subscription (the disclosure-receiver leg)
//
// Bootstrap path: ship via Homebrew + GitHub Releases + a Helm chart for
// k8s deployments. SMB long-tail subscribes by installing for the utility,
// gets disclosure-receiver for free.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type FeedEntry struct {
	DomainHash string `json:"domain_hash"`
	Manifest   string `json:"manifest"`
	TokenURL   string `json:"token_url"`
}
type Feed struct {
	Schema     string      `json:"schema"`
	IssuedAt   string      `json:"issued_at"`
	ManifestID string      `json:"manifest_id"`
	SiteBase   string      `json:"site_base"`
	Count      int         `json:"count"`
	Index      []FeedEntry `json:"index"`
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(strings.ToLower(s)))
	return hex.EncodeToString(h[:])
}

func fetchFeed(url string) (*Feed, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	r, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var f Feed
	return &f, json.Unmarshal(body, &f)
}

func main() {
	feedURL := flag.String("feed", "https://disclose-mesh.example/feed.v1.json", "DISCLOSE-MESH feed URL")
	domains := flag.String("domains", "", "comma-separated apex domains to monitor")
	pollSec := flag.Int("interval", 21600, "poll interval seconds (default 6h)")
	once := flag.Bool("once", false, "run a single poll and exit")
	stateFile := flag.String("state", "/var/lib/dma/state.json", "state file path")
	flag.Parse()
	if *domains == "" {
		fmt.Fprintln(os.Stderr, "--domains required")
		os.Exit(2)
	}
	doms := strings.Split(*domains, ",")
	want := make(map[string]string)
	for _, d := range doms {
		d = strings.TrimSpace(strings.ToLower(d))
		if d != "" {
			want[sha256hex(d)] = d
		}
	}
	for {
		f, err := fetchFeed(*feedURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[err] feed: %v\n", err)
		} else {
			for _, e := range f.Index {
				if d, ok := want[e.DomainHash]; ok {
					fmt.Printf("[ADVISORY] %s -> %s\n", d, e.TokenURL)
				}
			}
		}
		_ = stateFile
		if *once {
			return
		}
		time.Sleep(time.Duration(*pollSec) * time.Second)
	}
}
