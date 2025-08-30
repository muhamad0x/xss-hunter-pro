package crawler

import (
	"context"
	"net/url"
	"strings" 
	"sync"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/muhamad0x/xss-hunter-pro/pkg/types"
)

// SmartCrawler handles JS-enabled crawling.
type SmartCrawler struct {
	maxDepth    int
	visited     map[string]bool
	visitedLock sync.RWMutex
	jsEnabled   bool
}

// NewSmartCrawler creates a new crawler instance.
func NewSmartCrawler(maxDepth int, jsEnabled bool) *SmartCrawler {
	return &SmartCrawler{
		maxDepth:  maxDepth,
		visited:   make(map[string]bool),
		jsEnabled: jsEnabled,
	}
}

// Crawl starts the crawling process from a given URL.
func (sc *SmartCrawler) Crawl(startURL string) []types.CrawlResult {
	if sc.jsEnabled {
		return sc.crawlWithJS(startURL, 0)
	}
	// A static crawl (without JS) would be implemented here as an alternative.
	return []types.CrawlResult{}
}

func (sc *SmartCrawler) crawlWithJS(targetURL string, depth int) []types.CrawlResult {
	if depth > sc.maxDepth {
		return nil
	}

	sc.visitedLock.Lock()
	if sc.visited[targetURL] {
		sc.visitedLock.Unlock()
		return nil
	}
	sc.visited[targetURL] = true
	sc.visitedLock.Unlock()

	var results []types.CrawlResult
	ctx, cancel := chromedp.NewContext(context.Background())
	defer cancel()

	ctx, cancel = context.WithTimeout(ctx, 20*time.Second) // Increased timeout
	defer cancel()

	var links []string
	err := chromedp.Run(ctx,
		chromedp.Navigate(targetURL),
		chromedp.WaitVisible("body", chromedp.ByQuery),
		chromedp.Evaluate(`Array.from(document.querySelectorAll('a[href]')).map(a => a.href)`, &links),
	)

	if err == nil {
		result := types.CrawlResult{
			URL:   targetURL,
			Links: links,
		}
		results = append(results, result)

		for _, link := range links {
			if isSameDomain(targetURL, link) {
				subResults := sc.crawlWithJS(link, depth+1)
				results = append(results, subResults...)
			}
		}
	}

	return results
}

func isSameDomain(base, newLink string) bool {
	baseParsed, err := url.Parse(base)
	if err != nil {
		return false
	}
	newParsed, err := url.Parse(newLink)
	if err != nil {
		return false
	}

	// Handle cases like "example.com" and "www.example.com" as the same domain
	baseHost := strings.TrimPrefix(baseParsed.Hostname(), "www.")
	newHost := strings.TrimPrefix(newParsed.Hostname(), "www.")

	return baseHost == newHost
}

