package types

import "time"

// Config holds all the configuration settings for the scanner.
// This is the single source of truth for configuration.
type Config struct {
	Threads     int
	Timeout     time.Duration
	RateLimit   int
	BrowserMode bool
	DeepMode    bool
}

// Result holds the details of a single successful XSS finding.
type Result struct {
	URL        string
	Parameter  string
	Payload    string
	Context    string
	Confidence int
	Verified   bool
	Timestamp  time.Time
}

// XSSPayload defines the structure for a single XSS vector.
type XSSPayload struct {
	Vector     string
	Context    string
	Confidence int
}

// CrawlResult holds the data collected from crawling a single page.
type CrawlResult struct {
	URL   string
	Links []string
}

