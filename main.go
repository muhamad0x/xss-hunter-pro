package main

import (
	"bufio"
	"context" // This is the standard library context package
	"encoding/json"
	"flag"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/fatih/color"
	"golang.org/x/time/rate"

	// --- Unified packages ---
	"github.com/muhamad0x/xss-hunter-pro/pkg/crawler"
	"github.com/muhamad0x/xss-hunter-pro/pkg/fuzzer"
	"github.com/muhamad0x/xss-hunter-pro/pkg/mutator"
	"github.com/muhamad0x/xss-hunter-pro/pkg/optimizer"
	"github.com/muhamad0x/xss-hunter-pro/pkg/requester"
	"github.com/muhamad0x/xss-hunter-pro/pkg/types" // The unified types package
	"github.com/muhamad0x/xss-hunter-pro/pkg/waf"
)

// XSSScanner is the main struct for the application.
type XSSScanner struct {
	config      *types.Config // Using the unified Config type
	limiter     *rate.Limiter
	results     []types.Result // Using the unified Result type
	resultMutex sync.Mutex
	wg          sync.WaitGroup
	mlOptimizer *optimizer.MLOptimizer
}

// NewXSSScanner creates a new scanner instance.
func NewXSSScanner(config *types.Config) *XSSScanner {
	return &XSSScanner{
		config:      config,
		limiter:     rate.NewLimiter(rate.Limit(config.RateLimit), 1),
		results:     []types.Result{},
		mlOptimizer: optimizer.NewMLOptimizer(),
	}
}

// Start initiates the scanning process.
func (s *XSSScanner) Start(urls []string) {
	color.Cyan(`
    ╔═══════════════════════════════════════╗
    ║     XSS Hunter Ultimate - Go Edition  ║
	║         By: muhamad0x                 ║
    ╚═══════════════════════════════════════╝
    `)

	startTime := time.Now()
	urlChan := make(chan string, len(urls))

	for i := 0; i < s.config.Threads; i++ {
		go func() {
			for url := range urlChan {
				s.enhancedScan(url)
			}
		}()
	}

	for _, url := range urls {
		s.wg.Add(1)
		urlChan <- url
	}

	s.wg.Wait()
	close(urlChan)

	color.Cyan("\n[*] Scan completed in %s", time.Since(startTime))
	color.Cyan("[*] Total XSS found: %d", len(s.results))
	s.saveResults()
}

// enhancedScan performs the detailed scanning logic for a single URL.
func (s *XSSScanner) enhancedScan(targetURL string) {
	defer s.wg.Done()

	myCrawler := crawler.NewSmartCrawler(2, s.config.BrowserMode)
	crawlResults := myCrawler.Crawl(targetURL)

	wafDetector := waf.NewWAFDetector()
	engine := requester.NewAdvancedRequestEngine()
	resp, err := engine.SendRequest("GET", targetURL, "", nil)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	wafType, confidence := wafDetector.Detect(resp, string(body))

	if wafType != "" {
		color.Yellow("[!] WAF Detected: %s (Confidence: %.2f%%)", wafType, confidence)
	}

	for _, crawlResult := range crawlResults {
		params := extractAllParameters(crawlResult)

		for _, param := range params {
			// CORRECTED: Renamed variable to avoid conflict with the 'context' package.
			payloadContext := "html"

			fuzzer := fuzzer.NewContextFuzzer(payloadContext, wafType)
			payloads := fuzzer.GenerateContextPayloads()

			rankedPayloads := s.mlOptimizer.RankPayloads(payloads, payloadContext, wafType)

			for _, payload := range rankedPayloads {
				mutator := mutator.NewPayloadMutator(payload.Vector)
				mutations := mutator.GenerateAllMutations()

				for _, mutatedPayload := range mutations {
					// This Wait call uses the standard library's context package.
					s.limiter.Wait(context.Background())
					testURL := fmt.Sprintf("%s?%s=%s", crawlResult.URL, param, url.QueryEscape(mutatedPayload))

					reqEngine := requester.NewAdvancedRequestEngine()
					scanResp, err := reqEngine.SendRequest("GET", testURL, "", nil)
					if err != nil {
						continue
					}

					if isXSSSuccessful(scanResp, mutatedPayload) {
						verified := false
						if s.config.BrowserMode {
							verified = verifyWithBrowser(crawlResult.URL, param, mutatedPayload)
						}

						s.mlOptimizer.RecordResult(payload.Vector, payloadContext, wafType, true)

						result := types.Result{
							URL:       crawlResult.URL,
							Parameter: param,
							Payload:   mutatedPayload,
							Context:   payloadContext,
							Verified:  verified,
							Timestamp: time.Now(),
						}

						s.resultMutex.Lock()
						s.results = append(s.results, result)
						s.resultMutex.Unlock()

						if verified {
							color.Red("[!!!] VERIFIED XSS: %s", testURL)
						} else {
							color.Green("[+] Potential XSS: %s", testURL)
						}
						scanResp.Body.Close()
						goto nextParam
					}
					scanResp.Body.Close()
				}
			}
		nextParam:
		}
	}
}

// saveResults writes the findings to a JSON file.
func (s *XSSScanner) saveResults() {
	filename := fmt.Sprintf("xss_results_%d.json", time.Now().Unix())
	data, err := json.MarshalIndent(s.results, "", "  ")
	if err != nil {
		color.Red("[!] Error saving results: %v", err)
		return
	}
	_ = ioutil.WriteFile(filename, data, 0644)
}

func main() {
	var (
		urlFile     = flag.String("urls", "", "File containing URLs to scan")
		threads     = flag.Int("t", 20, "Number of threads")
		rateLimit   = flag.Int("r", 10, "Requests per second")
		timeout     = flag.Int("timeout", 10, "Request timeout in seconds")
		browserMode = flag.Bool("browser", false, "Enable browser verification")
		deepMode    = flag.Bool("deep", false, "Enable deep scanning mode")
	)
	flag.Parse()

	if *urlFile == "" {
		color.Red("[!] Please provide a URL file with -urls flag")
		os.Exit(1)
	}

	file, err := os.Open(*urlFile)
	if err != nil {
		color.Red("[!] Error opening file: %v", err)
		os.Exit(1)
	}
	defer file.Close()

	var urls []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		u := strings.TrimSpace(scanner.Text())
		if u != "" {
			if !strings.HasPrefix(u, "http") {
				u = "https://" + u
			}
			urls = append(urls, u)
		}
	}

	config := &types.Config{
		Threads:     *threads,
		Timeout:     time.Duration(*timeout) * time.Second,
		RateLimit:   *rateLimit,
		BrowserMode: *browserMode,
		DeepMode:    *deepMode,
	}

	xssScanner := NewXSSScanner(config)
	xssScanner.Start(urls)
}

// --- Helper Functions ---

func verifyWithBrowser(targetURL, param, payload string) bool {
	ctx, cancel := chromedp.NewContext(context.Background())
	defer cancel()
	ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	testURL := fmt.Sprintf("%s?%s=%s", targetURL, param, url.QueryEscape(payload))
	var alertFired bool
	chromedp.ListenTarget(ctx, func(ev interface{}) {
		if _, ok := ev.(*runtime.EventConsoleAPICalled); ok {
			alertFired = true
		}
	})

	err := chromedp.Run(ctx,
		chromedp.Navigate(testURL),
		chromedp.WaitVisible("body", chromedp.ByQuery),
	)
	return err == nil && alertFired
}

// CORRECTED: The parameter is now of the unified type `types.CrawlResult`.
func extractAllParameters(result types.CrawlResult) []string {
	params := make(map[string]bool)
	u, err := url.Parse(result.URL)
	if err == nil {
		for p := range u.Query() {
			params[p] = true
		}
	}
	var paramList []string
	for p := range params {
		paramList = append(paramList, p)
	}
	return paramList
}

func isXSSSuccessful(resp *http.Response, payload string) bool {
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return false
	}
	// Restore the body so it can be read again if needed
	resp.Body = ioutil.NopCloser(strings.NewReader(string(body)))
	return strings.Contains(string(body), payload)
}

