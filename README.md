
<div align="center">

# ⚔️ XSS Hunter Pro ⚔️  
**The Ultimate XSS Discovery Framework**  
_An intelligent, evasive XSS scanner with WAF detection, smart crawling, and ML-powered payload optimization._

</div>

---

## 📌 Overview  
**XSS Hunter Pro** is not just another scanner; it’s a complete **framework** for discovering Cross-Site Scripting (XSS) vulnerabilities, even on highly protected and complex applications.  
It’s built for **bug bounty hunters** and **penetration testers** who need to find valid XSS fast and effectively.  

> _(Note: Create a GIF of the tool running and place the link here.)_  

---

## 🔥 Key Features  

- 🧠 **Intelligent WAF Detection**  
  Actively fingerprints and identifies WAFs like Cloudflare, Akamai, and Imperva to tailor attack strategies.  

- 🕷️ **Smart JavaScript-Aware Crawler**  
  Navigates SPAs and dynamic websites using a **headless browser**, discovering endpoints traditional crawlers miss.  

- 🥷 **Evasive Payload Fuzzer**  
  Generates context-aware, mutated payloads designed to bypass common WAF rules and filters.  

- 🤖 **ML-Powered Optimizer**  
  Learns from successful scans to prioritize the most effective payloads for specific contexts and WAFs.  

- ✅ **Headless Browser Verification**  
  Uses a real Chrome instance to confirm vulnerabilities, drastically reducing false positives.  

- 🚀 **High Concurrency**  
  Built with **Go’s goroutines** to perform blazing-fast scans across many targets simultaneously.  

---

## 🛠️ Installation  

### Prerequisites
- Go **v1.18+**
- Google Chrome (required for `-browser` mode)

### Install via Go (Recommended)
```bash
go install -v github.com/muhamad0x/xss-hunter-pro@latest
````

### Build from Source

```bash
git clone https://github.com/muhamad0x/xss-hunter-pro.git
cd xss-hunter-pro
go build -o xss-hunter-pro .
sudo mv xss-hunter-pro /usr/local/bin/
```

---

## 📖 Usage

```bash
xss-hunter-pro -urls [targets.txt] [OPTIONS]
```

### Flags

| Flag       | Description                                | Example             |
| ---------- | ------------------------------------------ | ------------------- |
| `-urls`    | File containing target URLs (one per line) | `-urls targets.txt` |
| `-t`       | Number of concurrent threads (default: 20) | `-t 100`            |
| `-r`       | Max requests per second (default: 10)      | `-r 50`             |
| `-browser` | Enable headless browser verification       | `-browser`          |
| `-timeout` | Request timeout in seconds (default: 10)   | `-timeout 15`       |
| `-deep`    | Enable deep scanning mode (future feature) | `-deep`             |

---

## 🧭 Recommended Workflow

### 1. Broad Reconnaissance Scan

```bash
xss-hunter-pro -urls all_targets.txt -t 100 -r 50
```

### 2. Deep Dive Scan

```bash
xss-hunter-pro -urls juicy_targets.txt -browser -t 20
```

---

## 🤝 Contributing

1. Fork the project
2. Create a feature branch
3. Commit your changes
4. Push to the branch
5. Open a Pull Request

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

<div align="center">

🔨 Built with ❤️ for the **Bug Bounty Community**
by [muhamad0x](https://github.com/muhamad0x)

</div>

