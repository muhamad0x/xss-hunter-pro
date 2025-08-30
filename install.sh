#!/bin/bash
# install.sh

echo "[*] Installing XSS Hunter Pro dependencies..."

# Download Go module dependencies
echo "[*] Tidying Go modules..."
go mod tidy

# Install Chrome for browser mode (if not present)
[cite_start]if ! command -v google-chrome &> /dev/null; then # [cite: 50, 51]
    echo "[*] Installing Chrome..."
    wget -q -O - https://dl-ssl.google.com/linux/linux_signing_key.pub | sudo apt-key add -
    sudo sh -c 'echo "deb [arch=amd64] http://dl.google.com/linux/chrome/deb/ stable main" >> /etc/apt/sources.list.d/google.list'
    sudo apt-get update
    sudo apt-get install -y google-chrome-stable
fi

echo "[+] Installation complete!"
echo "[*] Build the tool by running: go build -o xss-hunter-pro ."
echo "[*] Example Usage: ./xss-hunter-pro -urls targets.txt -t 50 -browser"
