# 🔎 URL Scanner / Link Checker

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Active-success.svg)]()

**Author:** Syed Shaheer S  
**Repo:** `url-scanner`  

A lightweight Python tool to scan lists of URLs and **flag suspicious links**.  
Designed for students, security enthusiasts, and demo projects.

---

## ✨ Features

✅ Detects whether a URL uses **HTTP** or **HTTPS**  
✅ Follows and records **redirect chains**  
✅ Checks for **cross-domain redirects**  
✅ Flags suspicious words like `free`, `login`, `verify`  
✅ Heuristically detects **login-like forms** in HTML  
✅ Calculates a **risk score (0–100)**  
✅ Exports results to **CSV** for easy review  

---

## 📂 Project Structure

url-scanner/
├── url_scanner.py # main scanner script
├── urls.txt # one URL per line (input)
├── requirements.txt # Python dependencies
├── README.md # project documentation
├── .gitignore # git ignore rules
└── LICENSE # MIT license


---

## 🚀 Quick Start

### 1️⃣ Clone or download
```bash
git clone https://github.com/YOUR_USERNAME/url-scanner.git
cd url-scanner

2️⃣ Setup environment

python3 -m venv venv
# activate venv
source venv/bin/activate      # macOS/Linux
venv\Scripts\Activate.ps1     # Windows PowerShell

pip install -r requirements.txt

3️⃣ Run the scanner

python url_scanner.py -i urls.txt -o results.csv -c 2

-i → input file with URLs

-o → output CSV file

-c → concurrency level (default 2 is polite)

📝 Example Input (urls.txt)

https://example.com
http://insecure-website.com
https://bit.ly/3xyztest
http://fakesite.com/login
phishyoffer.com/free-gift

⚙️ Configuration

Inside url_scanner.py you can edit:

SUSPICIOUS_KEYWORDS → list of flagged words

WEIGHTS → scoring system for each risk factor

TIMEOUT → request timeout (default: 10s)

CONCURRENCY → number of parallel requests

⚠️ Disclaimer

This tool is for educational and demo purposes only.

Do not use it on websites you do not own or have permission to test.

Always scan responsibly with low concurrency.


📌 Next Steps / Ideas

🔐 TLS/SSL certificate expiry checks

🛡️ Integrate VirusTotal or Google Safe Browsing APIs

🌐 Simple Flask-based web dashboard

✅ Add unit tests + GitHub Actions workflow

👨‍💻 Author

Syed Shaheer S
Cybersecurity Enthusiast & Developer

If you like this project, feel free to ⭐ the repo on GitHub!

```

## OUTPUT

![Image](https://github.com/user-attachments/assets/712573dd-c4bc-42b7-a97a-ded3813744d2)



