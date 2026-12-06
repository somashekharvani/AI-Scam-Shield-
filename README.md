# AI Scam Shield

Detect, explain, and prevent digital scams in **English**, **Hindi**, and **Telugu**.

**Live Demo:** https://ai-scam-shield-rouge-nine.vercel.app/

Paste a suspicious message, link, email, or screenshot to get a clear risk verdict, highlighted red flags, and next steps. Built for **PromptWars x Sphoorthy Engineering College (Hack2Skill)**.

## Features

- **5 Input Modes:** Message text, URLs, emails with headers, screenshots (Gemini vision), and pasted chats.
- **Multilingual & Accessible:** English, Hindi, and Telugu with simple-language toggle, voice input, read-aloud, dark mode, and mobile layout.
- **Link & Scam Intelligence:** Lookalike-domain checks, shortener expansion, RDAP/DNS/TLS inspection, Safe Browsing, VirusTotal, urlscan.io, 30+ rules, and 37-pattern RAG retrieval.
- **Transparent Scoring:** Weighted risk fusion (`0–100`) with phrase highlights, follow-up chat, and downloadable warning cards.
- **Privacy & Zero-Key Fallback:** Masks PII before any AI call, detects prompt injection, and works offline with the built-in local engine when no API keys are set.

## Quick Start

Requires **Node.js 18+** (zero npm dependencies):

```bash
git clone https://github.com/somashekharvani/AI-Scam-Shield-.git scam-shield
cd scam-shield
cp .env.example .env      # optional: add API keys
node server.js            # open http://localhost:8080
```

- **Offline demo mode:** `DEMO_MODE=1 node server.js`
- **Docker:** `docker build -t scam-shield . && docker run -p 8080:8080 --env-file .env scam-shield`

## How It Works

![Five-stage pipeline](docs/diagrams/pipeline.svg)

1. **Extract & Normalise:** Reads screenshots via Gemini vision, strips hidden/lookalike characters, flags prompt injection, and masks personal data (phone, email, card, PAN, Aadhaar).
2. **Gather Evidence:** Runs rule checks, URL/domain intelligence, reputation APIs, and scam-library similarity in parallel.
3. **AI Reasoning:** Gemini produces schema-validated JSON, runs extra tool lookups if needed, and gets a second opinion on borderline scores (`40–60`).
4. **Risk Fusion:** Combines AI, reputation, domain, rule, and similarity scores with safety floors and caps.
5. **Explain & Guide:** Highlights risky phrases with numbered notes, actionable do/don't steps, and reporting links (`1930` / `cybercrime.gov.in`).

## Optional API Keys (`.env`)

| Key | Purpose |
|---|---|
| `GEMINI_API_KEY` | AI reasoning, screenshot reading, multilingual explanations, chat, embeddings |
| `SAFE_BROWSING_API_KEY` | Google Safe Browsing phishing/malware check |
| `VIRUSTOTAL_API_KEY` | Multi-engine URL reputation check |
| `URLSCAN_API_KEY` | Domain scan screenshots |

## API Endpoints

- `GET /api/health` — Server status and active providers
- `GET /api/patterns` — Known scam pattern library
- `POST /api/analyze` — Analyze `{ text, image?, lang, simple? }`
- `POST /api/chat` — Follow-up questions about a result

## Tests

```bash
node tests/e2e.js                # 16 API checks (mock Gemini)
node tests/run_eval.js           # 46-message evaluation set
node tests/run_eval.js --heldout # 36-message held-out set
```

## Credits

Built for **PromptWars**. Scam Shield provides guidance, not legal or financial advice. If money has been lost, call **1930** or report at https://cybercrime.gov.in.
