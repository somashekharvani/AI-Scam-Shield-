# AI Scam Shield

Detect, explain and prevent digital scams, in English, Hindi and Telugu.

Paste a suspicious message, link, email or screenshot. Get a clear verdict, the exact words that give it away, and what to do next.

Built for **PromptWars x Sphoorthy Engineering College (Hack2Skill)**.

## Why this exists

People lose money to scams because the message looks urgent and real, and nobody explains what is wrong with it. Scam Shield does three things: it detects the scam, explains it in plain language so the user learns the pattern, and guides the next step (who to call, what not to do, where to report).

## Features

- **Five kinds of input:** message text, links, email with headers, screenshots (Gemini vision), pasted chat.
- **Exact phrase highlights:** highlights the exact phrases that raise suspicion, with numbered notes.
- **Three languages:** English, Hindi, Telugu, with read-aloud and voice input.
- **Link intelligence:** lookalike domains, brand impersonation, safe redirect expansion, domain age (RDAP), DNS, TLS, Safe Browsing, VirusTotal, urlscan.io.
- **Scam-library retrieval (RAG):** 37 known scam patterns, matched by TF-IDF plus Gemini embeddings.
- **Tool-calling agent:** Gemini decides which extra lookups to run, then returns schema-validated JSON.
- **Self-consistency:** borderline results get an independent second opinion.
- **Transparent risk score:** visible breakdown with safety floors and caps.
- **Attack-aware:** normalises hidden characters and lookalike letters, detects prompt injection inside the message, masks personal data before any AI call.
- **Built for real users:** follow-up chat, shareable warning card, quiz, dark mode, mobile layout.
- **Zero-key fallback:** works with no keys on the built-in engine; keys switch on the AI features.

## Architecture

### Five-stage pipeline

![Five-stage pipeline](docs/diagrams/pipeline.svg)

<details><summary>Mermaid source (GitHub renders this natively)</summary>

```mermaid
flowchart TD
  U["User (message, link, email or screenshot)"] --> W["Web app (English, Hindi, Telugu)"]
  W -->|"POST /api/analyze"| S["Node server (rate limit, size limits, CSP)"]
  S --> S1["1. Extract and normalise (vision reads screenshots, cleanup, mask personal data)"]
  S1 --> R["Rule engine (30+ patterns, email headers)"]
  S1 --> URL["URL intelligence (lookalikes, redirects, domain age, DNS, TLS)"]
  S1 --> REP["Reputation APIs (Safe Browsing, VirusTotal, urlscan.io)"]
  S1 --> RAG["Scam library retrieval (TF-IDF + Gemini embeddings)"]
  R --> S3["3. Reasoning (Gemini JSON schema, tool-calling agent, second opinion)"]
  URL --> S3
  REP --> S3
  RAG --> S3
  S3 --> S4["4. Risk fusion (weighted score, floors and caps)"]
  S4 --> S5["5. Explain and guide (highlights, tactics, do and do-not, report links)"]
  S5 -->|"result JSON"| W
```

</details>

### System and network view

![System and network view](docs/diagrams/network.svg)

<details><summary>Mermaid source</summary>

```mermaid
flowchart LR
  subgraph Device["User device"]
    App["Web app (HTML, CSS, JavaScript)"]
    LS["localStorage (history, language, theme)"]
    App <--> LS
  end

  subgraph Server["Scam Shield server (Node.js)"]
    Routes["API routes (/api/analyze, /api/chat, /api/patterns, /api/health)"]
    Pipe["Analysis pipeline"]
    Lib["Scam library (37 patterns)"]
    Env[".env (API keys stay here)"]
    Routes <--> Pipe
    Pipe <--> Lib
    Pipe --- Env
  end

  subgraph External["External services"]
    Gemini["Gemini API (generateContent, embeddings)"]
    Rep["Reputation and domain checks (Safe Browsing, VirusTotal, urlscan.io, RDAP)"]
    Target["Link under test (DNS, TLS, redirects)"]
  end

  App <-->|"HTTPS JSON"| Routes
  Pipe -->|"masked text only"| Gemini
  Pipe --> Rep
  Pipe -->|"SSRF-guarded"| Target
```

</details>

### Request flow

![Request flow](docs/diagrams/sequence.svg)

<details><summary>Mermaid source</summary>

```mermaid
sequenceDiagram
  actor User
  participant Web as Web app
  participant Pipe as Server pipeline
  participant Gemini as Gemini
  participant Rep as Reputation and domain APIs

  User->>Web: 1. Paste message or add screenshot
  Web->>Pipe: 2. POST /api/analyze (text, language)
  opt Screenshot
    Pipe->>Gemini: 3. Extract text, sender and visual red flags
    Gemini-->>Pipe: 4. Structured JSON
  end
  Pipe->>Pipe: 5. Normalise text, detect hidden instructions, mask personal data
  par Evidence in parallel
    Pipe->>Pipe: 6. Rules and email headers
    Pipe->>Rep: 7. Safe Browsing, VirusTotal, RDAP, DNS, TLS
    Pipe->>Gemini: 8. Embed text and retrieve similar scams
  end
  Pipe->>Gemini: 9. Agent turn with tools (may request extra lookups)
  Gemini-->>Pipe: 10. Tool calls
  Pipe->>Rep: 11. Run tools (reputation, domain, redirects)
  Pipe->>Gemini: 12. Final analysis, JSON schema enforced
  Gemini-->>Pipe: 13. Verdict, red flags, explanation, actions
  alt Score between 40 and 60
    Pipe->>Gemini: 14. Independent second opinion
    Gemini-->>Pipe: 15. Second verdict
  end
  Pipe->>Pipe: 16. Fuse signals, apply floors and caps
  Pipe-->>Web: 17. Result (score, highlights, evidence, actions)
  Web-->>User: 18. Stamped verdict, numbered notes, what to do now
```

</details>

### How the risk score is built

![How the risk score is built](docs/diagrams/fusion.svg)

<details><summary>Mermaid source</summary>

```mermaid
flowchart TD
  L["L: AI analyst (weight 0.35)"] --> Blend
  U["U: Security databases (weight 0.25, used only when a hit exists)"] --> Blend
  D["D: Link and domain (weight 0.15)"] --> Blend
  K["K: Wording rules (weight 0.15)"] --> Blend
  S["S: Known-scam similarity (weight 0.10)"] --> Blend
  Blend["Weighted blend (missing signals dropped, weights renormalised)"] --> Pull["Pull 25% toward the strongest signal"]
  Pull --> Overrides["Floors and caps (e.g. Safe Browsing hit: at least 90, digital arrest script: at least 85, genuine OTP notice: at most 15)"]
  Overrides --> Score["Score (0 to 100)"]
  Score --> Safe["0 to 29: Looks safe"]
  Score --> Suspicious["30 to 69: Suspicious"]
  Score --> Dangerous["70 to 100: Dangerous"]
```

</details>

`R = wL*L + wU*U + wD*D + wK*K + wS*S`, renormalised over the signals that exist. "Not on a blocklist" never lowers the score.

### Defending against hostile input

![Defending against hostile input](docs/diagrams/threat-model.svg)

<details><summary>Mermaid source</summary>

```mermaid
flowchart TD
  In["Untrusted input (message, link, screenshot)"] --> Lim["Size and type limits, rate limit per IP"]
  Lim --> Norm["Normaliser (removes hidden characters and lookalike letters)"]
  Norm --> Inj["Prompt-injection detector (flags 'ignore instructions' text, counts it as a scam signal)"]
  Inj --> Mask["Personal data masking (phone, email, card, PAN, Aadhaar)"]
  Mask --> Delim["Delimited as data (model never follows content instructions)"]
  Delim --> Out["Schema-validated output (sanitised before display)"]
  Out --> UI["Rendered with textContent, strict Content-Security-Policy"]

  In --> Link["Link probing: only known URL shorteners followed, private and internal addresses refused"]
  Keys["API keys: server environment only, sent in headers, never to the browser"]
```

</details>

## Quick start

```bash
git clone https://github.com/somashekharvani/AI-Scam-Shield-.git scam-shield
cd scam-shield
cp .env.example .env      # add your keys (all optional)
node server.js            # open http://localhost:8080
```

- **Docker:** `docker build -t scam-shield . && docker run -p 8080:8080 --env-file .env scam-shield`
- **Demo mode (no network):** `DEMO_MODE=1 node server.js`

## Keys (put them only in `.env`, never in code)

| Key | Where to get it | What it adds |
|---|---|---|
| `GEMINI_API_KEY` | https://aistudio.google.com/apikey (free) | AI reasoning, screenshot reading, multilingual explanations, follow-up chat, semantic scam retrieval, tool-calling agent |
| `SAFE_BROWSING_API_KEY` | Google Cloud, enable "Safe Browsing API" | Known phishing and malware URLs |
| `VIRUSTOTAL_API_KEY` | virustotal.com (free key) | 70+ security engines on each link |
| `URLSCAN_API_KEY` | urlscan.io (free) | Screenshot of past scans of a domain |

Check the current model names in Google AI Studio; set `GEMINI_MODEL` if the default is retired. To test with another provider, set `LLM_PROVIDER=openai`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` (any OpenAI-compatible endpoint). Use the official Gemini free tier for the final demo.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Status and which providers are on |
| `GET` | `/api/patterns` | The scam library |
| `POST` | `/api/analyze` | `{text, image?, lang}` returns the full result |
| `POST` | `/api/chat` | Follow-up questions about a result |

## Project layout

```text
server.js            HTTP server, routes, CSP, rate limit
lib/pipeline.js      orchestrator and result shape
lib/llm.js           Gemini / OpenAI-compatible calls, agent, vision
lib/rules.js         scam rules (en, hi, te)
lib/urlintel.js      link and domain checks
lib/rag.js           scam-library retrieval
lib/fusion.js        risk fusion
lib/text.js          normalise, redact, injection detection
data/scam_patterns.json
public/              frontend (vanilla ES modules)
tests/               e2e, eval sets, mock Gemini
docs/diagrams/       architecture diagrams (SVG)
```

## Security choices

- API keys live only on the server. Browser never sees them; Gemini key goes in a header, not the URL.
- Untrusted text is delimited and treated as data; prompt-injection phrases are detected and count as a scam signal.
- The link checker only follows redirects of known URL shorteners and refuses private or internal addresses (SSRF guard).
- Strict Content-Security-Policy, rate limiting per IP, input and image size limits, every piece of user text rendered with `textContent`.
- History is stored only in the user's browser (`localStorage`).

## Tests

```bash
node tests/e2e.js              # 16 API checks against a mock Gemini server
node tests/run_eval.js         # built-in engine on 46 labelled messages
node tests/run_eval.js --heldout   # built-in engine on 36 more messages
```

Results of the built-in engine (no AI, no network): see "Evaluation" below. The held-out set was used for one round of rule tuning, so treat its numbers as development results, not a blind test; the AI path is only exercised against a mock in these tests.

## Evaluation (built-in engine only, no AI, no network)

| Set | Messages | Caught as suspicious or dangerous | Safe messages wrongly flagged | Rated "dangerous" |
|---|---|---|---|---|
| Development set | 27 scams, 19 safe | 27 of 27 | 0 of 19 | 19 of 27 |
| Held-out set (36 new messages, after one tuning round) | 20 scams, 16 safe | 20 of 20 | 0 of 16 | 14 of 20 |

Honest limits: the development set shares wording with the scam library, so it flatters the retrieval step. The held-out first run, before any tuning, caught 13 of 20 scams (65%) with 0 false alarms. These are small sets written by the team; they show the engine works, not how it performs on all real-world scams. With a Gemini key the AI analyst adds judgement for new wording the rules have not seen.

## Deploy (free)

- **Google Cloud Run:** `gcloud run deploy scam-shield --source . --allow-unauthenticated --set-env-vars GEMINI_API_KEY=...`
- **Render / Railway:** create a Node web service, start command `node server.js`, add the keys as environment variables.
- The included `Dockerfile` works anywhere that runs containers.

## Roadmap

WhatsApp and SMS bot, browser extension, more Indian languages, UPI and QR payment-request checks, community reporting.

## Credits

Built by a solo participant for PromptWars. Scam Shield gives guidance, not legal or financial advice. If money has been lost, call 1930 or report at cybercrime.gov.in.
