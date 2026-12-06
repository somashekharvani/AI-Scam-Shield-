# AI Scam Shield: Detect, Explain and Prevent Digital Scams

PromptWars x Sphoorthy Engineering College. A web app that checks a suspicious message, link, email or screenshot, explains exactly why it looks risky, and tells the user what to do next, in English, Hindi and Telugu.

**No installs needed.** The server is plain Node.js (version 18 or newer) with zero dependencies.

## Run it

```bash
cp .env.example .env      # then add your keys (all optional)
node server.js            # open http://localhost:8080
```

With no keys it runs on the **built-in engine** (rules, URL checks and scam-library retrieval). Add a key to switch on the AI features.

## Keys (put them only in `.env`, never in code)

| Key | Where to get it | What it adds |
|---|---|---|
| `GEMINI_API_KEY` | https://aistudio.google.com/apikey (free) | AI reasoning, screenshot reading, multilingual explanations, follow-up chat, semantic scam retrieval, tool-calling agent |
| `SAFE_BROWSING_API_KEY` | Google Cloud, enable "Safe Browsing API" | Known phishing and malware URLs |
| `VIRUSTOTAL_API_KEY` | virustotal.com (free key) | 70+ security engines on each link |
| `URLSCAN_API_KEY` | urlscan.io (free) | Screenshot of past scans of a domain |

Check the current model names in Google AI Studio; set `GEMINI_MODEL` if the default is retired. To test with another provider, set `LLM_PROVIDER=openai`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` (any OpenAI-compatible endpoint). Use the official Gemini free tier for the final demo.

## How it works (five stages)

1. **Extract and normalise**: screenshot text via Gemini vision; removes zero-width characters, Cyrillic/Greek lookalike letters, spaced-out and leetspeak words; masks phone numbers, emails, card, PAN and Aadhaar numbers before any AI call.
2. **Gather evidence in parallel**: rule engine (30+ scam patterns, email header checks), URL intelligence (lookalike and brand-impersonation domains, shorteners expanded safely, domain age via RDAP, DNS, TLS certificate age, Google Safe Browsing, VirusTotal, urlscan.io), and retrieval over a 37-entry scam library (TF-IDF plus Gemini embeddings).
3. **Reasoning**: Gemini returns schema-validated JSON and may call tools (reputation check, domain lookup, redirect expansion, similar-scam search). Borderline scores (40 to 60) get an independent second opinion; disagreement marks the result "uncertain".
4. **Risk fusion**: `R = w1*L + w2*U + w3*D + w4*K + w5*S` with weights AI 0.35, reputation 0.25, domain 0.15, rules 0.15, similarity 0.10 (renormalised over the signals that exist, pulled 25% toward the strongest signal), plus documented floors (for example Safe Browsing hit gives at least 90; "digital arrest" script gives at least 85). "Not on a blocklist" never lowers the score.
5. **Explain and guide**: marked-up message with numbered notes, tactic tags, do and do-not list, report links (1930, cybercrime.gov.in), shareable warning card, read-aloud, follow-up chat.

## Security choices

- API keys live only on the server. Browser never sees them; Gemini key goes in a header, not the URL.
- Untrusted text is delimited and treated as data; prompt-injection phrases are detected and count as a scam signal.
- The link checker only follows redirects of known URL shorteners and refuses private or internal addresses (SSRF guard).
- Strict Content-Security-Policy, rate limiting per IP, input and image size limits, every piece of user text rendered with `textContent`.
- History is stored only in the user's browser (localStorage).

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

- **Google Cloud Run**: `gcloud run deploy scam-shield --source . --allow-unauthenticated --set-env-vars GEMINI_API_KEY=...`
- **Render / Railway**: create a Node web service, start command `node server.js`, add the keys as environment variables.
- The included `Dockerfile` works anywhere that runs containers.
