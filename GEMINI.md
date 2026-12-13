# Google Gemini — ai-shield-guard

**Version: 1.3.2** • Gemini API readiness — your own key, your own account.

## What Gemini is

Google Gemini is Google's family of AI models. The default model used here
is `gemini-3.8-flash`: it understands text, images, audio, and video
(multimodal), handles long documents, and answers fast. You do **not** get a
Gemini account or key with this product — you bring your own, free from
Google AI Studio.

> No Gemini 5 exists as of Dec 2026 — latest is Gemini 3.8 Flash / Gemini 3 Pro. Updated Dec 2026.

## Models and pricing (Dec 2026)

- **Gemini 3.8 Flash** (default) — `gemini-3.8-flash`: 1,048,576-token
  context window, up to 64,000 tokens of output. Multimodal input: text,
  image, audio, and video. Intro pricing $0.75 / $3.75 per 1M tokens
  (input / output), rising to $1.50 / $7.50 after 31 Dec 2026.
- **Gemini 3 Pro** (pro option) — `gemini-3-pro`: the stronger model for
  harder tasks. $1.25 / $5.00 per 1M tokens (input / output), with a
  2M-token context window for paid customers.
- **Gemini 3 Flash Preview** — $0.50 / $3.00 per 1M tokens
  (input / output), 1M-token context.

## The correct Gemini API

- **Base URL:** `https://generativelanguage.googleapis.com/v1beta`
- **Default model:** `gemini-3.8-flash`
- **Pro option:** `gemini-3-pro`
- **Generate endpoint:** `POST /v1beta/models/gemini-3.8-flash:generateContent`
- **Full URL:** `https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent`
- **API key:** get your own at Google AI Studio (https://aistudio.google.com).
  Set it as the environment variable `GEMINI_API_KEY` on your own machine or
  server. **Never** put a real key in a file you share, in code, or in chat.
  This product ships with an **empty placeholder only** — no real key is
  included, and no key was ever invented for it.

## Example request (your own key, your own machine)

```bash
curl -s "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent?key=$GEMINI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"contents": [{"parts": [{"text": "Say hello in one sentence."}]}]}'
```

Or with the key in a config file, the shape this product uses is:

```json
{
  "gemini": {
    "api_key": "",
    "model": "gemini-3.8-flash",
  "pro_model": "gemini-3-pro",
    "endpoint": "https://generativelanguage.googleapis.com/v1beta"
  }
}
```

Fill in `api_key` only in **your own private copy** (`config.json`, never the
shipped `config.example.json`), and prefer the `GEMINI_API_KEY` environment
variable where you can.

## What this product does with Gemini

Optional upgrade: send a short, de-identified summary of an alert (never raw logs with personal data) to Gemini and ask it to explain the pattern in plain language for a human reviewer. The scanner itself stays local and offline — Gemini only helps explain what was already found.

## Setup

1. Go to Google AI Studio and create your own API key.
2. Keep the key private. On your own machine: `export GEMINI_API_KEY="your-key"`.
3. If a config file is used, copy `config.example.json` to `config.json` and
   fill in the `gemini` block there — never edit the example file with a real key.
4. Calls to Gemini need internet. Without a key (or without internet) this
   product still works as documented in its README — the Gemini part is optional.

## Honest limits

- This product does **not** beat Gemini on raw capability, model size, or
  scale. Gemini is Google's model; this starter simply gives you a simple,
  honest way to use it.
- Gemini needs internet, your own key, and Google's usage terms, which may
  include charges. Check Google's pricing and terms before heavy use.
- Gemini can get things wrong, invent details, or misunderstand a request.
  Check its answers before sending them to customers or acting on them.
- What Xgo offers instead is simple and honest: a one-off price, no
  subscription, no account needed to use the product itself, and a starter
  made to help people — not a claim to out-perform Google.
