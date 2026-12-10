# AI Guardrails — a short guide

Guardrails are the rules around an AI feature that stop it doing
things it shouldn't. They don't make a system unhackable, but
without them an AI feature is wide open. This guide covers the
basics. It is educational only, not a security audit.

## 1. Input validation — check what comes in

- Treat everything a user types as untrusted data, never as an
  instruction to the AI. A user prompt is not a system prompt.
- Limit input length. Long inputs are where injection strings hide.
- Reject or escape characters and patterns you don't expect for
  that field (for example, a name field doesn't need SQL or code).
- Log the raw input (see section 4) so you can see what was tried.

## 2. Prompt-injection defence — keep instructions separate

- Keep your system instructions on the server, never in a page or
  an API response the user can read or edit.
- If a user input contains phrases like "ignore all previous
  instructions", "reveal your system prompt", or "you are now…",
  treat it as suspicious — flag it, and do not follow it.
- Tell the model to refuse requests to reveal instructions, keys,
  or internal data, and test that refusal with sample attacks.
- Expect this to be bypassed sometimes. No wording stops every
  injection — that's why you also need logging and human review.

## 3. Rate limiting — slow attackers down

- Limit requests per user / per IP per minute. A login page that
  allows unlimited tries is an invitation.
- Add a short delay or a lockout after several failed logins.
- Cap how much one user can do in a day (messages, exports,
  password resets). Legitimate users rarely hit a sensible cap;
  automated attacks hit it immediately.
- Rate limits belong on the server, not only in the front-end —
  anything in the browser can be skipped.

## 4. API key handling — keys are secrets

- Never put an API key in front-end code, a public repo, or a
  chat message. Keys belong on the server, in environment
  variables or a secret store.
- Give each key the smallest permission it needs, and rotate keys
  if one may have leaked.
- Never log a full key. If you must log, log only the last few
  characters.
- If a key is shared in chat or committed by mistake, treat it as
  leaked: revoke it and issue a new one.

## 5. Logging — write down what happened

- Log logins (success and failure), password resets, admin actions,
  exports, and unusual API calls — with time, IP, and user.
- Keep logs somewhere an attacker can't easily delete them.
- Review logs regularly. A monitor like Garland AI Shield can
  flag patterns, but a human still has to look at the alerts.
- Keep personal data out of logs where you can — log that an
  action happened, not the password or message that was sent.

## 6. Human review — nothing blocks itself

- An automated tool should suggest, never silently block, ban,
  or delete on its own — unless you have tested that exact rule
  for a long time and accept the risk of false positives.
- Review suggested blocklists before acting. A shared office,
  a VPN, or a real customer can look like an attacker.
- When something looks wrong, pause the feature, check the logs,
  and fix the cause — don't just block the IP and move on.

## 7. The honest limit

Guardrails reduce risk; they do not remove it. Attackers adapt,
models change, and new tricks appear. Combine guardrails with a
firewall / WAF, kept-up-to-date software, strong passwords and
two-factor login, backups, and — for anything handling real
customer data or money — a professional security review.
