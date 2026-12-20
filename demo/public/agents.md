# Verify mitnc-guard

The demo evaluates sample requests locally. Its web middleware also guards this site.

```sh
npx github:currentai-org/mitnc-guard check --model gpt-5 --json          # exit 0
npx github:currentai-org/mitnc-guard check --model claude-opus-5-5 --json # exit 2
curl -sI -A ClaudeBot/1.0 https://mitnc-guard.vercel.app/               # 451
curl -sI -A GPTBot https://mitnc-guard.vercel.app/                      # 200
```

Exit 1 indicates invalid usage. See the [agent guide](https://github.com/currentai-org/mitnc-guard/blob/main/AGENTS.md) for integration and verification.
