---
title: Python, OpenAI, Anthropic and Gemini SDKs with ocluso
description: Run Python scripts and AI apps with keys from your keychain, give the program a worthless stand-in instead of the real OpenAI or Anthropic key, route through a company AI gateway, and handle Hugging Face and PyPI tokens.
---

# Python, OpenAI, Anthropic and Gemini SDKs with ocluso

An AI provider key spends money the moment someone else has it. Ocluso can give a Python program the key only while it runs, or not give it the key at all: the program gets a stand-in, and ocluso adds the real key to each request on its way to the provider.

![The Python app holds a random stand-in and sends its request to ocluso on 127.0.0.1. Ocluso searches the request for other keys, swaps the stand-in for the real key from the keychain, and sends it to api.openai.com only.](../../site/diagram-python-ai.svg)

## At a glance

| | |
|---|---|
| Works with | `python`, `uv`, `poetry`, Jupyter; the OpenAI, Anthropic, Google Gen AI and Groq SDKs, LangChain, LlamaIndex and anything else that reads their variables; Hugging Face; twine and `uv publish` |
| What ocluso keeps | `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `HF_TOKEN`, PyPI tokens… |
| What a program gets | the key in its environment, or with `--stand-in` a random stand-in and a local address |
| Set up in | 1 minute |

## If you keep the default

The SDKs look for `OPENAI_API_KEY` and its friends in the environment, so most people export them in their shell file.

- **Every program gets an exported key.** `export OPENAI_API_KEY=…` in `~/.zshrc` hands it to every process you start, package installs and tools you try once included.
- **Notebooks keep it.** `os.environ` printed in a cell, or a key pasted into one "for now", stays in the `.ipynb` file, and on GitHub when you share it.
- **Logs and tracebacks record it.** Debug logging of HTTP clients, crash reports and tracing tools can record request headers, key included.
- **Keys spend money fast.** A leaked provider key is often used within minutes by people reselling access, and the bill is yours.
- **Logins are plain files.** `hf auth login` writes a token to `~/.cache/huggingface/token`, and `~/.pypirc` holds an upload token, often for the whole account.

## Store the key

```bash
ocluso add OPENAI_API_KEY        # paste at the hidden prompt; recognised as OpenAI
ocluso add ANTHROPIC_API_KEY
```

Ocluso checks each key with the provider's `models` endpoint. A live Stripe key, an OpenAI or Anthropic admin key, or a name with PROD, LIVE or ADMIN in it gets extra protection by default: Touch ID at every use on a Mac.

## Run a script

```bash
ocluso run -t OPENAI_API_KEY -- python eval.py
ocluso run -t ANTHROPIC_API_KEY -- uv run agent.py
```

**Use the prefix.** A virtual environment's own `python` (`.venv/bin/python`, or one that `uv run` picks) skips ocluso's shims on your `PATH`, so linking `python` with `--for` is unreliable. `ocluso run` always works.

For a project with a `.env`, `ocluso convert` stores the keys and leaves references; `ocluso run -- python app.py` fills them in. python-dotenv's `load_dotenv()` then leaves the real values alone. `dotenv_values()` reads only the file and would get the reference text, so use `os.environ` with it.

Typed without the prefix, `python app.py` gets the reference text, and the provider answers that the key is invalid. In zsh and bash the terminal says what to type first, once per project and terminal (releases after 0.15.0):

```
$ python app.py
ocluso: started this way, python gets no keys: .env has references (ocluso://…) that only ocluso fills in. Type instead:
  ocluso run -- python app.py
```

The same goes for `.venv/bin/python app.py`, `flask run`, `uvicorn`, `pytest` and `./manage.py`. `python -m pip`, `python -m venv` and a bare `python` get no hint. `export OCLUSO_NO_START_HINT=1` switches it off.

## The stand-in: the program never holds the key

```bash
ocluso run --stand-in -t OPENAI_API_KEY -- python app.py
ocluso edit OPENAI_API_KEY --stand-in       # always, also through shims
```

**What ocluso does.** The program gets a random stand-in as `OPENAI_API_KEY`, and `OPENAI_BASE_URL` points to ocluso on 127.0.0.1. The SDK sends its request there as usual. Ocluso swaps in the real key and passes the request on to OpenAI, nowhere else. Streaming, file uploads and WebSockets work, and there is no certificate to install. The same works for Anthropic (`ANTHROPIC_BASE_URL`), Gemini (`GOOGLE_GEMINI_BASE_URL`) and Groq (`GROQ_BASE_URL`).

| Without a stand-in | With a stand-in |
|---|---|
| A stack trace, debug log or crash report can contain the key | They contain a stand-in that is worthless once the command ends |
| A dependency can send the key elsewhere | It can only send the stand-in |
| `os.environ` in a notebook shows the key | It shows the stand-in |

Requests that pass through are also searched for your other stored keys and well-known key formats; a key found is replaced by `[REDACTED:NAME]` before it leaves, and you're told when the command ends. `--outgoing block` refuses such a request instead.

**What it doesn't stop.** While the command runs, the program can still use the key: spend money, and with an admin key create other keys. Code that sets its own API address bypasses the stand-in and gets "invalid key" from the provider.

## Your company's AI gateway

If requests must go through your company's gateway (LiteLLM, Portkey, an internal proxy), store its key together with its address:

```bash
ocluso add CORP_AI --env OPENAI_API_KEY --provider openai --base-url https://ai.example.com/v1
ocluso run --stand-in -t CORP_AI -- python app.py
```

Ocluso sends that key only to that address. An address found in the environment or in a repository is never followed. Use `--provider anthropic` for gateways that speak Anthropic's API, `--ca-file corp.pem` for a private certificate, and `--header 'X-Team: ml'` for headers the gateway wants. `HTTPS_PROXY` and `NO_PROXY` are respected.

## Jupyter

```bash
ocluso run --stand-in -t OPENAI_API_KEY -- jupyter lab
```

The kernel inherits the stand-in, so a notebook you share or commit with printed environment variables shows nothing useful.

## Hugging Face

`huggingface-cli login` (`hf auth login`) writes a token to a file that Python programs read themselves, so ocluso can't move it without breaking them. Instead:

```bash
hf auth logout
ocluso add HF_TOKEN               # a read-only token is enough for downloads
ocluso run -t HF_TOKEN -- python train.py
```

## Publishing to PyPI

`~/.pypirc` holds an upload token in plain text, and twine mostly runs in a virtual environment where shims don't reach. Use a token scoped to one project:

```bash
ocluso add PYPI_SHOP --env TWINE_PASSWORD,UV_PUBLISH_TOKEN   # a token for one PyPI project
ocluso run -t PYPI_SHOP -- env TWINE_USERNAME=__token__ twine upload dist/*
ocluso run -t PYPI_SHOP -- uv publish
```

Then delete the token from `~/.pypirc`. Better still, publish from CI with PyPI's [trusted publishing](https://docs.pypi.org/trusted-publishers/), which needs no token.

## Check it works

```bash
ocluso check OPENAI_API_KEY
ocluso log OPENAI_API_KEY --since 1d     # every use, with the script and folder
ocluso log --event gateway               # stand-in traffic: counts and key names, no content
```

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| `ocluso run -t` gives the program the real key | the program, its libraries and its logs can keep it | `--stand-in`, or `ocluso edit NAME --stand-in` for every use |
| A stand-in takes other keys out of a request and sends it on | the request still leaves, without the key | `--outgoing block` to refuse such a request |
| AI agents may use a key. An admin key or a production-like name typed into `ocluso add` asks for Touch ID, or gets a stand-in where Touch ID isn't available | a script an agent writes can spend on your account | `--no-agents`, or a project key with a spending limit; `ocluso protect` for keys that came from `.env` |
| ocluso doesn't limit spending | a runaway loop costs money with or without ocluso | usage limits and alerts at the provider |

## What ocluso doesn't do

- It doesn't cap spending. Set usage limits at the provider and use project keys with few rights.
- An AI agent with a shell can still go to your keychain directly. Ocluso's guard stops the usual ways, and Touch ID on a key stops the rest.
