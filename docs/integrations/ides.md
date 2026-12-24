---
title: VS Code and JetBrains run configurations with ocluso
description: Run and debug apps from VS Code, IntelliJ, PyCharm and other IDEs with keys from your keychain, without putting them in launch.json, run configurations or an env file the IDE reads.
---

# VS Code and JetBrains run configurations with ocluso

IDEs start your program themselves, not through your shell, so ocluso's shims may not be in the way. And the usual fix, pasting the key into a run configuration, writes it into a project file. There are two clean ways: start the program through ocluso, or start it from a terminal and attach the debugger.

![The IDE's run configuration starts ocluso run with your program after it. Ocluso fills in the keys and starts the program, which the debugger follows. Or you start the program yourself in the IDE's terminal through ocluso and attach the debugger to it.](../../site/diagram-ides.svg)

## At a glance

| | |
|---|---|
| Works with | VS Code and its forks (Cursor, Windsurf), IntelliJ IDEA, PyCharm, WebStorm, GoLand and the other JetBrains IDEs |
| What ocluso keeps | your app's keys, as anywhere else |
| What the program gets | the real keys in its environment, for that run |
| Set up in | 5 minutes per project |

## If you keep the default

- **Run configurations store environment variables in project files.** VS Code keeps them in `.vscode/launch.json`, JetBrains in `.idea/workspace.xml` or a shared `.run/*.xml`. These get committed, synced and read by AI agents.
- **`envFile` reads `.env` itself.** VS Code's `envFile` and JetBrains' EnvFile plugin load the file directly, so after `ocluso convert` the program gets the reference text, and before it the keys are in a plain file. Nothing warns you when the run button starts it: you see the provider's error. `ocluso running` then lists the program under "Started without ocluso" (releases after 0.15.0).
- **IDE terminals inherit everything.** Keys you export in your shell file are in every IDE terminal and every task, and AI assistants inside the IDE can run commands there.
- **Debug consoles show values.** Inspecting `process.env` or `os.environ` in a breakpoint shows every key, in a panel that gets screenshotted and shared.

## The integrated terminal

The IDE's terminal runs your shell file, so ocluso's shims work there as in any terminal:

```bash
npm run dev            # the shim convert linked fills in the keys
ocluso run -- python app.py
```

If you type `python app.py` there without the prefix, the terminal says what to type instead, as in any zsh or bash terminal (releases after 0.15.0). A run button and a task don't go through your shell's prompt, so they get no such hint.

This is also the simplest way to debug: start the program through ocluso with its debug flag, then attach.

## Attach the debugger (works everywhere)

Start the program from the IDE's terminal:

```bash
ocluso run -- node --inspect app.js
ocluso run -- python -m debugpy --listen 5678 --wait-for-client app.py
```

Then attach. In VS Code, `.vscode/launch.json`:

```json
{
  "version": "0.2.0",
  "configurations": [
    { "name": "Attach to node", "type": "node", "request": "attach", "port": 9229 },
    { "name": "Attach to Python", "type": "debugpy", "request": "attach", "connect": { "host": "127.0.0.1", "port": 5678 } }
  ]
}
```

In a JetBrains IDE, use **Attach to Node.js/Chrome** or **Python Debug Server** with the same port. The file holds no key, so it is safe to commit.

## Start the program through ocluso

For a run configuration that launches the program itself, put ocluso in front of it. In VS Code, for a task in `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    { "label": "dev", "type": "shell", "command": "ocluso run -- npm run dev", "problemMatcher": [] }
  ]
}
```

In a JetBrains IDE, a **Shell Script** run configuration with the script text `ocluso run -- npm run dev` does the same. For launch configurations that start the runtime directly, the attach approach above is more reliable than wrapping the runtime.

## Remove keys from existing configurations

1. Search the project for keys in run configurations: `ocluso commit-check` finds stored keys and about 35 key formats in what you are about to commit, `.vscode` and `.idea` files included.
2. Delete `env` entries with keys from `launch.json` and run configurations, and `envFile` lines that point at `.env`.
3. Rotate any key that was in a committed configuration.

## AI assistants inside the IDE

Copilot, Junie, Cursor and Windsurf are connected by `ocluso setup`, which adds the MCP server and, where the assistant has hooks, the guard. See [AI agents](ai-agents.md).

## Ocluso's defaults, and when to tighten them

| By default | What that leaves open | Tighten it |
|---|---|---|
| Shims work in the IDE's terminal, which runs your shell file | a task the IDE runs without your shell file gets no keys, and nothing says so | start such tasks with `ocluso run` |
| `ocluso run` passes the rest of your environment | keys you still export reach the program too | `ocluso run --clean-env -t NAME`; `ocluso cleanup` |
| The program gets the real key | a breakpoint shows it, and the program can log it | `--stand-in` for OpenAI, Anthropic, Gemini and Groq keys |
| AI assistants may run commands that use your keys | an assistant in the IDE can start the app with live keys | `--no-agents` on live keys |

## Check it works

```bash
ocluso log --since 1h          # a run started from the IDE shows its program and folder
ocluso commit-check            # no key in what you are about to commit
```

## What ocluso doesn't do

- It doesn't edit `launch.json`, run configurations or IDE settings for you.
- A program the IDE starts without ocluso gets no keys, and with `envFile` it gets the reference text. Ocluso can't say so in the IDE's own console. `ocluso running` shows it afterwards.
