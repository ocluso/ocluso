# Ocluso 0.12.0

- **The Mac app, laid out again** around five places:
  - **Needs you** is a list that empties. When it's empty, a line about today says how many commands used a key, which keys,
    in how many folders, and what was blocked, and each opens the page that shows it.
  - **Keys** are cards in three groups: needs you, works, and not confirmed. A key that needs you has its button on the card.
  - **Activity** is a timeline of sessions: who worked where, with which keys. Open one to see each command.
  - **Access** is one grid of keys and agents. A click lets an agent use a key or keeps it out; the You column turns Touch ID
    on or off.
  - **Projects** lists the folders whose `.ocluso.toml` asks for keys: waiting for you, approved, or gone.

  The menu bar shows the agents working now and up to three things that need you. Agents, Clean up and Break-in are still in
  the sidebar.
- **Filters.** Keys by state, type (text key, SSH key, PEM file…), provider, when it was last used and when it runs out.
  Activity by who, project, session and key. Model is shown but not recorded yet.
- **A key's page** shows where it was used on the left, and the key and its settings on the right.
- **Notifications for what happens in a terminal:** a project created with `ocluso project init`, approved, withdrawn, or
  changed after you approved it. Optionally also keys added, replaced or deleted outside the app. Both are in Settings, Alerts.
- **The Touch ID prompt says how to stop asking each time:** Each use, on the key's page, or `ocluso edit NAME --no-touch-id`.
- **Version managers.** With asdf or mise set to "system", the shim and the version manager could hand the command back and
  forth for ever. Now the shim sends it on to the next one on PATH. tfenv, asdf, mise and a command that runs itself are
  tested with stand-ins. The docs have two new parts: [version managers](https://github.com/ocluso/ocluso#version-managers-tfenv-asdf-mise-nvm)
  and [using Ocluso without shims in your terminal](https://github.com/ocluso/ocluso#without-shims-in-your-terminal).
