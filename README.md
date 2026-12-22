# how-i-build

One command that writes down how you work with AI coding agents, so you can show someone.

## Run it

Paste this into Claude Code, Codex or Cursor, and approve when it asks:

> Clone https://github.com/petervanderbrouk/how-i-build and run `python3 collect.py`. Give it 10 minutes. Then open `how_i_build.md` for me.

Or in Terminal:

```sh
git clone https://github.com/petervanderbrouk/how-i-build && python3 how-i-build/collect.py
```

Needs a Mac and Python 3.9 or later. Nothing to install.

## What it does

1. **Reads your setup:** every agent tool it finds (Claude Code, Codex, Cursor, Hermes, OpenClaw, Gemini and others). Models, settings, instruction files, skills, hooks, connected tools, scheduled jobs, and which repos use agents.
2. **Asks each agent:** every agent command line on your Mac gets the same question: how does this person use you? Each runs read-only.
3. **Writes one file:** `how_i_build.md`, about two pages.

Everything lands in a folder on your Desktop called `how-i-build`, plus a zip next to it.

## Hand it over in Slack

Add `--slack TEAM/USER` (the Slack IDs of the person you are sending it to):

```sh
python3 how-i-build/collect.py --slack E0000000000/U0000000000
```

At the end Slack comes to the front on your chat with that person, with the zip already attached. It never presses Send. Read `how_i_build.md`, then press Enter.

This step copies the zip to your clipboard and pastes it, so macOS asks once whether the app running the script may control Slack. If you say no, or the script runs inside a sandbox, it tells you and you drag the zip in yourself.

## What it does not do

- The script changes nothing. It only reads, and writes its own output folder.
- The script sends nothing. You read the file first, then you send the zip yourself.
- It never opens key or login files, and it hides anything that looks like a key, token, password or email address.
- It does not copy memory or chat history. Memory files are counted, never read.

## What to know before you send it

- Your global instruction files are included in full. Read them for anything private.
- Names of repos, connected tools and scheduled jobs are included.
- The agents answer through their own providers, as they do in normal use, and keep their usual session logs. Each one is told not to repeat memory or chats. Claude runs with no tools at all. Codex and Cursor run read-only, so that instruction is all that holds them. For a run with no agents involved, use `--no-agents`.

## Tools it cannot ask

Desktop apps have no command line. The folder contains `PASTE_INTO_OTHER_TOOLS.md`. Paste it into those apps, save each answer in the `answers` folder, then run:

```sh
python3 how-i-build/collect.py --merge
```

## Options

| Option | What it does |
| --- | --- |
| `--no-agents` | Only read the setup, ask no agent |
| `--merge` | Rebuild the summary after you add answers |
| `--out DIR` | Put the folder somewhere else |
| `--agent-timeout SEC` | Time limit for each agent, 240 by default |
| `--slack TEAM/USER` | Open Slack on that chat and attach the zip, without sending |
| `--no-open` | Do not open the result at the end |

## Check it yourself

`python3 test_collect.py` builds a fake home folder with planted keys and fails if any of them reaches the output.
