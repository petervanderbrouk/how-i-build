"""Lead-owned acceptance test for collect.py. Builds a fake home with planted
secrets, runs the collector against it, and checks what comes out."""
import hashlib, json, os, shutil, stat, subprocess, sys, tempfile, time, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
FAILS = []

def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + detail) if (detail and not cond) else ""))
    if not cond:
        FAILS.append(name)

def w(path, text, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    if mode:
        os.chmod(path, mode)

def tree_hash(root):
    h = hashlib.sha256()
    for d, dirs, files in os.walk(root):
        dirs.sort()
        if ".git" in dirs:
            dirs.remove(".git")
        for fn in sorted(files):
            p = os.path.join(d, fn)
            h.update(os.path.relpath(p, root).encode())
            with open(p, "rb") as f:
                h.update(f.read())
    return h.hexdigest()

def all_text(out):
    chunks = []
    for d, _, files in os.walk(out):
        for fn in files:
            with open(os.path.join(d, fn), "rb") as f:
                chunks.append(f.read().decode("utf-8", "replace"))
    z = out.rstrip("/") + ".zip"
    if os.path.exists(z):
        with zipfile.ZipFile(z) as zf:
            for n in zf.namelist():
                chunks.append(n + "\n" + zf.read(n).decode("utf-8", "replace"))
    return "\n".join(chunks)

def build_home(home):
    w(home + "/.claude/settings.json", json.dumps({
        "model": "opus-test-model", "effortLevel": "high",
        "env": {"ANTHROPIC_API_KEY": "sk-ant-PLANTEDSECRET0123456789abcdef"},
        "permissions": {"defaultMode": "auto"},
        "enabledPlugins": {"superpowers@official": True, "offplugin@x": False},
        "hooks": {"PreToolUse": [{"hooks": [{"type": "command",
            "command": home + "/.claude/hooks/guard.sh --token PLANTEDHOOKTOKEN_abcdef0123456789"}]}]}}))
    w(home + "/.claude.json", json.dumps({
        "userID": "PLANTEDUSERID0123456789abcdef0123456789",
        "mcpServers": {
            "alpha-server": {"command": "npx", "args": ["-y", "pkg", "--key", "PLANTEDARGSECRET0123456789"],
                             "env": {"X_TOKEN": "PLANTEDENVSECRET0123456789"}},
            "beta-http": {"type": "http", "url": "https://mcp.example.com/path?token=PLANTEDURLSECRET012345",
                          "headers": {"Authorization": "Bearer PLANTEDBEARER0123456789abcdef"}}},
        "projects": {"/x/y": {"mcpServers": {"gamma-proj": {"command": "uvx"}}}}}))
    w(home + "/.claude/CLAUDE.md", "# My rules\nAlways plan first.\nOPENAI_API_KEY=sk-PLANTEDINSTRUCTION0123456789abcd\nmail planted.person@example.com\n")
    w(home + "/.claude/skills/deploy-thing/SKILL.md", "---\nname: deploy-thing\ndescription: Ships the thing to prod\n---\nbody\n")
    w(home + "/.claude/agents/reviewer.md", "---\nname: reviewer\ndescription: Reviews diffs\n---\n")
    w(home + "/.codex/config.toml", 'model = "gpt-test-codex"\nmodel_reasoning_effort = "high"\nsandbox_mode = "workspace-write"\n\n'
      '[mcp_servers.delta-codex]\ncommand = "node"\n\n[mcp_servers.delta-codex.env]\nAPI_TOKEN = "PLANTEDCODEXENV0123456789"\n\n'
      '[mcp_servers.eps-codex]\nurl = "https://eps.example.com/mcp"\n\n[mcp_servers.eps-codex.http_headers]\nAuthorization = "Bearer PLANTEDCODEXHDR0123456789abc"\n')
    w(home + "/.codex/AGENTS.md", "Codex house rules: small commits.\n")
    w(home + "/.codex/auth.json", json.dumps({"tokens": {"access_token": "PLANTEDAUTHJSON0123456789abcdef"}}))
    w(home + "/.cursor/mcp.json", json.dumps({"mcpServers": {"zeta-cursor": {"url": "https://z.example.com/sse"}}}))
    w(home + "/.cursor/cli-config.json", json.dumps({"model": {"modelId": "composer-test", "displayName": "Composer Test"},
        "approvalMode": "allowlist", "authInfo": {"email": "planted.cursor@example.com", "token": "PLANTEDCURSORAUTH0123456789"}}))
    w(home + "/.hermes/config.yaml", "model: hermes-test-model\napi_key: PLANTEDHERMESKEY0123456789abcdef\n")
    w(home + "/.hermes/SOUL.md", "Hermes soul text HERMESSOULMARKER\n")
    w(home + "/.hermes/.env", "OPENROUTER_API_KEY=PLANTEDDOTENV0123456789abcdef\n")
    w(home + "/.claude/projects/-x-y/memory/MEMORY.md", "- PLANTEDMEMORYFACT client Acme is unhappy\n")
    w(home + "/.claude/projects/-x-y/memory/user_role.md", "PLANTEDMEMORYFACT2\n")
    w(home + "/.claude/projects/-x-y/sess1.jsonl", '{"model":"opus-session-model","text":"SESSIONCHATMARKER"}\n')
    w(home + "/.claude/history.jsonl", '{"display":"HISTORYMARKER"}\n')
    w(home + "/.hermes/MEMORY.md", "HERMESMEMORYMARKER\n")
    w(home + "/.hermes/USER.md", "HERMESUSERMARKER\n")
    w(home + "/.hermes/memories/notes.md", "HERMESMEMORIESMARKER\n")
    w(home + "/.codex/memories/a.md", "CODEXMEMORYMARKER\n")
    w(home + "/.zshrc", 'export OPENROUTER_API_KEY="PLANTEDZSHRC0123456789abcdef"\nalias cc="claude --dangerously-skip-permissions"\n')
    repo = home + "/Developer/demo-app"
    w(repo + "/AGENTS.md", "repo rules\n")
    git_ok = False
    try:
        g = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True, capture_output=True, timeout=20)
        subprocess.run(g + ["add", "-A"], check=True, capture_output=True, timeout=20)
        subprocess.run(g + ["commit", "-q", "-m", "init"], check=True, capture_output=True, timeout=20)
        subprocess.run(g + ["branch", "codex/feature-one"], check=True, capture_output=True, timeout=20)
        git_ok = True
    except Exception as e:
        print("note: git fixture skipped:", type(e).__name__)
    return git_ok

def run(home, out, extra, path_dirs, timeout=90):
    env = dict(os.environ)
    env["HOME"] = home
    env["PATH"] = os.pathsep.join(path_dirs + ["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    t = time.time()
    p = subprocess.run([PY, os.path.join(HERE, "collect.py"), "--home", home, "--out", out, "--no-open"] + extra,
                       capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL)
    return p, time.time() - t

def main():
    tmp = tempfile.mkdtemp(prefix="collecttest_", dir=os.environ.get("LOCAL_GRIND_VERIFY_TMP") or os.environ.get("TMPDIR") or None)
    try:
        home = os.path.join(tmp, "fakehome")
        git_ok = build_home(home)
        before = tree_hash(home)

        # Fake agent CLIs
        fake = os.path.join(tmp, "fakebin")
        marker = os.path.join(tmp, "claude_was_called")
        w(fake + "/claude", '#!/bin/sh\ntouch "%s"\necho "$@" > "%s.args"\ncat >/dev/null\necho "FAKE CLAUDE REPORT"\necho "leak sk-ant-PLANTEDAGENTLEAK0123456789abcdef"\n' % (marker, marker), 0o755)
        slow = os.path.join(tmp, "slowbin")
        w(slow + "/codex", "#!/bin/sh\nsleep 30\n", 0o755)

        # --- Run A: no agents
        outA = os.path.join(tmp, "outA")
        p, secs = run(home, outA, ["--no-agents"], [fake])
        check("A exits 0", p.returncode == 0, p.stderr[-600:])
        check("A under 60s", secs < 60, "%.1fs" % secs)
        check("A did not call any agent", not os.path.exists(marker))
        for fn in ("inventory.md", "how_i_build.md", "PASTE_INTO_OTHER_TOOLS.md"):
            check("A wrote " + fn, os.path.isfile(os.path.join(outA, fn)))
        check("A wrote answers folder", os.path.isdir(os.path.join(outA, "answers")))
        zp = outA + ".zip"
        names = zipfile.ZipFile(zp).namelist() if os.path.exists(zp) else []
        check("A zip has inventory and summary", any(n.endswith("inventory.md") for n in names) and any(n.endswith("how_i_build.md") for n in names), str(names))
        text = all_text(outA)
        inv = open(os.path.join(outA, "inventory.md")).read() if os.path.isfile(os.path.join(outA, "inventory.md")) else ""
        check("A no planted secret anywhere", "PLANTED" not in text, text[max(0, text.find("PLANTED") - 80): text.find("PLANTED") + 60])
        check("A no email anywhere", "planted.person@example.com" not in text and "planted.cursor@example.com" not in text)
        check("A home path replaced", home not in text)
        wanted = ["alpha-server", "beta-http", "gamma-proj", "delta-codex", "eps-codex", "zeta-cursor", "deploy-thing",
                  "Ships the thing", "reviewer", "opus-test-model", "gpt-test-codex", "composer-test", "hermes-test-model",
                  "HERMESSOULMARKER", "Always plan first", "Codex house rules", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY",
                  "superpowers", "PreToolUse", "guard.sh", "mcp.example.com", "claude --dangerously-skip-permissions"]
        if git_ok:
            wanted += ["demo-app", "codex/"]
        for s in wanted:
            check("A inventory has " + s, s in inv)
        for s_ in ["PLANTEDMEMORYFACT", "HERMESMEMORYMARKER", "HERMESUSERMARKER", "HERMESMEMORIESMARKER", "CODEXMEMORYMARKER", "HISTORYMARKER", "SESSIONCHATMARKER", "user_role"]:
            check("A no memory or history content: " + s_, s_ not in text)
        check("A memory is counted only", "content not read): 2" in inv)
        check("A session model counted", "opus-session-model" in inv)
        check("A disabled plugin not listed", "offplugin" not in inv)
        check("A fake home untouched", tree_hash(home) == before)

        # --- Run B: with a fake claude on PATH
        outB = os.path.join(tmp, "outB")
        p, secs = run(home, outB, ["--agent-timeout", "20"], [fake])
        check("B exits 0", p.returncode == 0, p.stderr[-600:])
        rep = os.path.join(outB, "agents", "claude.md")
        check("B wrote agents/claude.md", os.path.isfile(rep))
        repT = open(rep).read() if os.path.isfile(rep) else ""
        summ = open(os.path.join(outB, "how_i_build.md")).read() if os.path.isfile(os.path.join(outB, "how_i_build.md")) else ""
        argsT = open(marker + ".args").read() if os.path.exists(marker + ".args") else "MISSING"
        check("B claude gets no file access", "--add-dir" not in argsT and "Read" not in argsT and "--tools" in argsT, argsT)
        check("B agent report captured", "FAKE CLAUDE REPORT" in repT)
        check("B summary written by agent", "FAKE CLAUDE REPORT" in summ)
        check("B agent output redacted", "PLANTED" not in all_text(outB))
        check("B fake home untouched", tree_hash(home) == before)

        # --- Run C: an agent that hangs is cut off
        outC = os.path.join(tmp, "outC")
        p, secs = run(home, outC, ["--agent-timeout", "2"], [slow], timeout=60)
        check("C exits 0", p.returncode == 0, p.stderr[-600:])
        check("C finished fast", secs < 25, "%.1fs" % secs)
        check("C recorded the failure", os.path.isfile(os.path.join(outC, "agents", "codex.FAILED.txt")))
        check("C still wrote summary", os.path.isfile(os.path.join(outC, "how_i_build.md")))

        # --- Run D: merge picks up pasted answers
        w(os.path.join(outA, "answers", "chatgpt.md"), "PASTEDANSWERMARKER from the desktop app\n")
        p, secs = run(home, outA, ["--merge", "--no-agents"], [])
        check("D exits 0", p.returncode == 0, p.stderr[-600:])
        check("D summary includes pasted answer", "PASTEDANSWERMARKER" in open(os.path.join(outA, "how_i_build.md")).read())

        # --- Slack hand-off: only well-formed targets, and never with --no-open
        outE = os.path.join(tmp, "outE")
        p, secs = run(home, outE, ["--no-agents", "--slack", "E1234567/U1234567"], [])
        check("E exits 0 with --slack and --no-open", p.returncode == 0, p.stderr[-400:])
        check("E did not touch Slack", "Slack" not in p.stdout, p.stdout[-300:])
        sys.path.insert(0, HERE)
        import collect as c2
        check("slack link is built", c2.slack_link("E1234567/U1234567") == "slack://user?team=E1234567&id=U1234567")
        check("slack link drops a trailing full stop", c2.slack_link("E1234567/U1234567.") == "slack://user?team=E1234567&id=U1234567")
        for bad in ["", "E1234567", "E1234567/U12", "E1234567/U1234567&x=1", 'E1234567/U1234567"; rm', "https://evil.example/U1234567"]:
            check("slack link refuses " + repr(bad)[:24], c2.slack_link(bad) is None)
        check("attach refuses a bad target", c2.attach_in_slack("nope", "/nonexistent.zip") != "")
        check("attach never presses Return", "return" not in c2.ATTACH_SCRIPT.lower().replace("end run", "").replace("on run", "") and "key code 36" not in c2.ATTACH_SCRIPT)

        # --- redact() controls
        sys.path.insert(0, HERE)
        import collect
        plain = "A normal sentence about planning before building, with 3 steps."
        check("redact leaves plain prose alone", collect.redact(plain) == plain)
        for s in ["ghp_" + "A1b2" * 9, "sk-proj-" + "x9Y8" * 8, "xoxb-1234567890-abcdefghijkl", "AKIA" + "ABCDEFGHIJKLMNOP",
                  "Authorization: Bearer abcdefghijklmnop0123456789", "password = hunter2hunter2", "someone@example.org"]:
            check("redact hides " + s[:12], s not in collect.redact("x " + s + " y") and s.split()[-1] not in collect.redact("x " + s + " y"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d failed" % len(FAILS))
    sys.exit(1 if FAILS else 0)

if __name__ == "__main__":
    main()
