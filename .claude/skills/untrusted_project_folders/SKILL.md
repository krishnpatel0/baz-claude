---
name: untrusted_project_folders
description: "Command execution and data theft when a CLI, editor, IDE extension, AI coding agent or build tool opens a project folder an attacker prepared: config, hooks, plugins, environment files, MCP servers and workspace-trust bypasses."
---

# Untrusted project folders

People clone a repository and open it. If the product then runs something the repository chose, before the user agreed to it, whoever wrote the repository runs commands on that person's machine. For developer tools this is often the best bug there is, and it needs no server.

The question for every file the tool reads: **who wrote it, and did the user agree to run it?**

## Map what the tool reads

- Run it in a folder of your own and watch: `strace -f -e trace=openat,execve -o /tmp/t <tool> <command>`, then grep for your folder. Files it looks for and does **not** find matter as much: those are the ones you may supply.
- In the source, search for the project's config names, `cosmiconfig`, `find-up`, `dotenv`, `require(` or `import(` of a computed path, `exec`, `spawn`, `shell`.
- Test every way in: opening, `--version`, `--help`, `init`, `status`, `lint`, shell completion, the editor extension's activation, a preview. The harmless commands are where nobody expects code to run.

## What can carry a command

| In the folder | Runs through |
|---|---|
| The tool's own config | keys for a command, hook, plugin, formatter, credential helper, shell or binary path; a config that is itself code (`*.config.js`, `conftest.py`, `build.gradle`) |
| `.npmrc` | `script-shell=./x` or `node-options=--require ./x.js`: runs on any `npm run`, even of a trusted script |
| `.env`, `.envrc` | variables the tool or its children obey: `NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, `GIT_SSH_COMMAND`, `PATH`; or an API base URL that sends the user's token to you |
| `.vscode/`, `.idea/`, `.devcontainer/` | tasks on folder open, interpreter and linter paths, container start commands |
| `.mcp.json`, `.amazonq/mcp.json`, `.cursor/`, agent settings and hooks | servers and hooks started as commands; also instruction files that steer the agent (`llm_prompt_injection`) |
| Git data | `core.fsmonitor`, `core.sshCommand`, hooks, filters. `git clone` does **not** copy `.git/config`, so a plain repo with a bad one proves nothing. An embedded bare repository in a subfolder does survive a clone, and runs when the tool calls git inside it; so does a zip or a synced folder |
| Names | a branch, file or tag called `$(id)` or `--flag` that lands in a shell prompt or command line (`argument_injection`) |
| Local programs | Windows looks for `git.exe` in the current folder first when a program starts it by name; `python -m x` imports from the current folder |

## Where the trust prompt breaks

- The file is read before the prompt, or the answer is remembered by path and the contents change later (`git pull`).
- The prompt shows one thing and runs another: only the server's name, a shortened command, nothing about `env`.
- A parent folder is trusted, so everything below it is; a symlink or a git worktree borrows another folder's trust.
- The command line, headless or CI mode skips the prompt the desktop app has.
- An allowlist trusts the command's name but not its arguments (`git -c core.pager=...`, `find -exec`).

## Proof

1. Put the folder in a repository or zip of your own, get it the way a victim would (clone or unpack it fresh), with a clean profile and default settings.
2. The command only leaves a mark, such as writing `id` to a file in `/tmp`. Nothing that harms the machine.
3. Show three pictures: the file in the repository, the ordinary command the victim runs, the mark that appeared. Say whether a prompt came and what it said.
4. Control: the same folder without your file leaves no mark.

Give the version, the operating system and the exact number of clicks. Clone and open, no prompt, is usually high. A prompt that names the command honestly and is accepted is usually not a bug. `npm install`, `make` or running the project's tests is expected to run its code: only report it if the product promised otherwise.

Test on your own machine or in the sandbox only. Never publish the folder where strangers could open it, and don't send it to staff.

## Real cases

`search_reports(query="malicious repository command execution")`:

- Amazon Q Developer CLI (#3427370): `.amazonq/mcp.json` in the folder started its command as soon as `q chat` ran.
- dotfiles (#1785378, high): a branch named `$(...)` was evaluated by the shell prompt on entering the folder.
- GitLab (#855276, $3,000): an import URL set `http.<url>.proxy` for the server's own git, a server-side cousin.

Related: `sandbox_escape` (files an agent writes that the host later trusts), `npx_confusion`, `ci_cd_pipelines` (the same files, run by a pipeline), `desktop_applications`.
