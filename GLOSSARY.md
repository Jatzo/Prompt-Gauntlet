# Glossary

Terms the code and docs use with one fixed meaning.

**PLAN section N.** A section of my design plan, cited in code comments and in the write-ups. The plan
is a working file, so it is no longer kept in the repo. The last version is
[in the Git history](https://github.com/Jatzo/Prompt-Gauntlet/blob/25b7854/PLAN.md).

**Judge folder.** The folder the Judge reads its data from and keeps its stored replies in, named by
`--judge-dir` or `ARENA_JUDGE_DIR` (default `~/.prompt-gauntlet/judge`). A command that starts
the Judge reads a relative path from the repo root, wherever it is run, because that is where the
Judge starts. `data build` does not start the Judge and reads it from the current folder.

**Claim.** The file `agent-db.txt` in a Judge folder, naming the agent database whose run the
folder's stored replies belong to. The Judge keys those replies by cycle number, so another
database on the same folder would be given them. A folder is claimed when it is closed after a run
whose database has at least one cycle, and only if it has no claim yet.

**Judge session.** One command's use of the Judge, opened with `judge_session` in
`arena/judge_client.py`: it resolves the Judge folder, starts the Judge process and closes it at
the end. `run` and `discover run` also pass their agent database, so the session refuses a folder
claimed by another database, or by this one once its cycles are gone, before the Judge starts,
and claims the folder when it closes.

**Backend pin.** The `llm.backend` event an agent database records the first time `run`,
`discover run` or the novelty check uses it, naming the backend that made its calls. Stored
outputs are found by cycle and step alone, so a later use under another backend name is refused
before any call. Calls stored before the pin existed count as well.
