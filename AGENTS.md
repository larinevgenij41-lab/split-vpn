# SplitVpn - shared project entry

Apply in the assigned checkout. The common project memory is `C:/Users/larin/.claude/projects/d--VPN/memory/`. Read its `MEMORY.md` index and the relevant linked notes.

- Before integrating a branch, check `git merge-base main HEAD`. The remote main may be a snapshot. If there is no common ancestor, read `vpn-branch-base-snapshot.md` and identify the matching release before choosing how to integrate.
- Before staging changes read `git-safecrlf-requires-crlf.md`. Use `scripts/normalize-eol.ps1` for the intended files, preserving BOM and unrelated edits. Do not change global Git settings.
- For local checkpoints follow `vpn-commit-per-checkpoint.md`. The existing decision covers local commits only. Tag `kt-N` only for an entirely completed checkpoint including manual checks. It does not authorize a push, release or publication.
- Do not forget to merge finished work into the local `main`. A task is not complete while its commits exist only in a side branch. Merge once the change is committed and its tests pass, at the latest before building or installing an MSI from it or preparing a release: the installed version must never be ahead of `main`. At the end of a task run `git branch --no-merged main` and `git log --oneline main..HEAD`. If the merge has to wait, tell the user the branch, the commit and the reason. This rule covers the local `main` only and does not authorize a push, release or publication.
