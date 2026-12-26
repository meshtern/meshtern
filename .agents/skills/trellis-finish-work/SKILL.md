---
name: trellis-finish-work
description: "Archive a Trellis task or record a session journal only when explicitly requested."
---

# Finish Work

Run only the requested operation for the specified task or session. Leave unrelated tasks, the Git index and uncommitted work untouched.

```bash
python3.13 ./.trellis/scripts/get_context.py --mode record
```

## Archive a completed task

Verify the acceptance criteria and task identity before archiving.

```bash
python3.13 ./.trellis/scripts/task.py archive <task-name> --no-commit
```

## Record a journal entry

```bash
python3.13 ./.trellis/scripts/add_session.py --title "<title>" --summary "<summary>" --no-commit
```

Include `--commit` only for verified work commit hashes. Report the files updated.
