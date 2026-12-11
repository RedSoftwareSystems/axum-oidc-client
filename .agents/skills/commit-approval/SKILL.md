---
name: commit-approval
description: Use before committing or when following workflows that suggest commits. User approval of a workflow step authorizes that step's required commit when the project workflow explicitly requires one.
---

# Commit Approval

Create Git commits only when the user has authorized them.

- When a project workflow explicitly requires a commit after each approved step, user approval of that step authorizes its commit. A general approval to implement or approve the overall plan does not authorize commits unless the user says approvals also include required commits.
- If no workflow defines approval-triggered commits, ask for explicit permission before committing.
- Do not infer permission from prior commits, habitual practice, or silence.
- Commit only changes within the approved scope. Do not include unrelated or unreviewed changes.
