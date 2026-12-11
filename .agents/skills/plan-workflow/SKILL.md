---
name: plan-workflow
description: "Use for every non-trivial task in this project, before writing any code. Defines the mandatory plan-first workflow - propose a plan in `.plans/`, wait for approval, implement one step at a time with tests, and commit on each approval."
---

# Plan Workflow

Every non-trivial task MUST follow this workflow. Never start implementing before a plan is approved.

## 1. Propose a plan

* Always propose an action plan divided into discrete, ordered steps before writing any code.
* If the user supplies or explicitly references an existing active plan, use that plan: review it and update it in place when scope or implementation details need clarification. Do not create a second plan for the same task, even if the existing plan is in a subdirectory.
* Create a new Markdown plan under `.plans/` only when no suitable active plan already exists. A new plan file name starts with the `TODO-` prefix.
* The root-level `.plans/` location is the default for new plans, not a reason to duplicate or relocate an explicitly referenced existing plan. Preserve its path unless the user asks otherwise.
* Never read or load plans from `.plans/archive/` — they are completed history, not context.

## 2. Plan file naming

* Prefix encodes the plan state:
  * `TODO-` — proposed, not yet started.
  * `STARTED-` — implementation in progress (rename the file when the plan is accepted).
  * `DONE-` — all steps completed and approved (rename when finished).
* The default plan name radix is the current git branch name, with the type prefix stripped (drop leading `feat/`, `fix/`, `chore/`, `docs/`, `refactor/`, `test/`, `perf/`, `build/`, `ci/`, and similar `type/` prefixes).
  * Example: on branch `feat/apply-modification-in-redlog-dx` → `.plans/TODO-apply-modification-in-redlog-dx.md`.

## 3. Approval gate

* After presenting the plan, ask the developer to proceed with implementation. Do not implement until approved.
* On approval, rename the plan file from `TODO-` to `STARTED-`.

## 4. Step-by-step implementation

* Implement the plan one step at a time, in order.
* Each step MUST include its own tests (add or update tests covering that step's behavior).
* Run the step's tests and report the result.
* STOP at the end of each step and ask the developer to approve or reject the work. Do not continue to the next step until approved.

## 5. Commit on approval

* On approval of a step, create a git commit for that step's changes (code + tests).
* Then proceed to the next step.
* If a step is rejected, address the feedback and re-request approval before committing.

## 6. Completion

* After the final step is approved and committed, rename the plan file from `STARTED-` to `DONE-` and move it into `.plans/archive/` so it stays out of context.
