# Contributing to Zainium

Thanks for looking at Zainium. The operating system and the tools around it are
built in the open, from source, by our own recipes and CI. Contributions are
welcome across the repositories — the OS and its packages, the package manager
`zex`, the installer, `sys_resolver`, `replant`, the recipes, and the rest.

This guide is the org-wide default. A repo may add its own `CONTRIBUTING.md`
with extra detail; when it does, that one wins.

## Before you start

- For anything bigger than a small fix, open an issue first and say what you
  want to change. It saves you building something we'd have steered differently.
- One change per pull request. A PR that fixes a bug and also reformats half a
  file is hard to review and slow to merge.
- Match the style already in the file you're editing. Rust is formatted with
  `cargo fmt`; recipes follow the `ZEXBUILD` format with short comments.

## Using AI to write code

AI tools are fine here, and several of us use them. What matters is the result,
not how it was typed. The bar is the same whether a person or a model wrote it:

- The code has to run and do what the PR says. Build it, run it, and test it
  before you open the PR — don't send something you haven't tried.
- No placeholder stubs, no `TODO: implement later`, no fake return values or
  mock data sitting in a real code path, no dead branches or unused scaffolding.
  If a part isn't finished, say so in the PR instead of shipping a stub that
  looks done.
- Don't trust an invented API. Check the function, flag, or version against the
  real source or the installed headers before you use it. Calls that look right
  but don't exist in the version in use are the most common way these PRs break.
- You own what you submit, whoever or whatever wrote it. If you can't explain
  why a change is correct, it isn't ready.
- Say which tool helped, in the commit message. Add an `Assisted-by:` line that
  names the tool (a model name is fine too), for example
  `Assisted-by: Claude Code`. Just name it — no link. AI tools are not authors,
  so never list one as a commit author or co-author.

A PR built on dummy or hallucinated code will be sent back, so it's cheaper to
check it yourself first.

## Pull requests

- Describe what you changed and, just as important, how you checked it — the
  command you ran, the output, the test that passed.
- If a change can't be tested yet, say that plainly. Don't imply more than you
  ran.
- Keep commit subjects short and in the imperative ("add x", "fix y"). Sign your
  commits with `git commit -s` to agree to the Developer Certificate of Origin.

## Packaging and recipes

If you're adding a package, write a `ZEXBUILD` recipe and name the upstream
source, the exact version, and its license. Keep the upstream license intact —
packaging software does not change who holds its copyright. CI builds only the
recipes you changed; make sure yours builds cleanly before you open the PR.

## Licensing and rights

Each repository states its license in a `LICENSE` file. The operating system and
its packages are GPL-3.0; some tools are under Apache-2.0 or MIT — check the repo
you're working in. By opening a pull request you agree your contribution is
released under that repository's license.

Only submit work you have the right to submit. Don't paste code from a project
whose license forbids it, and when you port or package upstream software, carry
its license and attribution through unchanged.

## Reporting bugs

Open an issue with what you did, what you expected, and what happened, plus the
version (an ISO date, or a commit). A small reproducer helps more than a long
description.

## Security

Don't open a public issue for a security problem. Write to
alizain@zainiumdynamics.tech instead, and give us time to fix it before it's
made public.
