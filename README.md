# idroid-ci

A small workflow that checks out [tiann/iDroid](https://github.com/tiann/iDroid) at a ref you
choose and runs the repository's own host tests on an arm64 Linux runner. It holds no iDroid code
of its own: the checkout is of the upstream repository, and the tests are the ones the repository
defines (`scripts/test-host.sh`, with `IDROID_TARGET=local`).

Why arm64: the host tests assert the arm64 layout of `ucontext_t` and the kernel's thread state, so
they cannot be built or run on an x86-64 machine. An arm64 runner builds them natively.

## Running it

Actions -> "Host tests (arm64)" -> Run workflow, and give it a ref: a branch, a tag or a commit
SHA of tiann/iDroid. It also runs on pull requests opened against this repository, for the same
reason.

Nothing is stored: the run builds in its own workspace and keeps no artifact.
