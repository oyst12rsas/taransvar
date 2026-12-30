# Automatic CI tests

Name new tests `*_test.<ext>` and they run in CI automatically. Add them to
`tests/ci-skip.txt` only if they can't run on a GitHub runner. Use one
repository-relative path per line followed by `# reason`.

Run `python3 misc/run_all_tests.py` from the repository root. Discovery covers
top-level Perl, PHP, Python and Bash tests, all `.cjs` files, and the legacy
`*_ajax.php` and `*_netns.sh` names. The [kernel VM harness](tarakernel_vm/README.md)
requires a disposable VM and runs separately with its helper scripts.
