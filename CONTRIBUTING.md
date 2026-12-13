# Reproduce a handover

Use a clean source directory and fictional data. Start with the two commands in the [quick start](README.md#try-the-handover). No external service is required.

A useful independent report includes:

- the exact source revision if available, OS, Python version and SQLite version;
- the command, expected result, observed result and a minimal fictional example;
- whether the difference concerns a current read, historical read, write, review or recovery;
- whether a fresh directory reproduces it.

Try changing the promise condition from “when the gallery reopens” to “on the first Saturday after reopening”. Which session sees the change? Can a reviewer still recover the old wording? This is a good first test even without a model.

Do not attach private prompts, account details, API keys, actual stores, backups or unsanitized logs. Do not post sensitive findings publicly. Use a private reporting channel if the repository provides one. For ordinary bugs, share a minimal reproduction with the maintainer.

## Contributions

For this preview, please start with a reproducible issue or a proposed test case. Discuss larger changes before investing time in a patch. Project files are covered by [MPL-2.0](LICENSE); see [scope and notices](NOTICE.md). Submit only material you have permission to share under those terms. Keep existing attribution and identify third-party material. The maintainer decides which changes enter the official branch and releases.
