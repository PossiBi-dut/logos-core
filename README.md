# LOGOS Core v0.4.1 · Developer Preview

Core follows the LOGOS v0.4.1 release line. This preview contains the standalone Python core, not the full LOGOS distribution.

**A local, versioned record for agents that need to correct themselves across sessions.**  
[中文说明](README.zh-CN.md) · [How it works](docs/design.md) · [Reproduce a case](CONTRIBUTING.md)

A museum assistant remembers a promise. It remembers a print, a visitor, and the day the gallery reopens. **It has the parties backwards.** What should the next session see after the mistake is corrected? What should a reviewer see when checking the original decision?

LOGOS Core keeps both answers. A normal read returns the corrected record; a historical read can reproduce the earlier version. A stale write cannot quietly replace the correction. The caller supplies the evidence and decides what it means.

## Try the handover

From the repository root, with Python 3.14 on a POSIX system with `fcntl`, SQLite and UTF-8 filenames:

```sh
python3 -I -B demo.py
PYTHONPATH=src python3 -s -B -m unittest discover -s tests -v
```

No package installation, model, API key, network, Git history or account is needed. The demo creates a temporary store using a fictional museum template, opens it from a second session, and discards it after verification. It does **not** read an existing agent directory. The code is tested from a source checkout, not as an installed wheel.

```text
1 / Draft:      The visitor owes the museum a print when the gallery reopens.
2 / Corrected:  The museum owes the visitor a print when the gallery reopens.
3 / History:    revision 1 is still readable; revision 2 cites the voucher.
4 / Conflict:   the stale writer cannot overwrite revision 2.
5 / Isolation:  a different relationship cannot read the entry.
PASS: verified the local history. No model or network used.
```

[Read the example](demo.py). The change is explicit, not an LLM guessing which version is true. To exercise a different case, change the two statements and the voucher together, then rerun both commands.

## What the tests establish

| Question | Where to look |
| --- | --- |
| Can the writer revise an entry while retaining a specific source version? | [Entry and receipt tests](tests/test_changes_b1.py) |
| Can two edits race without silently losing an update? | [Concurrent and stale writes](tests/test_changes_b1.py) |
| Can a read-only caller publish or read private state through the tested APIs? | [Role and relationship checks](tests/test_standalone.py) |
| Can a proposal change a protected policy on its own? | [Owner review](tests/test_standalone.py) |
| Can a verified backup preserve current and historical reads? | [Detached inventory and restore](tests/test_standalone.py) |

These are deterministic library tests with synthetic records, **not** user counts, a model benchmark, or proof that an agent will use the right memory. We welcome independent reproductions, especially counterexamples.

## Scope and status

This is a development preview of the standalone Python core. It contains Markdown assets, versioned entries, evidence references, an SQLite read projection, context assembly, local review and backup helpers. It does not include a hosted service, a model, a production host adapter, an external evidence archive, or anyone's personal history.

**Use only synthetic data.** A trusted application binds each caller; the library is not an authentication service or process sandbox. Corrections do not erase earlier versions, and stores and backups are not encrypted by the library. Do not expose raw Python objects to untrusted clients. See [trust and data boundaries](docs/design.md#trust-and-data-boundaries).

## License

[Mozilla Public License 2.0](LICENSE) · [Scope and notices](NOTICE.md). The license covers the project files in this distribution, including the synthetic templates. It does not automatically apply to independent records created with the library.
