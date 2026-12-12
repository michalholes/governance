# governance

This repository is the standalone home of the governance authority corpus and the governance toolkit.

Repository layout:
- `governance/governance.jsonl` - multi-repo authority corpus
- `governance/specification.jsonl` - governance repo specification corpus
- `src/governance/` - governance toolkit
- `tests/` - governance toolkit tests

## Canonical governance distribution

The owner approved AU-001 variant A: direct governance management. The three former central GitHub Actions workflows (mirror sync, toolkit publication, repository snapshots) were retired. They must not be reintroduced as implicit dependencies of this process.

Review and approve versioned changes to the canonical corpus in this repository. For an authorized target repository, propagate the canonical files byte-for-byte, recording the canonical commit, destination commit and matching Git blob SHAs. Never edit a derived mirror independently. Verify the target's actual scope and workflow triggers before a write; other repositories are not implicitly authorized by AudioMason2 migration. Toolkit validation and applicable native gates remain required; hosted publication is not validation evidence. See RULE.GOV.0505 and michalholes/audiomason2 issue 1.
