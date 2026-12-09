# ansible-playbook-analyzer

command example
```
python3 src/analyzer.py -r test-dir/requirements.yml -p test-dir/policy.yaml -o test-dir/result.json
```

```
usage: analyzer.py [-h] [-r REQUIREMENTS_FILE] [-d DOWNLOAD_PATH] [-o OUTPUT_FILE] [-p POLICY]

Ansible Collection Analyzer

optional arguments:
  -h, --help            show this help message and exit
  -r REQUIREMENTS_FILE, --requirements_file REQUIREMENTS_FILE
                        requirements file
  -d DOWNLOAD_PATH, --download_path DOWNLOAD_PATH
                        tmp dir to download the collections to.
  -o OUTPUT_FILE, --output_file OUTPUT_FILE
                        file to export result.
  -p POLICY, --policy POLICY
                        allow policy.
```

## Artifact verification

A collection is only evaluated against `allow_condition` / `allow_list` once the
identity in its `MANIFEST.json` is bound to the artifact that was installed.
Every other collection is reported `"valid": false`, and the reason is recorded
in its `verification` field.

| source type | verified when |
|---|---|
| `galaxy` | the artifact was downloaded from a Galaxy server configured for `ansible-galaxy` and its sha256 equals the hash that server published (`galaxy`) |
| `galaxy` with a `source:` server that is not configured | as for `file` / `url` |
| `file`, `url` | the artifact is byte-identical to the artifact a configured Galaxy server publishes for the same `namespace.name:version` (`galaxy_artifact_match`), or its sha256 is listed under `pinned_artifacts` in the policy (`policy_pin`) |
| `git`, `dir`, `subdirs` | never (no single artifact to hash) |

"Configured" means the Galaxy servers in the `ansible-galaxy` configuration
(`GALAXY_SERVER_LIST` / `GALAXY_SERVER`, by default `https://galaxy.ansible.com`).
A requirements file can name any URL as a collection's `source:`; a server
named only there is chosen by the input under analysis, so neither its hashes
nor its statistics are trusted.

In all cases the installed `MANIFEST.json` and `FILES.json` must be identical
to the ones in the hashed artifact. Galaxy statistics (`download_count`, etc.)
are attached only to artifacts that are proven to be the Galaxy artifact, so a
`policy_pin` artifact can pass only through `allow_list`.

Statistics are read from the Galaxy v3 collection endpoint
(`/api/v3/collections/<namespace>/<name>/`) on the configured Galaxy server
that published the artifact. `download_count` is the total across all versions of
the collection. Galaxy NG has no community score or surveys, so
`community_score` / `community_survey_count` are always empty and
`allow_condition` rules on them are never satisfied.
