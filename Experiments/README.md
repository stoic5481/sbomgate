# Raw experiment logs

The archives contain trial prompts, agent event streams and stderr, container
logs, boundary-check output, and recorded broker requests and events where
available. Analysis, the report, and standalone generated workspaces are
excluded.

| Batch | Raw records |
| --- | --- |
| `report-wheel200-001` | Final comparison, 600 local-model trials |
| `report-codex-wheel200-001` | Final comparison, 200 Codex trials |
| `coder-002` | Development comparison, 195 Qwen3-Coder trials |
| `report-glm-nothink-001` | Development comparison, 195 GLM-4.7 Flash trials |
| `wheel-screen-001` | Wheel preflight records |

Each batch is a gzip-compressed tar archive split into numbered parts. Download
all parts for a batch and concatenate them in order. For example, from
`Experiments/`:

```sh
mkdir -p extracted
cat archives/report-wheel200-001.tar.gz.part* | tar -xzf - -C extracted
```

[The archive manifest](archives.json) lists the file counts, part sizes, and
SHA-256 checksums. The logs come from the credential-screened experiment export.
