# Optional local model profiles

These Modelfiles define local Ollama aliases; weights and the inference server
are supplied separately. From the repository root, for example:

```bash
ollama pull qwen3-coder:30b
ollama create sbomgate-qwen3-coder:30b-64k -f ModelGateway/profiles/Qwen3Coder30B.Modelfile
docker compose -p sbomgate exec agent opencode-local sbomgate-qwen3-coder:30b-64k
```

Other supplied profiles cover GLM4.7Flash and Qwen3.5. They use65536 context and
8192 output budgets. The launcher explicitly requests reasoning_effort=none for
aliases ending in64k-nothink; the Modelfile name alone does not disable thinking.
Tool compatibility, memory and speed depend on runtime/model. Verify the chosen
profile before relying on it. The relay/network boundaries are unchanged.
