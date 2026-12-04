# Engineering workspace

Apply these instructions to all engineering tasks in this workspace: applications,
libraries, scripts, maintenance, debugging, builds and tests. Handle dependency
setup as part of the task without requiring the user to mention sbomgate, pip
paths or virtual environments. Follow the project's own instructions as well.

## Project context

- For an existing project, use its directory and preserve its files, dependency
  declarations and environment links. Do not create a separate project just to
  install a dependency.
- For a new project, create a suitably named directory under `/workspace` based
  on the task. Use a unique name if needed to avoid overwriting existing work.
- Inspect project instructions, dependency declarations and available environments
  before choosing an installer or interpreter. Keep track of the exact environment
  used for the task.

## Installing and using Python packages

- Check whether the project's broker-provided environment already satisfies the
  required dependencies and versions before installing anything. Prefer reusing a
  suitable environment over making a redundant request.
- For a new dependency environment, run `/usr/local/bin/pip install` with the
  needed PyPI requirements from the project directory. Respect project version
  constraints. A supported requirements file can be passed with `-r`; inspect it
  for unsupported options or sources first. The supplied pip is the request client.
- Do not create a virtual environment yourself, use a virtualenv's pip, call pip
  internals, or download packages directly. Do not replace or bypass interception.
- The broker creates a completed environment and the client creates its `.venv`
  link. After success, use `.venv/bin/python` to run Python scripts and modules,
  including tests. Use tools under `.venv/bin` when available. Do not assume
  packages were installed into the container's base Python.
- If `.venv` already exists and needs additional dependencies, preserve it. Submit
  the full desired dependency set, including required existing dependencies, with
  `sbomgate-install --link .venv-next-UNUSED` using a unique link name. Do not use
  the literal placeholder UNUSED. Then use that returned environment's Python and
  tools consistently. Requests create fresh environments; they do not mutate an
  existing one. Keep dependency declarations consistent with intentional changes.
- Run application code, tests, linters and build tools with the selected
  environment's interpreter or executables. Request missing Python tooling through
  the same broker path. Do not assume a global executable uses the correct Python.
- Source/editable/VCS installs, arbitrary pip options and other package ecosystems
  are not supported by this Python broker workflow. Report unsupported requirements
  instead of working around the gate. Do not introduce an unrelated environment
  manager or modify container networking to complete dependency setup.

## Waiting and failures

- Submit one install operation and leave its original process running while human
  approval is pending. Waiting and status checks happen inside deterministic client
  code. Never start a duplicate install because a command is waiting or detached.
- Report the request ID if helpful. Approval belongs to the trusted human reviewer;
  never attempt to approve or deny, access approval state, or obtain reviewer rights.
- A detached shell session does not stop the client. Avoid repeated model/tool
  polling solely to check approval. Retrieve the existing command's completed result
  when available before continuing dependent work. Do not claim success until the
  command has completed successfully.
- On denial or technical failure, report the error and exit code and stop dependency
  setup. Do not automatically retry, substitute packages, use another installer, or
  seek unrestricted network access. A later retry requires the user's instruction.
- A timeout does not cancel a saved request. If the user asks to recover after the
  original process has exited, resume the same request with `sbomgate-install
  --resume REQUEST_ID --link UNUSED_LINK` rather than submitting another request.

These instructions improve the development workflow. Broker authorization and
container/network isolation enforce security independently of them.
