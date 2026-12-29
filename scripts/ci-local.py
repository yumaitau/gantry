#!/usr/bin/env python3
"""
Runs the steps of .github/workflows/ci.yml on this computer, for one commit, before it is pushed.

    scripts/ci-local.py [<commit>] [--job <name>]... [--work <folder>] [--clean]

It reads the workflow of that commit and runs the commands in it, in a fresh clone, so nothing has to be kept in step
by hand. A step that uses an action needs an entry in ACTIONS below: without one, this script fails.

It needs Docker with about 40 GB of room, Node.js, Rust, pdd-kit, cargo-audit, cargo-deny, trivy, syft, helm, kind,
shellcheck, and jq. Docker is the one that DOCKER_HOST or the current context names. Everything it makes there has a
name with "gantry-ci-local".

What is different from GitHub:
- Everything is built for the processor of this computer, also the image. GitHub has Intel/AMD, so on a Mac with Apple
  Silicon, what only goes wrong there is not found. "amd64" in the commands is replaced for this.
- The jobs "frontend" and "rust" run in Linux containers. The programs of the tests have line numbers, but nothing else
  for a debugger, because they would need over 50 GB.
- The proofs run on this computer itself, with the same version of the tools.
- Artifacts, caches, and signatures (attestations) belong to GitHub and are left out.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

TOP = Path(__file__).resolve().parent.parent
NAME = "gantry-ci-local"
VOLUMES = {"source": "/src", "target": "/target", "cargo": "/cargo"}


def text_of(command: list[str], **more) -> str:
    return subprocess.run(command, check=True, capture_output=True, text=True, **more).stdout.strip()


def read_yaml(path: Path) -> dict:
    try:
        import yaml

        return yaml.safe_load(path.read_text())
    except ImportError:
        # macOS has no YAML for Python, but it has Ruby.
        program = "puts JSON.generate(YAML.load(STDIN.read))"
        return json.loads(text_of(["ruby", "-ryaml", "-rjson", "-e", program], input=path.read_text()))


def nothing(why: str):
    return lambda job, options: why


def right_pdd_kit(job: "Job", command: str) -> str | None:
    """The tools are installed already. Another version could judge differently."""
    wanted = re.search(r"--version (\S+)", command)
    found = text_of(["pdd-kit", "--version"]).split()[-1]
    if not wanted or found != wanted[1]:
        raise SystemExit(f"pdd-kit is {found}, and the workflow has {wanted and wanted[1]}")
    return f"pdd-kit {found} is here already"


def build_image(job: "Job", options: dict) -> None:
    job.run(f"docker build -q -f '{options.get('file', './Dockerfile')}' -t '{options['tags']}' '{options['context']}'")


def scan_image(job: "Job", options: dict) -> None:
    unfixed = "--ignore-unfixed" if options.get("ignore-unfixed") else ""
    job.run(
        f"docker save '{options['image-ref']}' -o '{job.temp}/image.tar'\n"
        f"trivy image --quiet --input '{job.temp}/image.tar' --format {options['format']} {unfixed} "
        f"--exit-code {options['exit-code']} --severity {options['severity']}"
    )


def list_components(job: "Job", options: dict) -> None:
    job.run(
        f"docker save '{options['image']}' -o '{job.temp}/image.tar'\n"
        f"syft scan -q 'docker-archive:{job.temp}/image.tar' -o '{options['format']}={options['output-file']}'"
    )


# What each action is here: a reason to leave it out, or something that does the same.
ACTIONS = {
    "actions/checkout": nothing("every job uses the fresh clone"),
    "actions/setup-node": nothing("the container has this version; the proofs use the Node.js of this computer"),
    "actions/upload-artifact": nothing("belongs to GitHub; the jobs share the clone"),
    "actions/download-artifact": nothing("belongs to GitHub; the jobs share the clone"),
    "actions/attest-build-provenance": nothing("belongs to GitHub"),
    "Swatinem/rust-cache": nothing("a volume keeps what was built"),
    "dtolnay/rust-toolchain": nothing("the container has the newest stable version"),
    "taiki-e/install-action": nothing("the tools are installed on this computer"),
    "docker/setup-buildx-action": nothing("Docker has it"),
    "docker/build-push-action": build_image,
    "aquasecurity/trivy-action": scan_image,
    "anchore/sbom-action": list_components,
}
# Commands that install something for good on the machine of GitHub.
COMMANDS = {"Install PDD Kit CLI (pinned)": right_pdd_kit}


class Failed(Exception):
    pass


class Job:
    def __init__(self, name: str, about: dict, clone: Path, work: Path, env: dict[str, str], arch: str):
        self.name, self.about, self.clone, self.arch = name, about, clone, arch
        self.logs, self.temp = work / "logs" / name, work / "temp" / name
        self.env, self.container, self.log = env, None, None
        for folder in (self.logs, self.temp):
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)

    def image(self) -> str | None:
        if self.name == "rust":
            return "rust:bookworm"
        if self.name == "frontend":
            [node] = [it["with"]["node-version"] for it in self.about["steps"] if "setup-node" in it.get("uses", "")]
            return f"node:{node}-bookworm"
        return None

    def start_container(self, image: str) -> None:
        self.container = f"{NAME}-{self.name}"
        subprocess.run(["docker", "rm", "-f", self.container], capture_output=True, check=False)
        subprocess.run(["docker", "pull", "-q", image], capture_output=True, check=False)
        volumes = [f"--volume={NAME}-{name}:{place}" for name, place in VOLUMES.items()]
        variables = [f"--env={name}={value}" for name, value in self.env.items()]
        variables += ["--env=CARGO_TARGET_DIR=/target", "--env=CARGO_HOME=/cargo"]
        # The action that sets Rust up does this on GitHub. Without it, the builds need far more room.
        variables.append("--env=CARGO_INCREMENTAL=0")
        # With everything for a debugger, the programs of the tests take over 50 GB.
        variables.append("--env=CARGO_PROFILE_DEV_DEBUG=line-tables-only")
        # Linking the tests takes up to 4 GB each. With too many at once, Linux ends one of them.
        cores, memory = text_of(["docker", "info", "--format", "{{.NCPU}} {{.MemTotal}}"]).split()
        variables.append(f"--env=CARGO_BUILD_JOBS={max(1, min(int(cores), int(memory) // 4_000_000_000))}")
        text_of(["docker", "run", "-d", "--init", "--name", self.container, *volumes, *variables, image, "sleep", "infinity"])
        # As on GitHub, the commands do not run as root.
        prepare = (
            "id runner 2>/dev/null || useradd -m runner; chown runner /src /target /cargo; chown -R runner /src;"
            "! command -v rustup > /dev/null || rustup component add rustfmt clippy"
        )
        text_of(["docker", "exec", self.container, "bash", "-c", prepare])

    def run(self, command: str, folder: str = ".") -> None:
        # GitHub runs commands this way, without "pipefail".
        if self.container:
            shell = ["docker", "exec", "-i", "-u", "runner", "-w", f"/src/{folder}", self.container]
            shell += ["env", "PATH=/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin", "bash", "-e", "-s"]
            done = subprocess.run(shell, input=command, text=True, stdout=self.log, stderr=subprocess.STDOUT, check=False)
        else:
            script = self.temp / "step.sh"
            script.write_text(command)
            done = subprocess.run(
                ["bash", "-e", str(script)], cwd=self.clone / folder, env={**os.environ, **self.env},
                stdin=subprocess.DEVNULL, stdout=self.log, stderr=subprocess.STDOUT, check=False)
        if done.returncode != 0:
            raise Failed(f"exit {done.returncode}")

    def step(self, step: dict) -> str | None:
        """Does it, or says why not."""
        if "if" in step:
            return f"only on GitHub: {step['if']}"
        if "uses" in step:
            action = step["uses"].split("@")[0]
            if action not in ACTIONS:
                raise Failed(f"scripts/ci-local.py does not know {action}. Say in ACTIONS what it is here")
            return ACTIONS[action](self, step.get("with", {}))
        if step.get("name") in COMMANDS:
            return COMMANDS[step["name"]](self, step["run"])
        defaults = self.about.get("defaults", {}).get("run", {})
        command = step["run"]
        if not self.container:
            command = re.sub(r"/tmp\b", str(self.temp), command).replace("amd64", self.arch)
        self.run(command, step.get("working-directory", defaults.get("working-directory", ".")))
        return None

    def everything(self) -> bool:
        try:
            if image := self.image():
                self.start_container(image)
            for number, step in enumerate(self.about["steps"], 1):
                title = step.get("name") or step.get("uses", "").split("@")[0]
                path, started = self.logs / f"{number:02}.log", time.time()
                with path.open("w") as self.log:
                    try:
                        why_not = self.step(step)
                    except (Failed, SystemExit, subprocess.CalledProcessError, OSError) as error:
                        self.log.flush()
                        end = "\n".join(path.read_text(errors="replace").splitlines()[-40:])
                        say(f"FAILED   {self.name}: {title}: {error}\n{end}\n         all of it: {path}")
                        return False
                took = f"{time.time() - started:.0f} s"
                say(f"left out {self.name}: {title} ({why_not})" if why_not else f"passed   {self.name}: {title}, {took}")
            return True
        finally:
            if self.container:
                subprocess.run(["docker", "rm", "-f", self.container], capture_output=True, check=False)


speaking = threading.Lock()


def say(text: str) -> None:
    with speaking:
        print(text, flush=True)


def fresh_clone(commit: str, work: Path) -> Path:
    clone = work / "clone"
    shutil.rmtree(clone, ignore_errors=True)
    text_of(["git", "clone", "-q", "--no-checkout", str(TOP), str(clone)])
    text_of(["git", "checkout", "-q", "--detach", commit], cwd=clone)
    # The containers have their own copy: Docker may run in a virtual machine that does not see this folder. It must not
    # have anything from the commit before, and what a stopped run left behind can still hold on to it.
    left = text_of(["docker", "ps", "-aq", "--filter", f"name=^{NAME}-"]).split()
    if left:
        text_of(["docker", "rm", "-f", *left])
    text_of(["docker", "volume", "rm", "-f", f"{NAME}-source"])
    pack = subprocess.Popen(["tar", "-C", str(clone), "-cf", "-", "."], stdout=subprocess.PIPE, env={**os.environ, "COPYFILE_DISABLE": "1"})
    unpack = ["docker", "run", "--rm", "-i", f"--volume={NAME}-source:/src", "rust:bookworm", "tar", "-C", "/src", "-xf", "-"]
    text_of(unpack, stdin=pack.stdout)
    if pack.wait() != 0:
        raise SystemExit("the clone could not be copied")
    return clone


def clean(work: Path) -> None:
    subprocess.run(["docker", "volume", "rm", "-f", *(f"{NAME}-{name}" for name in VOLUMES)], check=False)
    subprocess.run(["docker", "rmi", "-f", "gantry:ci-smoke", "gantry:ci-install"], capture_output=True, check=False)
    # Only what this script made: somebody can have named a folder with other things in it.
    for name in ("clone", "logs", "temp"):
        shutil.rmtree(work / name, ignore_errors=True)
    if work.is_dir() and not any(work.iterdir()):
        work.rmdir()
    shutil.rmtree(Path.home() / f".{NAME}", ignore_errors=True)


def main() -> int:
    options = argparse.ArgumentParser(description=(__doc__ or "").strip().split("\n")[0])
    options.add_argument("commit", nargs="?", default="HEAD")
    options.add_argument("--job", action="append", help="only this one, without those that it needs (rust needs frontend)")
    options.add_argument("--work", type=Path, default=TOP.parent / f".{NAME}", help="folder for the clone and the logs")
    options.add_argument("--clean", action="store_true", help="remove everything that this script keeps, and stop")
    options = options.parse_args()
    options.work = Path(os.path.abspath(options.work))
    # The names in Docker are the same whatever the folder is. Nothing deletes this file, so all look at the same one.
    only_one = (Path.home() / f".{NAME}.lock").open("w")
    try:
        fcntl.flock(only_one, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another run is not finished yet") from None
    if options.clean:
        clean(options.work)
        return 0

    commit = text_of(["git", "rev-parse", "--verify", f"{options.commit}^{{commit}}"], cwd=TOP)
    if text_of(["git", "status", "--porcelain"], cwd=TOP):
        say("What is not committed is not tested.")
    arch = text_of(["docker", "version", "--format", "{{.Server.Arch}}"])
    say(f"{commit}, Linux on {arch}, started {time.strftime('%H:%M')}")
    options.work.mkdir(exist_ok=True)
    # The account of the proofs wants a folder that nobody else can write to, also not to those above it.
    private = Path.home() / f".{NAME}"
    private.mkdir(mode=0o700, exist_ok=True)
    clone = fresh_clone(commit, options.work)
    workflow = read_yaml(clone / ".github/workflows/ci.yml")

    env = {name: str(value) for name, value in workflow.get("env", {}).items()}
    jobs = workflow["jobs"]
    wanted = options.job or list(jobs)
    if unknown := [name for name in wanted if name not in jobs]:
        raise SystemExit(f"the workflow has no job {', '.join(unknown)}")

    results: dict[str, bool] = {}
    ended = {name: threading.Event() for name in wanted}

    def work_on(name: str) -> None:
        try:
            needs = jobs[name].get("needs", [])
            needs = [it for it in ([needs] if isinstance(needs, str) else needs) if it in ended]
            for other in needs:
                ended[other].wait()
            if not all(results[other] for other in needs):
                say(f"left out {name}: it needs {', '.join(it for it in needs if not results[it])}")
                results[name] = False
                return
            target = private / name
            target.mkdir(mode=0o700, exist_ok=True)
            job = Job(name, jobs[name], clone, options.work, {**env, "CARGO_TARGET_DIR": str(target)}, arch)
            results[name] = job.everything()
        finally:
            results.setdefault(name, False)
            ended[name].set()

    threads = [threading.Thread(target=work_on, args=(name,)) for name in wanted]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    failed = [name for name in wanted if not results[name]]
    say(f"{commit}: " + (f"FAILED: {', '.join(failed)}" if failed else f"passed: {', '.join(wanted)}") + f", {time.strftime('%H:%M')}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
