#!/usr/bin/env python3
"""Model check the TLA+ models in this directory.

<Model>.tla is checked with its configurations <Model>/*.cfg: all models,
the models given or the configurations given. A configuration passes when TLC finds no error, or when it
finds the one its line "\\* Expect: <property>" names: an invariant, a
temporal property (the configuration must then list no other temporal
property, as TLC does not name the violated one) or "Deadlock". A line
"\\* Witness: <regex>" in addition requires a line of the counterexample to
match, so that the violation found is the intended one and not another one
of the same property. Configurations with a line "\\* Slow" are left out
unless --all is given or the configuration is named itself. Ctrl+C ends the run and
reports the configuration it interrupted with the last progress of TLC.

The models are kept without the translation of their PlusCal algorithm:
each is translated in a temporary copy, which is what TLC checks.

Needs pcal and tlc: nix develop .#tla -c tests/tla/check.py
The flake check "tla" runs it: nix build .#checks.x86_64-linux.tla
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

STATES = re.compile(r"([0-9,]+) distinct states found")
TTY = sys.stdout.isatty()


def annotation(cfg_text, key):
    """The value of the first line "\\* <key>: <value>", or None."""
    m = re.search(rf"^\\\* {key}: *(.*)$", cfg_text, re.M)
    return m.group(1).strip() if m else None


def temporal_properties(cfg_text):
    """Names declared under PROPERTY or PROPERTIES in a TLC configuration."""
    # Only a directive ends a list. A property name can be all capitals.
    directives = {
        "ACTION_CONSTRAINT", "ACTION_CONSTRAINTS", "CHECK_DEADLOCK",
        "CONSTANT", "CONSTANTS", "CONSTRAINT", "CONSTRAINTS", "INIT",
        "INVARIANT", "INVARIANTS", "NEXT", "SPECIFICATION", "SYMMETRY",
        "VIEW", "ALIAS", "POSTCONDITION",
    }
    names = []
    listing = False
    for line in cfg_text.splitlines():
        for word in line.partition("\\*")[0].split():
            if word in ("PROPERTY", "PROPERTIES"):
                listing = True
            elif word in directives:
                listing = False
            elif listing:
                names.append(word)
    return names


def found_expected(expect, cfg_text, out):
    """Whether TLC reported the violation the configuration expects."""
    if expect == "Deadlock":
        return "Deadlock reached" in out
    name = re.escape(expect)
    if re.search(rf"(Invariant|Property|property) {name} is violated", out):
        return True
    # TLC does not name a violated temporal property: it has to be the
    # only one listed.
    return (
        "Temporal properties were violated" in out
        and temporal_properties(cfg_text) == [expect]
    )


def run_passed(cfg_text, out, returncode):
    """Match the TLC exit status, diagnostic and optional witness together."""
    expect = annotation(cfg_text, "Expect")
    if not expect:
        return returncode == 0 and "No error has been found" in out

    # tlc2.output.EC.ExitStatus in the TLC 1.8.0 used by the flake.
    if expect == "Deadlock":
        status = 11
    elif expect in temporal_properties(cfg_text):
        status = 13
    else:
        status = 12
    if returncode != status or not found_expected(expect, cfg_text, out):
        return False

    witness = annotation(cfg_text, "Witness")
    return not witness or re.search(witness, out, re.M) is not None


class Run:
    """One TLC run, its output collected by a thread."""

    def __init__(self, cmd, cwd):
        self.lines = []
        # A session of its own: Ctrl+C reaches this script only, which
        # then ends TLC, instead of both at once.
        self.proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.proc.stdout:
            self.lines.append(line.rstrip("\n"))

    def states(self):
        for line in reversed(self.lines):
            m = STATES.search(line)
            if m:
                return m.group(1)
        return None

    def progress(self):
        for line in reversed(self.lines):
            if line.startswith("Progress"):
                return line
        return None

    def wait(self, timeout):
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return False
        self.reader.join()
        return True

    def stop(self):
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
            except ProcessLookupError:
                pass


def status(text):
    """What runs now, overwritten by its result."""
    if TTY:
        sys.stdout.write(f"\r{text}\x1b[K")
        sys.stdout.flush()


def report(text):
    if TTY:
        sys.stdout.write("\r\x1b[K")
    print(text, flush=True)


def translate(model, src):
    """Copy a model to src and translate its PlusCal algorithm there.

    The models are kept without the translation, which pcal writes into
    the model between its lines BEGIN TRANSLATION and END TRANSLATION.
    """
    copy = Path(src, f"{model}.tla")
    if copy.exists():
        return
    text = Path(f"{model}.tla").read_text()
    copy.write_text(text)
    if "--algorithm" not in text:
        return
    r = subprocess.run(
        ["pcal", "-nocfg", copy.name],
        cwd=src,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    if r.returncode:
        copy.unlink()
        print(r.stdout, end="")
        sys.exit(1)


def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "target",
        nargs="*",
        help="a model (<Model>, <Model>.tla or its directory) for all of "
        "its configurations, or one configuration <Model>/<Name>.cfg; "
        "relative to this directory or to the current one "
        "(default: all models)",
    )
    parser.add_argument(
        "-a",
        "--all",
        action="store_true",
        default=bool(os.environ.get("TLA_ALL")),
        help="run the slow configurations of the models as well "
        "(also: TLA_ALL=1)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        default=os.environ.get("TLC_WORKERS", "auto"),
        help="worker threads of TLC, a number or auto "
        "(default: $TLC_WORKERS or auto)",
    )
    return parser.parse_args()


def select(targets, run_slow):
    """The configurations to run, each with whether it is left out if slow.

    Called in this directory, with targets relative to it.
    """
    if not targets:
        targets = sorted(p.stem for p in Path(".").glob("*.tla"))
    selected = []
    unknown = []
    for target in targets:
        path = Path(target)
        if path.suffix == ".cfg" and path.is_file():
            selected.append((str(path), False))
            continue
        model = path.with_suffix("") if path.suffix == ".tla" else path
        if len(model.parts) == 1 and model.with_suffix(".tla").is_file():
            selected += [
                (str(cfg), not run_slow) for cfg in sorted(model.glob("*.cfg"))
            ]
        else:
            unknown.append(target)
    if unknown:
        sys.exit("no such model or configuration: " + ", ".join(unknown))
    return selected


def main():
    args = parse_args()
    # Targets are named relative to this directory or to the directory of
    # the caller.
    here = Path(__file__).resolve().parent
    targets = [
        str(p.relative_to(here)) if p.is_relative_to(here) else a
        for a, p in ((a, Path(a).resolve()) for a in args.target)
    ]
    os.chdir(here)
    cfgs = select(targets, args.all)
    # The JVM takes a quarter of the memory by default, too much for
    # several runs at once; TLC keeps what does not fit on disk.
    os.environ.setdefault("JAVA_TOOL_OPTIONS", "-Xmx1g")
    # SIGTERM ends the run the way Ctrl+C does
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    workers = args.workers

    total = len(cfgs)
    passed = failed = skipped = 0
    start = time.monotonic()

    def summary():
        print(
            f"{passed} passed, {failed} failed, {skipped} skipped of {total} "
            f"in {time.monotonic() - start:.0f} s"
        )

    with tempfile.TemporaryDirectory() as meta:
        # The translated copies of the models
        src = Path(meta, "src")
        src.mkdir()
        for i, (cfg, skip_slow) in enumerate(cfgs, 1):
            tag = f"[{i}/{total}] {cfg}"
            model = cfg.split("/", 1)[0]
            name = Path(cfg).stem
            cfg_text = Path(cfg).read_text()
            if skip_slow and re.search(r"^\\\* Slow", cfg_text, re.M):
                report(f"skip  {tag} (slow)")
                skipped += 1
                continue

            t0 = time.monotonic()
            run = None
            try:
                translate(model, src)
                run = Run(
                    cwd=src,
                    cmd=[
                        "tlc",
                        "-workers",
                        workers,
                        "-noGenerateSpecTE",
                        "-config",
                        str(Path(cfg).resolve()),
                        "-metadir",
                        f"{meta}/{model}-{name}",
                        f"{model}.tla",
                    ],
                )
                while not run.wait(1):
                    states = run.states()
                    status(
                        f"run   {tag} ({time.monotonic() - t0:.0f} s"
                        + (f", {states} states" if states else "")
                        + ")"
                    )
            except KeyboardInterrupt:
                if run:
                    run.stop()
                report(f"INTR  {tag} after {time.monotonic() - t0:.0f} s")
                if run and run.progress():
                    print(run.progress())
                summary()
                return 130

            secs = f"{time.monotonic() - t0:.0f} s"
            out = "\n".join(run.lines)
            states = run.states()
            expect = annotation(cfg_text, "Expect")
            if run_passed(cfg_text, out, run.proc.returncode):
                finding = f"finds {expect}, " if expect else ""
                report(f"pass  {tag} ({finding}{states} states, {secs})")
                passed += 1
            else:
                report(f"FAIL  {tag} (exit {run.proc.returncode}, {secs})")
                errors = [
                    line
                    for line in run.lines
                    if line.startswith("Error") or "violated" in line
                ]
                if errors:
                    print("\n".join(errors[:5]), flush=True)
                failed += 1

    summary()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
