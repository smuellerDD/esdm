{
  description = "ESDM testing/development flake";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:

    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
    in
    flake-utils.lib.eachSystem systems (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        lib = pkgs.lib;

        kernelDebug = false;
        kernelFips = true;
        # The one kernel booted with fips=1, which takes an image rebuilt with
        # the module certificates (see baseModule); nixpkgs tests that here.
        fipsKernel = "latest";
        debugEsdm = false;
        startEsdm = false;
        startCompat = false;

        baseModule =
          {
            kernel,
            fips,
            lib,
            config,
            pkgs,
            ...
          }:
          {
            boot.kernelPackages = kernel;

            boot.kernelModules = [
              "jitterentropy_rng"
              "esdm_es"
            ];
            boot.kernelParams = lib.optional fips "fips=1";
            boot.extraModulePackages = [ config.boot.kernelPackages.esdm_es.out ];

            # fips=1 loads only modules with a verified signature, and nixpkgs
            # leaves their certificates to us: rebuild the image over the tree.
            system.systemBuilderCommands = lib.mkIf fips (
              let
                target =
                  if pkgs.stdenv.hostPlatform.isAarch64 then
                    "vmlinuz.efi"
                  else
                    config.boot.kernelPackages.kernel.target;
                finalKernel = config.boot.kernelPackages.rebuildImage {
                  inherit target;
                  inherit (config.system) modulesTree;
                };
              in
              lib.mkAfter ''
                ln -sf -- ${lib.escapeShellArg "${finalKernel}/${target}"} $out/kernel
              ''
            );

            users.motd = ''
               _____ ____  ____  __  __   _____ _____ ____ _____  __     ____  __
              | ____/ ___||  _ \|  \/  | |_   _| ____/ ___|_   _| \ \   / /  \/  |
              |  _| \___ \| | | | |\/| |   | | |  _| \___ \ | |    \ \ / /| |\/| |
              | |___ ___) | |_| | |  | |   | | | |___ ___) || |     \ V / | |  | |
              |_____|____/|____/|_|  |_|   |_| |_____|____/ |_|      \_/  |_|  |_|
            ''
            + lib.optionalString (startEsdm) ''

              ESDM is already started via systemd. Disable again if necessary.
            ''
            + lib.optionalString (startCompat) ''

              ESDM compat services already started via systemd. Disable again if necessary.
            ''
            + ''

            '';

            users.users.root.initialPassword = "root";
            services.getty.autologinUser = lib.mkForce "root";

            services.esdm = {
              enable = startEsdm;
              enableLinuxCompatServices = startCompat;
              package = self.packages.${system}.esdm;
            };

            environment.systemPackages = with pkgs; [
              htop
              mc
              tmux
              vim
              self.packages.${system}.esdm
              gdb
              sp800-90b-entropyassessment
            ];

            console.keyMap = "de";
          };

        mkLiveSystem =
          { kernel, esdm }:
          nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              {
                _module.args.kernel = kernel;
                # Boots the stock image, without the module certificates
                _module.args.fips = false;
              }
              baseModule
              (
                {
                  lib,
                  config,
                  ...
                }:
                {
                  imports = [
                    "${pkgs.path}/nixos/modules/installer/cd-dvd/installation-cd-minimal.nix"
                  ];
                  isoImage = {
                    isoName = "esdm-live.iso";
                    volumeID = "CUSTOM_LIVE";
                  };
                }
              )
            ];
          };

        addEsdmToKernel = lpself: lpsuper: {
          kernel = lpsuper.kernel.override {
            # Keep nixpkgs' own patches (bridge-stp-helper, request-key-helper
            # and fixes such as 6.1's c23-compat-libbpf), override replaces the
            # list rather than appending to it.
            kernelPatches =
              lpsuper.kernel.kernelPatches
              ++ lpself.callPackage ./kernel/esdm_es/kernelPatches.nix { inherit (lpsuper) kernel; }
              ++ lib.optionals kernelFips (
                lpself.callPackage ./kernel/esdm_es/fipsConfig.nix { inherit (lpsuper) kernel; }
              )
              ++ lib.optionals kernelDebug (lpself.callPackage ./kernel/esdm_es/debug.nix { })
              ++ lpself.callPackage ./kernel/esdm_es/drbg.nix { inherit (lpsuper) kernel; };
          };
          esdm_es = lpself.callPackage ./kernel/esdm_es { };
          esdm_cdev = lpself.callPackage ./kernel/esdm_cdev { };
        };

        # 6.1 is the first kernel version supported by ESDM.
        minKernel = {
          major = 6;
          minor = 1;
        };

        # The stock (unpatched) kernel package sets of nixpkgs, enumerated like
        # jitterentropy-library does: the numbered linuxKernel.packages sets
        # plus linux_testing, the flavored variants (hardened, zen, ...) are of
        # no interest. tryEval guards the sets that do not evaluate on the
        # current system and the end-of-life aliases that throw. Restricted to
        # the versions ESDM supports (>= minKernel), linux_testing always
        # included. Keyed by the suffix used for the generated outputs, e.g.
        # linux_6_18 -> "6_18" -> live_6_18-<system> / esdm_es_6_18,
        # linux_testing -> "testing". The rolling "latest" alias is added on top.
        stockKernels =
          let
            usable =
              ps:
              let
                r = builtins.tryEval (lib.isAttrs ps && ps ? kernel && lib.isDerivation ps.kernel);
              in
              r.success && r.value;

            supported =
              name:
              let
                m = builtins.match "linux_([0-9]+)_([0-9]+)" name;
                major = lib.toInt (builtins.elemAt m 0);
                minor = lib.toInt (builtins.elemAt m 1);
              in
              name == "linux_testing"
              || (
                m != null && (major > minKernel.major || (major == minKernel.major && minor >= minKernel.minor))
              );

            sets = lib.filterAttrs (name: ps: supported name && usable ps) pkgs.linuxKernel.packages;
          in
          lib.mapAttrs' (name: ps: lib.nameValuePair (lib.removePrefix "linux_" name) ps) sets
          // {
            latest = pkgs.linuxPackages_latest;
          };

        # The same kernels with the esdm_es patches applied.
        kernels = lib.mapAttrs (name: lp: lp.extend addEsdmToKernel) stockKernels;

        # VM check of the eBPF entropy sources: the ESDM server (built with
        # es_sched_ebpf/es_irq_ebpf) must load the eBPF programs and report
        # both sources as available on every supported kernel. The check
        # deliberately runs on the stock (unpatched) kernel - not requiring
        # kernel patches is the point of the eBPF entropy sources.
        mkEbpfCheck =
          kernel:
          let
            esdm-ebpf = self.packages.${system}.esdm-ebpf;
          in
          pkgs.testers.nixosTest {
            name = "eBPF entropy source test";

            nodes.machine =
              { ... }:
              {
                boot.kernelPackages = kernel;

                # The test framework forces clocksource=acpi_pm, which has no
                # vDSO: every clock read traps to the hypervisor and the eBPF
                # sources' high-resolution-timer probe fails on the read latency
                # alone, disabling them before they load. The TSC is vDSO-backed
                # and is what these sources time against on bare metal, so it is
                # also the more faithful thing to measure. mkAfter puts this
                # last, where the final clocksource= wins.
                boot.kernelParams = lib.mkAfter [ "clocksource=tsc" ];

                environment.systemPackages = [ esdm-ebpf ];

                virtualisation = {
                  memorySize = 2048;
                  cores = 4;
                };
              };

            # Note, esdm-tool prints the status through the ESDM logger
            # which writes to stderr.
            testScript = ''
              machine.wait_for_unit("multi-user.target")
              # Trace level (-v past LOGGER_TRACE, the increment saturates)
              # logs one line per fetch that brought events, which is what
              # the fetch rate is measured with below.
              machine.succeed(
                  "${esdm-ebpf}/bin/esdm-server -f --pid /run/esdm-server.pid "
                  "-vvvvvvvvvv >/tmp/esdm.log 2>&1 & echo started"
              )
              machine.wait_until_succeeds(
                  "${esdm-ebpf}/bin/esdm-tool -s 2>&1 | grep -q SchedulerEBPF", 60
              )

              # The libbpf the sources actually loaded against decides which
              # program constructs are available to them, so it is reported.
              machine.succeed("grep -q 'using libbpf v' /tmp/esdm.log")
              machine.succeed(
                  "${esdm-ebpf}/bin/esdm-tool -s 2>&1 | grep -q InterruptEBPF"
              )

              # The programs have to load and attach on the stock kernel ...
              for source in ["SchedulerEBPF", "InterruptEBPF"]:
                  machine.wait_until_succeeds(
                      f"${esdm-ebpf}/bin/esdm-tool -s 2>&1 | grep -A6 '^ {source} (ID' "
                      "| grep -q 'eBPF programs loaded: true'", 60
                  )

              # ... and the collected events have to reach the conditioning
              # pool. Three digits distinguishes a real drain from a stray event
              # trickling in. Only the scheduler source is credited - the
              # interrupt source is built with an entropy rate of 0.
              machine.wait_until_succeeds(
                  "${esdm-ebpf}/bin/esdm-tool -s 2>&1 | grep -A2 '^ SchedulerEBPF (ID' "
                  "| grep -qE 'Available entropy: [1-9][0-9][0-9]'", 60
              )

              # Fetching entropy must not ramp the accounting past what the
              # conditioning pool can deliver, but must still reach a full
              # digest: one output block costs a digest plus the SP800-90C
              # oversampling surcharge, so capping at the digest alone would
              # clip the surcharge and leave it stuck below.
              machine.wait_until_succeeds(
                  "${esdm-ebpf}/bin/esdm-tool -s 2>&1 | grep -A2 '^ SchedulerEBPF (ID' "
                  "| grep -q 'Available entropy: 512'", 60
              )

              def avail():
                  return int(machine.succeed(
                      "${esdm-ebpf}/bin/esdm-tool -s 2>&1 "
                      "| grep -A2 '^ SchedulerEBPF (ID' "
                      "| sed -n 's/.*Available entropy: //p'"
                  ))

              peak = avail()
              for _ in range(20):
                  machine.succeed(
                      "${esdm-ebpf}/bin/esdm-tool --use-pr -r 32 >/dev/null 2>&1 || true"
                  )
                  peak = max(peak, avail())
              print(f"peak available entropy of the eBPF pool: {peak} bits")
              # The pool is a SHA-512 state and holds at most one digest of
              # entropy (SP800-90B section 3.1.5.1 table 1).
              assert peak <= 512, (
                  f"available entropy reached {peak} bits, more than the "
                  "conditioning pool can hold - the ingest credits events whose "
                  "entropy the pool has no capacity for"
              )

              # Once the pool holds everything one extraction can deliver the
              # monitor stops asking, so the hand-over has to go quiet - the
              # point of fetching on demand rather than being streamed at. A
              # monitor draining unconditionally produces ~220 batches in this
              # window on this VM, an idle demand-driven one a handful.
              def fetches():
                  return int(machine.succeed(
                      "grep -c 'SchedulerEBPF ES: fetched' /tmp/esdm.log || true"
                  ))

              before = fetches()
              machine.sleep(30)
              fetched = fetches() - before
              print(f"fetches while idle: {fetched} in 30s")
              assert fetched < 40, (
                  f"{fetched} fetches in 30s while the pool was full - the "
                  "server is reading the ring buffer instead of leaving the "
                  "events in it until it needs them"
              )

              # Unloading the sources has to erase the raw samples. User space
              # clears the collection buffers; the ring buffer - the one it
              # cannot write itself - is overwritten by the wipe program. The
              # message below is logged only once the filler has covered the
              # whole ring, so it reports load, run and wrap-around.
              machine.succeed("kill -TERM $(cat /run/esdm-server.pid)")
              for source in ["SchedulerEBPF", "InterruptEBPF"]:
                  machine.wait_until_succeeds(
                      f"grep -q '{source} ES: ring buffer erased' /tmp/esdm.log", 30
                  )
              for complaint in [
                  "ring buffer erased over",
                  "cannot run the ring buffer wipe",
                  "cannot clear the per-CPU state map",
                  "does not support BPF syscall programs",
              ]:
                  machine.fail(f"grep -q '{complaint}' /tmp/esdm.log")
            '';
          };

        # End-to-end raw entropy measurement of the eBPF scheduler source:
        # esdm-ebpf-collect gathers unconditioned time stamps in the VM and the
        # analysis scripts drive the NIST SP800-90B non-IID estimator over them.
        # This tests the measurement tooling, NOT a validation grade assessment
        # - a claim must be measured on the deployment environment, which a qemu
        # VM is not (see tests/es_ebpf_testing/README.md), so nothing is
        # asserted about the magnitude. Single kernel on purpose: the estimator
        # dominates the run time and nothing here is kernel specific.
        mkEbpfRawCheck =
          kernel:
          let
            esdm-ebpf = self.packages.${system}.esdm-ebpf;

            # The estimator is named explicitly rather than put on $PATH: a run
            # that silently picked up some other ea_non_iid would be
            # indistinguishable from the CI stub used elsewhere.
            eaNonIid = "${pkgs.sp800-90b-entropyassessment}/bin/ea_non_iid";

            # The example scripts live next to the collector and are what this
            # check drives - the pipeline is only worth testing as the tooling
            # a user would actually run.
            tools = lib.cleanSource ./tests/es_ebpf_testing;

            # Deltas to collect from the one CPU this assesses - the CPUs are
            # separate noise sources, so a collection is never split across
            # them. The estimator warns below 1,000,000 samples, which is the
            # count a real assessment starts at.
            events = 1000000;

            # The collection takes the events of one CPU out of a machine of
            # this width, so a wider VM would starve it.
            cores = 2;


          in
          pkgs.testers.nixosTest {
            name = "eBPF raw entropy measurement with SP800-90B assessment";

            nodes.machine =
              { ... }:
              {
                boot.kernelPackages = kernel;

                environment.systemPackages = [ esdm-ebpf ];

                virtualisation = {
                  memorySize = 4096;
                  inherit cores;
                  # The raw records are 32 bytes each and the per-CPU delta
                  # files add another byte per delta on top.
                  diskSize = 4096;
                };
              };

            testScript = ''
              import re

              machine.wait_for_unit("multi-user.target")

              # The scheduler source only observes events that happen, and an
              # idle VM switches a few hundred times per second - stress-ng's
              # context switch stressor reaches the requested count in seconds
              # instead of hours. The store path rather than a bare name:
              # systemd-run resolves against its own PATH, not a login shell's.
              machine.succeed(
                  "systemd-run --unit=esdm-load --collect "
                  "${pkgs.stress-ng}/bin/stress-ng "
                  "--switch ${toString cores} --timeout 600s"
              )

              # Raw sampling is a code path none of the entropy source tests
              # take, and one the eBPF verifier has to accept. The example
              # script drives it: collect one CPU, push the deltas through
              # esdm-extractlsb and assess both bit widths.
              out = machine.succeed(
                  "EA_NON_IID=${eaNonIid} "
                  "${tools}/analyze_non_iid.sh --source sched --cpu 0 "
                  "--events ${toString events} /tmp/ea-out 2>&1",
                  timeout=3600,
              )
              print(out)

              # The script passes the estimator's output through. Reaching
              # this without an estimate means the collection was not
              # something ea_non_iid could assess.
              m = re.search(
                  r"min\(H_original,[^)]*\)\s*:\s*(\d+(?:\.\d+)?)", out
              )
              assert m, "analyze_non_iid.sh produced no min-entropy estimate"

              # The magnitude is a property of this VM, not of the code, so it
              # is reported rather than asserted on - only the range is.
              h = float(m.group(1))
              assert 0.0 <= h <= 8.0, f"min-entropy out of range: {h}"
              print(f"per-event min-entropy (8 LSB) on this VM: {h} bits")

              machine.succeed("systemctl stop esdm-load.service")

              # analyze_restart.sh is deliberately not run here. ea_restart
              # takes nothing but a 1,000,000 sample matrix, which is 1000
              # loads of the eBPF programs plus 1000 collections - far beyond
              # what a check should spend, and anything smaller it rejects
              # outright rather than assesses. It stays example tooling.
            '';
          };

        # The esdm package credits the interrupt and scheduler ES with nothing,
        # so it seeds fully whatever esdm_es delivers. These credit one of
        # them each (only one may be), for mkCheck to show the module's
        # entropy is credited.
        esdmCreditingKernelEs =
          source:
          self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-credit-${source}";
            mesonFlags =
              (builtins.filter (
                x: !(lib.hasInfix "es_irq_entropy_rate" x || lib.hasInfix "es_sched_entropy_rate" x)
              ) prev.mesonFlags)
              ++ [
                "-Des_irq_entropy_rate=${if source == "irq" then "256" else "0"}"
                "-Des_sched_entropy_rate=${if source == "sched" then "256" else "0"}"
              ];
          });

        mkCheck =
          name: kernel:
          let
            fips = name == fipsKernel;
            esdm-irq = esdmCreditingKernelEs "irq";
            esdm-sched = esdmCreditingKernelEs "sched";

            # tests/kernel-seeder: its end-to-end part needs root and is
            # skipped in the sandbox of a build, so it runs here. The test
            # needs nothing but the C library.
            kernelSeederTester = pkgs.runCommandCC "esdm-kernel-seeder-tester" { } ''
              mkdir -p $out/bin
              $CC -Wall -Wextra -Werror -O2 -o $out/bin/kernel_seeder_tester \
                ${./tests/kernel-seeder/kernel_seeder_test.c}
            '';
          in
          pkgs.testers.nixosTest {
            name = "basic test with esdm-tool";

            nodes.machine =
              { ... }:
              {
                imports = [
                  (
                    { ... }:
                    {
                      _module.args.kernel = kernel;
                      _module.args.fips = fips;
                    }
                  )
                  baseModule
                  (
                    { lib, pkgs, ... }:
                    {
                      # baseModule leaves the daemon disabled (startEsdm =
                      # false) for the interactive live images; the check must
                      # actually run it, otherwise there is nothing to test.
                      services.esdm.enable = lib.mkForce true;
                      services.esdm.enableLinuxCompatServices = lib.mkForce true;

                      # Make the startup-hang regression harness (and a Python
                      # to run it) available inside the VM so the check can
                      # execute it instead of letting it rot.
                      environment.systemPackages = [
                        pkgs.python3
                        pkgs.jq
                      ];
                      environment.etc."esdm-startup-loop.py".source = ./tests/startup/esdm_startup_loop.py;

                      boot.kernelParams = [
                        "kmemleak=on"
                        "page_owner=on"
                        "log_buf_len=32M"
                      ];

                      virtualisation = {
                        efi.OVMF = pkgs.OVMFFull.fd;
                        useEFIBoot = true;
                        tpm = {
                          enable = true;
                        };
                        memorySize = 2048;
                        cores = 10;
                        qemu.options = [
                          "-smbios type=1,uuid=2715dd9b-5684-4eeb-ae88-a62bb4232563"
                        ];
                      };
                    }
                  )
                ];
              };

            testScript = ''
              machine.wait_for_unit("multi-user.target")

              # The kernel entropy-source module (irq/sched hooks) must load.
              machine.succeed("test -c /dev/esdm_es")

              # The daemon must come up and reach a fully-seeded DRNG. This is
              # the code path that the irq/sched deferred-logging deadlock fix
              # (commit c428c59) and the reinit locking work touch, so a
              # regression here should fail the check rather than pass silently.
              machine.wait_for_unit("esdm-server.service")
              machine.succeed("esdm-tool --wait-until-seeded 60")
              machine.succeed("esdm-tool --is-fully-seeded")
              machine.succeed("esdm-tool --status")

              ${lib.optionalString fips ''
                # The unit hardening must leave fips=1 visible to the server
                machine.succeed(
                    "esdm-tool --status-json | "
                    "jq -e '.standards_compliance | index(\"FIPS 140\")'"
                )
              ''}

              # Draw random data over the RPC interface; 32 bytes are printed
              # hex-encoded, so expect at least 64 characters back.
              out = machine.succeed("esdm-tool --get-random 32").strip()
              assert len(out) >= 64, f"short random output: {out!r}"

              # Linux-compat frontends: /dev/random is served by the CUSE
              # daemon once the compat target is up.
              machine.wait_for_unit("esdm-linux-compat.target")
              machine.succeed("test \"$(head -c 32 /dev/random | wc -c)\" = 32")

              # A clean shutdown must not deadlock or leak (kmemleak is on).
              machine.succeed("systemctl stop esdm-server.service")

              # The service credits the kernel ES with nothing, so it seeds
              # whether esdm_es delivers or not. A server crediting one of
              # them in turn has to see that source report credited entropy.
              # 128 bits net of the FIPS oversampling are some 800 events at
              # the module's OSR of 3, after the 1024 of its startup health
              # test - little even for an idle VM, so the timeout is only
              # generous. The socket units go too, so the server binds the
              # paths itself.
              machine.succeed(
                  "systemctl stop esdm-server-priv.socket esdm-server-unpriv.socket"
              )
              for source, esdm in [
                  ("Interrupt", "${esdm-irq}"),
                  ("Scheduler", "${esdm-sched}"),
              ]:
                  machine.succeed(
                      f"{esdm}/bin/esdm-server -f >/tmp/esdm-{source}.log 2>&1 "
                      f"& echo $! >/tmp/esdm-{source}.pid"
                  )
                  machine.wait_until_succeeds(
                      f"{esdm}/bin/esdm-tool --status-json | jq -e "
                      f"'.entropy_sources[] | select(.name == \"{source}\") "
                      "| .available_entropy >= 128'",
                      timeout=600,
                  )
                  machine.succeed(f"kill $(cat /tmp/esdm-{source}.pid)")
                  machine.wait_until_fails(
                      f"kill -0 $(cat /tmp/esdm-{source}.pid)", timeout=30
                  )

              # Now exercise the dedicated startup-hang regression harness
              # against the same binary. It repeatedly starts esdm-server in the
              # foreground, waits for the operational marker, fetches entropy
              # over RPC and checks for a clean SIGTERM shutdown - the exact
              # start/seed/teardown cycle the irq/sched deadlock fix touched.
              # The systemd instance is stopped above so the RPC sockets are
              # free for the harness to bind.
              server = machine.succeed("command -v esdm-server").strip()
              tool = machine.succeed("command -v esdm-tool").strip()
              machine.succeed(
                  f"python3 /etc/esdm-startup-loop.py --iterations 25 "
                  f"--binary {server} --tool {tool} --stop-on-failure"
              )

              # The kernel entropy feeder end to end: the test starts a
              # server and esdm-kernel-seeder, which has to report entropy
              # handed to the kernel and to end on SIGTERM. First through
              # the CUSE daemon of /dev/random, as the units run it, then
              # with the daemons stopped through the kernel's device. An
              # exit code of 77 is the test skipping this part.
              seeder = machine.succeed("command -v esdm-kernel-seeder").strip()
              feed = (
                  f"ESDM_SERVER={server} ESDM_KERNEL_SEEDER={seeder} "
                  "${kernelSeederTester}/bin/kernel_seeder_tester"
              )
              print(machine.succeed(feed))
              machine.succeed("systemctl stop esdm-linux-compat.target")
              print(machine.succeed(feed))
            '';
          };

        # The ESDM's EGD compatibility interface, exercised by a real consumer:
        # GnuPG through libgcrypt, rebuilt with --enable-random=egd so the EGD
        # is its ONLY entropy gathering module. libgcrypt then log_fatal()s as
        # soon as it cannot reach the socket, leaving no kernel RNG to paper
        # over a broken implementation - see the negative control at the end.
        # Defined once rather than per kernel: nothing here is kernel specific.
        mkEgdCheck =
          let
            esdm = self.packages.${system}.esdm;

            # Must agree with the ListenStream= of esdm-server-egd.socket,
            # i.e. with the esdm-server-egd-socket-path meson option, as
            # libgcrypt gets the path compiled in.
            egdSocket = "/run/esdm-egd.socket";

            libgcryptEgd = pkgs.libgcrypt.overrideAttrs (old: {
              configureFlags = old.configureFlags ++ [
                "--enable-random=egd"
                "--with-egd-socket=${egdSocket}"
              ];

              # The test suite draws random numbers, which this build can only
              # do through an EGD - and there is none in the build sandbox.
              doCheck = false;
            });

            # Only gnupg's own libgcrypt is swapped, so the rest of the
            # closure keeps the regular one and this stays a cheap rebuild.
            gnupgEgd = (pkgs.gnupg.override { libgcrypt = libgcryptEgd; }).overrideAttrs (_: {
              # Same reason as above - gnupg's test suite generates keys.
              doCheck = false;
            });

            gpgHome = "/root/gnupg-egd";
            gpg = "GNUPGHOME=${gpgHome} ${gnupgEgd}/bin/gpg --batch --no-tty";
          in
          pkgs.testers.nixosTest {
            name = "EGD interface serving GnuPG/libgcrypt";

            nodes.machine =
              { ... }:
              {
                services.esdm = {
                  enable = true;
                  # Not needed here - this check is about the EGD socket, and
                  # the CUSE daemons would only add startup surface.
                  enableLinuxCompatServices = false;
                  package = esdm;
                };

                # The EGD interface is opt-in: esdm-server.service only orders
                # itself after this socket unit, so enabling the unit is what
                # turns the interface on. This one line is the entire
                # administrative step the check is meant to cover.
                systemd.sockets."esdm-server-egd".wantedBy = [ "sockets.target" ];

                environment.systemPackages = [
                  esdm
                  gnupgEgd
                ];

                virtualisation = {
                  memorySize = 2048;
                  cores = 2;
                };
              };

            testScript = ''
              machine.wait_for_unit("multi-user.target")

              # The socket unit creates the socket, the server picks the
              # descriptor up during its startup.
              machine.wait_for_unit("esdm-server-egd.socket")
              machine.wait_for_unit("esdm-server.service")
              machine.succeed("test -S ${egdSocket}")

              # Distinguish "systemd created the socket" from "the ESDM serves
              # it": only the latter logs this.
              machine.wait_until_succeeds(
                  "journalctl -b -u esdm-server.service | grep -q 'EGD server: serving'", 30
              )
              machine.succeed("esdm-tool --wait-until-seeded 60")

              # Guard against testing the wrong libgcrypt: a gpg linked against
              # the stock one would happily pass everything below without ever
              # touching the EGD socket.
              machine.succeed(
                  "ldd ${gnupgEgd}/bin/gpg | grep -q '${libgcryptEgd.lib}'"
              )

              machine.succeed("mkdir -p ${gpgHome} && chmod 700 ${gpgHome}")

              # Raw output of libgcrypt's CSPRNG, which can only be seeded
              # through the ESDM here. Level 2 is GCRY_VERY_STRONG_RANDOM.
              out = machine.succeed(
                  "${gpg} --gen-random 2 32 | wc -c"
              ).strip()
              assert out == "32", f"gpg --gen-random returned {out} bytes"

              # Two consecutive draws must differ - a stuck or all-zero
              # response would satisfy the length check above.
              first = machine.succeed("${gpg} --gen-random 2 32 | base64 -w0").strip()
              second = machine.succeed("${gpg} --gen-random 2 32 | base64 -w0").strip()
              assert first != second, "gpg returned identical random data twice"

              # A request larger than the 255 byte cap of a single EGD transfer,
              # so the client has to issue several of them.
              out = machine.succeed("${gpg} --gen-random 2 4096 | wc -c").strip()
              assert out == "4096", f"gpg --gen-random returned {out} bytes"

              # The real thing: key generation consumes entropy through the
              # same path and is what a consumer actually does. The key is
              # generated with an empty passphrase, so no pinentry is
              # involved. (Single quoted Python strings here - an apostrophe
              # pair would end the Nix string this script lives in.)
              machine.succeed(
                  '${gpg} --pinentry-mode loopback --passphrase "" '
                  '--quick-generate-key "ESDM EGD test <egd@example.com>" '
                  'default default never'
              )
              machine.succeed("${gpg} --list-keys egd@example.com")

              # Encrypt/decrypt round trip on top of that key.
              machine.succeed(
                  'echo "entropy from the ESDM" | ${gpg} --yes --armor '
                  '--recipient egd@example.com --encrypt > /root/msg.asc'
              )
              out = machine.succeed(
                  "${gpg} --yes --decrypt /root/msg.asc"
              ).strip()
              assert out == "entropy from the ESDM", f"decryption returned {out!r}"

              # Negative control: without the EGD interface the same gpg must
              # fail. Both units have to go - stopping only the server would
              # leave systemd listening with nobody accepting, making clients
              # wait rather than fail. The socket file stays behind (systemd's
              # RemoveOnStop= defaults to no), but with nobody listening the
              # connect is refused, which is what libgcrypt trips over.
              machine.succeed("systemctl stop esdm-server-egd.socket esdm-server.service")
              machine.fail("${gpg} --gen-random 2 32 > /dev/null")

              # ... and it recovers once the interface is back, which also
              # covers the descriptor handover on a restart.
              machine.succeed("systemctl start esdm-server-egd.socket")
              machine.succeed("systemctl start esdm-server.service")
              machine.wait_until_succeeds(
                  "journalctl -b -u esdm-server.service | grep -q 'EGD server: serving'", 30
              )
              out = machine.succeed("${gpg} --gen-random 2 32 | wc -c").strip()
              assert out == "32", f"gpg --gen-random returned {out} bytes after restart"
            '';
          };

        # OpenSSH served through the EGD OpenSSL RAND provider, with the
        # emphasis on sshd's pre-authentication child: its seccomp filter kills
        # socket, connect, sendto and recvfrom. Serving it requires the EGD
        # client to connect at allocation time - while OpenSSL loads the
        # provider, before the child confines itself - and to then use
        # read/write rather than send/recv. The key exchanges are exercised
        # individually: curve25519 and sntrup761 live inside OpenSSH, while
        # ecdh-sha2-nistp256 and dh-group14-sha256 draw through libcrypto.
        mkEgdOpensshCheck =
          let
            esdm = self.packages.${system}.esdm;
            egdSocket = "/run/esdm-egd.socket";

            # Pin OpenSSL's DRBG and its seed source to the EGD provider.
            # Merely activating it would leave the choice to OpenSSL, and a
            # fallback to the default provider would make this check vacuous -
            # which is what the control at the end rules out.
            egdConf = pkgs.writeTextFile {
              name = "openssl-esdm-egd.cnf";
              text = ''
                openssl_conf = openssl_init

                [openssl_init]
                providers = provider_sect
                random = random_sect

                [provider_sect]
                esdm = esdm_sect
                default = default_sect

                [default_sect]
                activate = 1

                [esdm_sect]
                activate = 1
                module = ${esdm}/lib/libesdm-egd-provider.so
                egd_socket = ${egdSocket}

                [random_sect]
                random = CTR-DRBG
                properties = provider=esdm-egd
                seed = SEED-SRC
                seed_properties = provider=esdm-egd
              '';
            };

            kexAlgorithms = [
              "sntrup761x25519-sha512@openssh.com"
              "curve25519-sha256"
              "ecdh-sha2-nistp256"
              "diffie-hellman-group14-sha256"
            ];
          in
          pkgs.testers.nixosTest {
            name = "OpenSSH with the ESDM EGD OpenSSL provider";

            nodes.machine =
              { ... }:
              {
                services.esdm = {
                  enable = true;
                  enableLinuxCompatServices = false;
                  package = esdm;
                };

                systemd.sockets."esdm-server-egd".wantedBy = [ "sockets.target" ];

                services.openssh = {
                  enable = true;
                  settings = {
                    PermitRootLogin = "prohibit-password";
                    LogLevel = "DEBUG1";
                    KexAlgorithms = kexAlgorithms;
                  };
                };

                # sshd and its host key generation draw from the ESDM. Only
                # the server side is wired up here - the client is pointed at
                # the provider per command below, so the two can be told
                # apart.
                systemd.services.sshd.environment.OPENSSL_CONF = "${egdConf}";
                systemd.services.sshd-keygen.environment.OPENSSL_CONF = "${egdConf}";
                # OpenSSH exits unless RAND_status() says ready, which the
                # provider does only once the ESDM is seeded.
                systemd.services.sshd.requires = [ "esdm-wait-until-fully-seeded.service" ];
                systemd.services.sshd.after = [ "esdm-wait-until-fully-seeded.service" ];
                systemd.services.sshd-keygen.requires = [ "esdm-wait-until-fully-seeded.service" ];
                systemd.services.sshd-keygen.after = [ "esdm-wait-until-fully-seeded.service" ];

                environment.systemPackages = [
                  esdm
                  pkgs.openssl.bin
                ];

                virtualisation = {
                  memorySize = 2048;
                  cores = 2;
                };
              };

            testScript = ''
              machine.wait_for_unit("esdm-server-egd.socket")
              machine.wait_for_unit("esdm-server.service")
              machine.wait_until_succeeds(
                  "journalctl -b -u esdm-server.service | grep -q 'EGD server: serving'", 30
              )
              machine.succeed("esdm-tool --wait-until-seeded 60")
              machine.succeed("OPENSSL_CONF=${egdConf} openssl rand -out /dev/null 32")

              # The host keys were generated by sshd-keygen through the
              # provider - the RSA one goes through libcrypto's RAND.
              machine.wait_for_unit("sshd.service")
              machine.wait_for_open_port(22)
              machine.succeed("test -s /etc/ssh/ssh_host_rsa_key")
              machine.succeed("test -s /etc/ssh/ssh_host_ed25519_key")

              machine.succeed("mkdir -p /root/.ssh && chmod 700 /root/.ssh")
              machine.succeed(
                  'OPENSSL_CONF=${egdConf} ssh-keygen -t ed25519 -N "" -f /root/.ssh/id_ed25519'
              )
              pubkey = machine.succeed("cat /root/.ssh/id_ed25519.pub").strip()
              machine.succeed(f"echo '{pubkey}' > /root/.ssh/authorized_keys")
              machine.succeed("chmod 600 /root/.ssh/authorized_keys")

              # -n: the client must not read the standard input it inherits
              # from the test driver's shell. Reading it, it hung now and then
              # after the session had ended, waiting on input that never
              # comes.
              opts = (
                  "-n -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
                  "-o IdentitiesOnly=yes -i /root/.ssh/id_ed25519"
              )
              kex_algorithms = ${builtins.toJSON kexAlgorithms}

              # Both ends drawing from the ESDM.
              for kex in kex_algorithms:
                  out = machine.succeed(
                      f"OPENSSL_CONF=${egdConf} ssh {opts} -o KexAlgorithms={kex} "
                      f"root@localhost 'echo ok'"
                  ).strip()
                  assert out == "ok", f"{kex}: unexpected ssh output {out!r}"

              # The same with a plain client, so that only the server side -
              # and with it the sandboxed pre-auth child - is on the ESDM.
              for kex in kex_algorithms:
                  out = machine.succeed(
                      f"ssh {opts} -o KexAlgorithms={kex} root@localhost 'echo ok'"
                  ).strip()
                  assert out == "ok", f"{kex}: unexpected ssh output {out!r}"

              # Nothing was killed by the seccomp filter on the way. This is
              # the assertion that would catch a client reaching for a
              # forbidden syscall inside the sandbox - a lazily opened
              # connection, or send/recv instead of write/read.
              machine.fail("journalctl -b | grep -iE 'sigsys|type=1326'")

              # Control: the sessions above really were served by the ESDM.
              # With it stopped the pinned provider has no source left, so a
              # plain client must now fail to connect - the failure can only
              # come from the server side.
              machine.succeed(
                  "systemctl stop esdm-server-egd.socket esdm-server-priv.socket "
                  "esdm-server-unpriv.socket esdm-server.service"
              )
              machine.fail("OPENSSL_CONF=${egdConf} openssl rand -out /dev/null 32")
              machine.fail(
                  f"ssh {opts} -o KexAlgorithms=ecdh-sha2-nistp256 "
                  "root@localhost 'echo unreachable'"
              )

              # ... and it comes back with the ESDM, which also exercises the
              # provider against a daemon that was restarted underneath it.
              machine.succeed("systemctl start esdm-server-egd.socket")
              machine.succeed("systemctl start esdm-server.service")
              machine.wait_until_succeeds(
                  "journalctl -b -u esdm-server.service | grep -q 'EGD server: serving'", 30
              )
              machine.succeed("esdm-tool --wait-until-seeded 60")
              # sshd died on the connection without the ESDM; its restart
              # waits for esdm-wait-until-fully-seeded.
              machine.wait_for_unit("sshd.service")
              machine.wait_for_open_port(22)
              out = machine.succeed(
                  f"ssh {opts} -o KexAlgorithms=ecdh-sha2-nistp256 "
                  "root@localhost 'echo recovered'"
              ).strip()
              assert out == "recovered", f"unexpected ssh output: {out!r}"
            '';
          };


        # The esdm_cdev kernel module: /dev/esdm_random, /dev/esdm_urandom and
        # /proc/esdm served by the ESDM over its EGD socket. On the stock
        # kernels - the module needs no kernel patches -, one check per kernel
        # like the live_* and ebpf_* ones: the per kernel builds below only
        # show that it compiles there, this that it works there.
        # VM check of the system events the kernel module esdm_es reports to
        # the ESDM (ESDM_ES_EVENTS): the module built without any entropy
        # source, which needs no kernel patch and so runs on the stock
        # kernels, an ESDM server reading its events, and a suspend to idle
        # that the RTC ends. The server has to log the suspend and the resume
        # and reseed its DRNGs after the resume. A VM generation change cannot
        # be provoked from inside the guest: tests/esdm/esdm_es_events_test.c
        # covers what the server does with it.
        mkEsdmEsEventsCheck =
          kernel:
          let
            esdm = self.packages.${system}.esdm;
          in
          pkgs.testers.nixosTest {
            name = "esdm_es system events";

            nodes.machine =
              { config, ... }:
              {
                boot.kernelPackages = kernel;
                boot.extraModulePackages = [
                  (config.boot.kernelPackages.callPackage ./kernel/esdm_es {
                    buildIrq = false;
                    buildSched = false;
                  })
                ];
                # Before the server starts, which opens the device once
                boot.kernelModules = [ "esdm_es" ];

                services.esdm = {
                  enable = true;
                  enableLinuxCompatServices = false;
                  package = esdm;
                };

                environment.systemPackages = [
                  esdm
                  pkgs.jq
                  pkgs.util-linux
                ];

                virtualisation = {
                  memorySize = 2048;
                  cores = 2;
                };
              };

            testScript = ''
              def generations():
                  out = machine.succeed(
                      "esdm-tool --drng-status-json | jq '[.[] | select(.type != \"prediction resistance\") | .seed_generation] | add'"
                  )
                  return int(out.strip())

              def logged(what):
                  machine.wait_until_succeeds(
                      f"journalctl -b -u esdm-server.service | grep -q 'Kernel reports {what}'",
                      60,
                  )

              machine.wait_for_unit("multi-user.target")
              machine.wait_for_unit("esdm-server.service")

              # The module without entropy sources, and the device it serves
              machine.succeed("lsmod | grep -q '^esdm_es '")
              machine.succeed("dmesg | grep -q 'reporting system events only'")
              machine.succeed("test -c /dev/esdm_es")
              machine.succeed("esdm-tool --wait-until-seeded 60")

              # Nothing reported so far
              machine.fail(
                  "journalctl -b -u esdm-server.service | grep -q 'Kernel reports'"
              )
              before = generations()

              # Suspend to idle, ended by the RTC after 3 seconds. The exit
              # status does not count: a wakeup that arrives while the
              # system still suspends aborts the suspend, which rtcwake
              # reports as a write error - the kernel announced the suspend
              # and the resume all the same, which is what is checked.
              machine.execute("rtcwake -m freeze -s 3")

              logged("suspend")
              logged("resume")

              # The resume has every DRNG reseed before its next output
              machine.succeed("esdm-tool -r 32 >/dev/null")
              machine.wait_until_succeeds("true", 5)
              after = generations()
              assert after > before, f"no reseed after the resume: {before} -> {after}"

              # The server still serves
              machine.succeed("esdm-tool --is-fully-seeded")
            '';
          };

        mkEsdmCdevCheck =
          kernel:
          let
            esdm = self.packages.${system}.esdm;
            # The checks of tests/esdm_cdev, one subcommand each, installed
            # with the ESDM by its option esdm-cdev-check. The ones running
            # in the background are stopped by pkill -f 'esdm-cdev-check
            # [b]lock' and the like, which matches their command line only:
            # the brackets keep the pattern from matching one that holds the
            # pattern itself, such as that of a shell running pkill.
            check = "${esdm}/bin/esdm-cdev-check";
          in
          pkgs.testers.nixosTest {
            name = "esdm_cdev character devices";

            nodes.machine =
              { config, ... }:
              {
                boot.kernelPackages = kernel;
                boot.extraModulePackages = [
                  (config.boot.kernelPackages.callPackage ./kernel/esdm_cdev { })
                ];

                services.esdm = {
                  enable = true;
                  enableLinuxCompatServices = false;
                  package = esdm;
                };

                # The module talks to the EGD socket, which is opt-in.
                systemd.sockets."esdm-server-egd".wantedBy = [ "sockets.target" ];

                environment.systemPackages = [ esdm ];

                virtualisation = {
                  memorySize = 2048;
                  cores = 2;
                };
              };

            testScript = ''
              import re
              import time

              esdm_units = (
                  "esdm-server-egd.socket esdm-server-priv.socket "
                  "esdm-server-unpriv.socket esdm-server.service"
              )

              def bounded(cmd, limit):
                  start = time.monotonic()
                  out = machine.succeed(cmd)
                  took = time.monotonic() - start
                  assert took < limit, f"{cmd} took {took:.1f} s"
                  return out

              machine.wait_for_unit("multi-user.target")
              machine.wait_for_unit("esdm-server-egd.socket")
              machine.wait_for_unit("esdm-server.service")
              machine.wait_until_succeeds(
                  "journalctl -b -u esdm-server.service | grep -q 'EGD server: serving'", 30
              )
              machine.succeed("esdm-tool --wait-until-seeded 60")

              with subtest("devices and proc files with the ESDM running"):
                  machine.succeed("modprobe esdm_cdev")
                  for dev in ["esdm_random", "esdm_urandom", "esdm_pr"]:
                      machine.succeed(f"test -c /dev/{dev}")
                      mode = machine.succeed(f"stat -c %a /dev/{dev}").strip()
                      assert mode == "666", f"/dev/{dev} has mode {mode}"
                  # The kernel's own devices stay as they are
                  machine.succeed("test \"$(stat -c %t:%T /dev/urandom)\" = 1:9")
                  machine.succeed("test \"$(stat -c %t:%T /dev/random)\" = 1:8")
                  print(machine.succeed("cat /proc/esdm/status"))

              with subtest("reads, poll, O_NONBLOCK, O_SYNC and writes"):
                  machine.succeed("${check} reads")
                  machine.succeed("${check} reads sync")
                  machine.succeed("${check} nonblock")
                  machine.succeed("${check} poll")
                  machine.succeed("${check} pr")
                  machine.succeed("${check} writes")

              with subtest("throughput, informational"):
                  # Logged, never asserted on: the VM shares its host with
                  # whatever else runs there. Whether it runs with KVM, and
                  # the figures with the clocksource the test framework pins,
                  # acpi_pm - every read of it traps to QEMU, as it has no
                  # vDSO - and with kvm-clock, which a KVM guest runs with
                  # otherwise.
                  print("virtualization: " + machine.succeed("systemd-detect-virt || true"))
                  print(machine.succeed("${check} throughput"))
                  cs = "/sys/devices/system/clocksource/clocksource0"
                  pinned = machine.succeed(f"cat {cs}/current_clocksource").strip()
                  if "kvm-clock" in machine.succeed(f"cat {cs}/available_clocksource"):
                      machine.succeed(f"echo kvm-clock > {cs}/current_clocksource")
                      print(machine.succeed("${check} throughput"))
                      machine.succeed(f"echo {pinned} > {cs}/current_clocksource")

              with subtest("/proc/esdm"):
                  machine.succeed("${check} proc")

              with subtest("ioctls as root, as nobody and without CAP_SYS_ADMIN"):
                  machine.succeed("${check} ioctl-priv")
                  machine.succeed(
                      "setpriv --reuid=nobody --regid=nogroup --clear-groups "
                      "--inh-caps=-all ${check} ioctl-unpriv"
                  )
                  machine.succeed(
                      "setpriv --bounding-set=-sys_admin --inh-caps=-sys_admin "
                      "${check} ioctl-unpriv"
                  )
                  # As root, as meson test runs it there: the check gives up
                  # CAP_SYS_ADMIN itself
                  machine.succeed("${check} ioctl-unpriv")

              with subtest("writers whose data does not come keep nobody waiting"):
                  machine.succeed("timeout 60 ${check} stalled-writers")

              with subtest("reconnect after a restart of the ESDM"):
                  machine.succeed(
                      "nohup ${check} loop /dev/esdm_urandom 20 > /tmp/loop.log 2>&1 &"
                  )
                  machine.sleep(3)
                  machine.succeed("systemctl restart esdm-server.service")
                  machine.wait_until_succeeds("grep -q 'loop reads' /tmp/loop.log", 90)
                  print(machine.succeed("cat /tmp/loop.log"))
                  machine.succeed("grep -q 'errors=0' /tmp/loop.log")
                  machine.wait_until_succeeds(
                      "grep -q '^Library version' /proc/esdm/status", 60
                  )
                  machine.succeed("${check} proc")

              with subtest("unloading is refused while a reader blocks"):
                  # A frozen ESDM keeps the reader waiting for its answer
                  machine.succeed("systemctl kill -s SIGSTOP esdm-server.service")
                  machine.succeed(
                      "nohup ${check} block /dev/esdm_random > /tmp/block.log 2>&1 &"
                  )
                  machine.wait_until_succeeds("grep -q blocking /tmp/block.log", 30)
                  machine.sleep(1)
                  machine.fail("rmmod esdm_cdev")
                  machine.succeed("systemctl kill -s SIGCONT esdm-server.service")
                  machine.succeed("pkill -f 'esdm-cdev-check [b]lock'")
                  machine.wait_until_fails("pgrep -f 'esdm-cdev-check [b]lock'", 30)
                  machine.wait_until_succeeds(
                      "grep -q '^Library version' /proc/esdm/status", 60
                  )

              with subtest("the ESDM unreachable: nothing served from elsewhere"):
                  # The RPC sockets as well: they activate the server, which an
                  # RPC client such as the kernel seeder would bring back - and
                  # the EGD socket refuses to start next to a running service.
                  machine.succeed(f"systemctl stop {esdm_units}")
                  bounded("${check} unreachable", 60)
                  machine.succeed("dmesg | grep -q 'esdm_cdev: cannot connect to the ESDM'")

              with subtest("loading with the ESDM stopped returns at once"):
                  machine.succeed("rmmod esdm_cdev")
                  bounded("modprobe esdm_cdev", 10)
                  machine.succeed("test -c /dev/esdm_random")
                  bounded("${check} unreachable", 60)

              with subtest("the ESDM comes back"):
                  machine.succeed(f"systemctl start {esdm_units}")
                  machine.wait_until_succeeds(
                      "grep -q '^Library version' /proc/esdm/status", 60
                  )
                  machine.succeed("${check} reads")
                  machine.succeed("${check} ioctl-priv")

              with subtest("a restart of an ESDM serving its EGD socket itself"):
                  # Without socket activation nobody listens while it is
                  # down: /dev/esdm_urandom fails, /dev/esdm_random waits.
                  def manual_esdm():
                      machine.succeed(
                          "nohup ${esdm}/bin/esdm-server -f "
                          "--egd_socket /run/esdm-egd.socket "
                          "> /tmp/esdm-manual.log 2>&1 & "
                          "echo $! > /tmp/esdm-manual.pid"
                      )
                      machine.wait_until_succeeds("${check} nonblock", 60)

                  def manual_esdm_stop():
                      machine.succeed("kill $(cat /tmp/esdm-manual.pid)")
                      machine.wait_until_fails("kill -0 $(cat /tmp/esdm-manual.pid)", 30)

                  machine.succeed(f"systemctl stop {esdm_units}")
                  manual_esdm()
                  machine.succeed(
                      "nohup ${check} loop /dev/esdm_random 30 > /tmp/loop2.log 2>&1 &"
                  )
                  machine.sleep(3)
                  manual_esdm_stop()
                  bounded("${check} unreachable", 60)
                  manual_esdm()
                  machine.wait_until_succeeds("grep -q 'loop reads' /tmp/loop2.log", 90)
                  print(machine.succeed("cat /tmp/loop2.log"))
                  machine.succeed("grep -q 'errors=0' /tmp/loop2.log")
                  manual_esdm_stop()
                  machine.succeed(f"systemctl start {esdm_units}")
                  machine.wait_until_succeeds(
                      "grep -q '^Library version' /proc/esdm/status", 60
                  )

              # The module against the fake EGD server of esdm-cdev-check, for
              # what the ESDM cannot be made to do: see its fake-egd command.
              def fake_egd(mode, params=""):
                  machine.succeed("rmmod esdm_cdev")
                  machine.succeed("rm -f /tmp/fake-egd.log")
                  machine.succeed(
                      "nohup ${check} fake-egd /run/fake-egd.socket "
                      f"/tmp/fake-egd.log {mode} > /dev/null 2>&1 &"
                  )
                  machine.wait_until_succeeds("grep -q listening /tmp/fake-egd.log", 30)
                  machine.succeed(
                      f"modprobe esdm_cdev egd_socket=/run/fake-egd.socket {params}"
                  )

              def real_egd():
                  machine.succeed("rmmod esdm_cdev")
                  machine.succeed("pkill -f 'esdm-cdev-check [f]ake-egd'")
                  machine.succeed("modprobe esdm_cdev")

              with subtest("an ESDM that accepts but does not answer is backed off from"):
                  fake_egd("mute", "timeout_ms=200")
                  machine.succeed("${check} backoff /tmp/fake-egd.log 8")
                  real_egd()

              with subtest("RNDADDENTROPY credits once all of the data is in, writes never"):
                  fake_egd("notop")
                  machine.succeed("${check} addentropy /tmp/fake-egd.log")
                  machine.succeed("${check} write-notop /tmp/fake-egd.log")
                  real_egd()

              with subtest("RNDADDENTROPY credits only the connection that took the data"):
                  fake_egd("restart")
                  machine.succeed("${check} addentropy-restart /tmp/fake-egd.log")
                  real_egd()

              with subtest("RNDADDTOENTCNT is not carried out twice for a signal"):
                  fake_egd("notop")
                  machine.succeed("${check} addtoentcnt-signal /tmp/fake-egd.log")
                  real_egd()

              with subtest("poll() reports what a read does of an ESDM not operational"):
                  fake_egd("notop")
                  # The watcher, kicked at load, learned the state
                  machine.sleep(1)
                  machine.succeed("${check} poll-notop")
                  real_egd()

              with subtest("reads of an ESDM not operational wait, until a signal"):
                  fake_egd("notop")
                  machine.succeed("timeout 60 ${check} block-notop /tmp/fake-egd.log")
                  real_egd()

              with subtest("/proc/esdm of an ESDM not operational"):
                  fake_egd("notop")
                  machine.succeed("${check} proc-notop")
                  real_egd()

              with subtest("unloading once the reader is gone"):
                  machine.succeed(
                      "nohup ${check} block /dev/esdm_urandom > /tmp/block2.log 2>&1 &"
                  )
                  machine.wait_until_succeeds("grep -q blocking /tmp/block2.log", 30)
                  machine.fail("rmmod esdm_cdev")
                  machine.succeed("pkill -f 'esdm-cdev-check [b]lock'")
                  machine.wait_until_fails("pgrep -f 'esdm-cdev-check [b]lock'", 30)
                  machine.succeed("rmmod esdm_cdev")
                  machine.fail("test -e /dev/esdm_random")
                  machine.fail("test -e /dev/esdm_pr")
                  machine.fail("test -e /proc/esdm")

              with subtest("no oops, BUG or WARN"):
                  kmsg = machine.succeed("dmesg")
                  # Anchored: WARN() and lockdep start the line with it, the
                  # CPU vulnerability banners of some runners ("RETBleed:
                  # WARNING: ...") carry it after their prefix.
                  splat = re.search(r"^\[[ \d.]+\] (BUG|WARNING):", kmsg, re.M)
                  assert not splat, f"dmesg holds {splat[1]}:\n{kmsg}"
                  for bad in ["Oops", "Call Trace", "general protection",
                              "[esdm_cdev] enqueued on deprecated workqueue"]:
                      assert bad not in kmsg, f"dmesg holds {bad}:\n{kmsg}"
            '';
          };

        # What doc/typst/Makefile runs: drawio-headless is drawio under
        # xvfb-run, which works in the sandbox.
        # python3 runs doc/tools/check_palette.py, qrencode draws the QR
        # codes of the poster, R the plots. typst carries the packages the
        # sources import, as the sandbox cannot fetch them.
        docTools = [
          pkgs.drawio-headless
          pkgs.gnumake
          pkgs.graphviz
          pkgs.plantuml
          pkgs.python3
          pkgs.qrencode
          pkgs.R
          (pkgs.typst.withPackages (p: [ p.acrostiche_0_7_0 ]))
        ];
        # What make diff runs on top: it extracts the old version with git
        # archive, doc/tools/typstdiff.py merges both.
        docDiffTools = [
          pkgs.git
          pkgs.gnutar
        ];
        # Only these fonts and the ones typst carries (DejaVu Sans Mono), so
        # that a build looks the same everywhere: Source Serif 4, Source Sans 3
        # and Source Code Pro of the design document, the slides, the figures
        # and the plots - their static OpenType fonts, typst renders the
        # weights of variable ones wrong -, STIX Two Math of the formulas,
        # Font Awesome Free for the symbols. Liberation Sans is there for
        # PlantUML alone, which measures its texts with it; the figures name
        # Source Sans 3 (see the PlantUML rule of doc/typst/Makefile).
        docFontDirs = [
          "${pkgs.source-serif}/share/fonts/opentype"
          "${pkgs.stix-two}/share/fonts/opentype"
          "${pkgs.source-sans}/share/fonts/opentype"
          "${pkgs.source-code-pro}/share/fonts/opentype"
          "${pkgs.liberation_ttf}/share/fonts"
          "${pkgs.font-awesome}/share/fonts/opentype"
        ];
        docFontEnv = ''
          export TYPST_FONT_PATHS="${lib.concatStringsSep ":" docFontDirs}"
          export TYPST_IGNORE_SYSTEM_FONTS=true
          export FONTCONFIG_FILE="${pkgs.makeFontsConf { fontDirectories = docFontDirs; }}"
        '';
        docEnv = ''
          export HOME="$TMPDIR"
          export XDG_CACHE_HOME="$TMPDIR"
          export SOURCE_DATE_EPOCH="${toString self.lastModified}"
          export DRAWIO=drawio
          ${docFontEnv}
        '';

        # The compliant configurations of the design document (chapter
        # Compliant Configurations), each with the meson options the chapter
        # names for it. The package esdm-config-<name> builds one with
        # warnings as errors and runs the meson test suite, the check
        # config_<name> is that package, and the workflow Nix runs each check
        # as a job. A configuration documented there gets an entry here.
        #
        # A configuration is built with configurationBuildFlags, the flags
        # of its entry and the meson defaults otherwise: no flag of the
        # package esdm is inherited. That package selects the ChaCha20 DRNG
        # of Botan and entropy rates of its own, which no configuration of
        # the chapter documents. The defaults give the builtin crypto backend
        # with the SP 800-90A Hash DRBG with SHA-512.
        complianceConfigurations = {
          # SP 800-90C without the FIPS 140 mode
          sp80090c = [ "-Dsp80090c=true" ] ++ sp80090cEntropyRates;

          # SP 800-90C and FIPS 140-3. The FIPS mode is entered at runtime,
          # by a kernel booted with fips=1: not in the sandbox of a build.
          fips140 = [ "-Dfips140=true" ] ++ sp80090cEntropyRates;

          # NTG.1, the Jitter RNG in its NTG.1 mode: the worked example NTG.1
          # of the chapter
          ntg1-jent = [ "-Des_jent_ntg1=enabled" ] ++ ntg1EntropyRates;

          # DRG.3
          drg3 = [ "-Dais2031_drg3=true" ];

          # DRG.3 seeded by the Jitter RNG in its NTG.1 mode: the worked
          # example DRG.3 of the chapter
          drg3-ntg1-jent = [
            "-Dais2031_drg3=true"
            "-Des_jent_ntg1=enabled"
          ]
          ++ ntg1EntropyRates;

          # DRG.4: only a physical source credited, the CPU - the worked
          # example DRG.4 of the chapter. The rates of the hwrand and the
          # TPM 2.0 entropy sources are 0 by default.
          drg4 = [
            "-Dais2031_drg4=true"
            "-Des_irq_entropy_rate=0"
            "-Des_sched_entropy_rate=0"
            "-Des_irq_ebpf_entropy_rate=0"
            "-Des_sched_ebpf_entropy_rate=0"
            "-Des_jent_entropy_rate=0"
            "-Des_jent_kernel_entropy_rate=0"
            "-Des_kernel_entropy_rate=0"
            "-Des_cpu_entropy_rate=256"
          ];
        };

        # The entropy rates of the SP 800-90C configuration: an entropy
        # source without a validation to SP 800-90B is credited with no
        # entropy. The checks take the Jitter RNG as the validated entropy
        # source - the sandbox of a build has no other one that delivers
        # and may be credited - and set the rate of every other source the
        # section names to 0. The ESDM itself credits the kernel RNG with no
        # entropy in this mode; the interrupt entropy source keeps its
        # default rate and is not present in the sandbox.
        sp80090cEntropyRates = [
          "-Des_jent_entropy_rate=256"
          "-Des_cpu_entropy_rate=0"
          "-Des_hwrand_entropy_rate=0"
          "-Des_tpm2_entropy_rate=0"
          "-Des_jent_kernel_entropy_rate=0"
          "-Des_ext_entropy_rate=0"
        ];

        # The entropy rates of the NTG.1 configurations: the claim rests on
        # the Jitter RNG alone, and the ESDM counts every credited source
        # after the initial seeding. The other sources credited by default
        # are therefore set to 0.
        ntg1EntropyRates = [
          "-Des_irq_entropy_rate=0"
          "-Des_kernel_entropy_rate=0"
          "-Des_cpu_entropy_rate=0"
          "-Des_jent_kernel_entropy_rate=0"
          "-Des_ext_entropy_rate=0"
        ];

        # What every configuration build sets and no configuration is about:
        # warnings as errors; the test mode, as several tests drive the ESDM
        # through its test perturbation hooks and are compiled out without
        # it; no SELinux, which the build inputs do not have; the OpenSSL
        # provider, for its suite.
        configurationBuildFlags = [
          "-Dwerror=true"
          "-Dtestmode=enabled"
          "-Dselinux=disabled"
          "-Dopenssl-rand-provider=enabled"
        ];

        # The build inputs of a configuration build: those of the package
        # esdm without Botan, as the builtin crypto backend is built.
        configurationBuildInputs = builtins.filter (p: (p.pname or "") != "botan");
      in
      {
        # nix fmt
        formatter = pkgs.nixfmt-tree;

        # One check per defined kernel version, e.g.:
        #   nix run .#checks.x86_64-linux.live_6_18.driverInteractive
        #   nix flake check
        checks =
          lib.mapAttrs' (name: kernel: lib.nameValuePair "live_${name}" (mkCheck name kernel)) kernels
          # One check per compliant configuration, e.g. config_drg4: its
          # build without warnings and the meson test suite - see
          # complianceConfigurations.
          // lib.mapAttrs' (
            name: _: lib.nameValuePair "config_${name}" self.packages.${system}."esdm-config-${name}"
          ) complianceConfigurations
          // lib.mapAttrs' (name: kernel: lib.nameValuePair "ebpf_${name}" (mkEbpfCheck kernel)) stockKernels
          // lib.mapAttrs' (
            name: kernel: lib.nameValuePair "cdev_${name}" (mkEsdmCdevCheck kernel)
          ) stockKernels
          // lib.mapAttrs' (
            name: kernel: lib.nameValuePair "events_${name}" (mkEsdmEsEventsCheck kernel)
          ) stockKernels
          // {
            # Only for the rolling kernel - see mkEbpfRawCheck on why this is
            # not instantiated per kernel version.
            ebpf_raw = mkEbpfRawCheck stockKernels.latest;

            # Not per kernel version either - see mkEgdCheck.
            egd_gnupg = mkEgdCheck;

            # Nor is the EGD OpenSSL provider kernel specific.
            egd_openssh = mkEgdOpensshCheck;

            # The option combination meson refuses on purpose.
            config_rejected = self.packages.${system}.esdm-config-rejected;

            # The fuzz harnesses of tests/fuzz built as fuzzers, and their
            # seeds replayed - see esdm-fuzz.
            fuzz_replay = self.packages.${system}.esdm-fuzz;

            # The TLA+ models of tests/tla, model checked with TLC by
            # tests/tla/check.py, without the configurations marked slow.
            tla =
              pkgs.runCommand "esdm-tla"
                {
                  nativeBuildInputs = [
                    pkgs.python3
                    pkgs.tlaplus18
                  ];
                  src = ./tests/tla;
                }
                ''
                  export HOME=$TMPDIR
                  w=''${NIX_BUILD_CORES:-0}
                  [ "$w" -gt 0 ] || w=auto
                  python3 -B $src/test_check.py
                  TLC_WORKERS=$w python3 $src/check.py >check.log 2>&1 || {
                    cat check.log
                    exit 1
                  }
                  cat check.log
                  install -Dm644 check.log $out/check.log
                '';
          };

        packages =
          let
            # The FIPS integrity self test (esdm/fips.c) attests the
            # executable of every process that loads libesdm and libesdm
            # itself against a reference HMAC in .<name>.hmac next to each
            # file, which whoever builds and installs the module provides.
            # It leaves the libraries the module is built against - the
            # jitter RNG and the crypto backend - to their own integrity
            # tests. The key and format are those of
            # common/fips_integrity.c (fipscheck).
            #
            # A file is checked under the name it was loaded by, so a library
            # symlink needs a reference value of its own.
            fipsHmac = pkgs.writeShellScript "esdm-fips-hmac" ''
              for f in "$@"; do
                [ -f "$f" ] || continue
                hmac="$(${pkgs.openssl}/bin/openssl dgst -sha256 \
                  -hmac orboDeJITITejsirpADONivirpUkvarP -r "$f")"
                printf '%s\n' "''${hmac%% *}" \
                  >"$(dirname "$f")/.$(basename "$f").hmac"
              done
            '';

            # A dependency carrying reference values for its shared objects.
            # postFixup, as stripping and patchelf change the files before.
            withFipsHmac =
              pkg:
              pkg.overrideAttrs (prev: {
                postFixup = (prev.postFixup or "") + ''
                  # getAllOutputNames, as $outputs is no list of names
                  # with __structuredAttrs (botan3)
                  for o in $(getAllOutputNames); do
                    find "''${!o}" \( -type f -o -type l \) \
                      \( -name '*.so' -o -name '*.so.*' \) ! -name '*.hmac' \
                      -exec ${fipsHmac} {} +
                  done
                '';
              });

            # gcov occasionally emits a negative branch count for the Botan C++
            # backend (https://gcc.gnu.org/bugzilla/show_bug.cgi?id=68080).
            # gcovr treats that as fatal and produces no report at all, so warn
            # once per affected file and keep the rest of the data.
            #
            # The same for counts gcovr finds suspiciously high (2^32 and up):
            # in the VMs booted with fips=1, every program runs the FIPS
            # integrity self test, which hashes the files of the module - so
            # the compression of crypto/sha256.c runs billions of times in one
            # suite, and gcovr 8 aborted on it with SuspiciousHits, leaving no
            # report. Such a line is counted as not executed, and named in the
            # warning.
            gcovrIgnoreParseErrors = lib.concatMapStringsSep " " (e: "--gcov-ignore-parse-errors ${e}") [
              "negative_hits.warn_once_per_file"
              "suspicious_hits.warn_once_per_file"
            ];

            # Turn one of the esdm packages above into a coverage build of
            # itself: instrument with gcov, run "meson test" and export the HTML
            # report as the derivation output.
            #
            #   nix build .#esdm-coverage
            #   xdg-open result/share/doc/esdm/coverage/index.html
            #
            # The tests run unprivileged inside the nix sandbox, so everything
            # needing root (CUSE device files, the RPC and getrandom frontends,
            # the esdm-server driven tests) is skipped and missing from the
            # report; see esdm-coverage-root and -vm for those.
            coverageOf =
              coveragePname: pkg:
              pkg.overrideAttrs (prev: {
              pname = coveragePname;

              nativeBuildInputs = prev.nativeBuildInputs ++ [
                pkgs.gcovr
              ];

              # Coverage needs unoptimized, unstripped objects without LTO: with
              # LTO the arc counters can no longer be attributed to source
              # lines. The address and undefined behaviour sanitizers run
              # alongside, so the same execution also decides whether the code
              # it covered was well defined. Both abort on the first finding
              # (see ASAN_OPTIONS / UBSAN_OPTIONS below), failing the test.
              mesonFlags =
                (builtins.filter (
                  x:
                  (!lib.hasInfix "b_lto" x)
                  && (!lib.hasInfix "b_sanitize" x)
                  && (!lib.hasInfix "optimization" x)
                  && (!lib.hasInfix "strip" x)
                  # replaced below
                  && (x != "-Des_kernel=disabled")
                  && (x != "-Des_jent_kernel=disabled")
                ) prev.mesonFlags)
                ++ [
                  "-Db_coverage=true"
                  "-Db_sanitize=address,undefined"
                  "-Db_lto=false"
                  "-Doptimization=0"
                  "-Dstrip=false"
                  # Several tests drive the ESDM through its test perturbation
                  # hooks and are compiled out without this.
                  "-Dtestmode=enabled"

                  # Every entropy source that can be compiled in. Most disable
                  # themselves at runtime for want of a TPM, a /dev/hwrng, a
                  # token or a patched kernel, but their initialization,
                  # configuration and refusal paths are code like any other.
                  # The eBPF sources are left out on purpose - esdm-coverage-ebpf
                  # covers those, since enabling them changes the credited source.
                  "-Des_kernel=enabled"
                  "-Des_jent_kernel=enabled"
                  "-Des_pkcs11=enabled"

                  # SoftHSM as the module of the build, which needs no hardware:
                  # one PKCS#11 test runs esdm-es-pkcs11 without --module.
                  "-Des_pkcs11_module_path=${pkgs.softhsm}/lib/softhsm/libsofthsm2.so"
                  # esdm-es-pcsc, its tests running against a fake pcscd
                  "-Des_pcsc=enabled"
                ];

              # es_jent_kernel reaches the kernel crypto API through libkcapi.
              # es_pkcs11 needs libp11, which is already among the inputs;
              # softhsm supplies the module it loads plus the softhsm2-util
              # the test initializes the token with. es_pcsc needs pcsc-lite.
              # ea_non_iid assesses the output's min-entropy.
              buildInputs = prev.buildInputs ++ [ pkgs.libkcapi pkgs.pcsclite ];
              nativeCheckInputs = (prev.nativeCheckInputs or [ ]) ++ [
                pkgs.softhsm
                pkgs.sp800-90b-entropyassessment
              ];

              mesonBuildType = "debug";
              dontStrip = true;
              separateDebugInfo = false;

              doCheck = true;
              checkPhase = ''
                runHook preCheck

                # The builder may be busy and is not necessarily fast - give the
                # tests that wait for entropy room before they time out.
                meson test --print-errorlogs --timeout-multiplier 5

                # Turn the .gcda files into the report. gcovr is driven directly
                # rather than through meson's coverage-html target, which offers
                # no way to pass excludes: the tests and test helpers, esdm-tool's
                # stress drivers and the generated libbpf skeletons all stay out
                # of the report.
                mkdir -p meson-logs/coveragereport
                gcovr \
                  --root .. \
                  --exclude '.*/tests/.*' \
                  --exclude '.*/frontends/tool/stress_.*' \
                  --exclude '.*\.skel\.h' \
                  --exclude-unreachable-branches \
                  ${gcovrIgnoreParseErrors} \
                  --html-details meson-logs/coveragereport/index.html \
                  --html-title 'ESDM ${prev.version} test coverage' \
                  --txt meson-logs/coveragereport/coverage.txt \
                  --print-summary

                runHook postCheck
              '';

              installPhase = ''
                runHook preInstall

                mkdir -p $out/share/doc/esdm/coverage
                cp -r meson-logs/coveragereport/. $out/share/doc/esdm/coverage/

                # Keep the test log next to the report: it records which tests
                # were skipped and therefore which parts of the tree the numbers
                # say nothing about.
                cp meson-logs/testlog.txt $out/share/doc/esdm/coverage/

                runHook postInstall
              '';

              # The output holds a report, not the programs - so there is no
              # esdm-server for the inherited FIPS integrity fixup to sign.
              postFixup = "";

              meta = prev.meta // {
                description = "HTML test coverage report of the ESDM meson test suite";
              };
            });

            # A coverage run packaged as a script instead of a sandboxed build,
            # so it can be started with root privileges:
            #
            #   sudo "$(nix build --no-link --print-out-paths .#esdm-coverage-root)/bin/esdm-coverage-run"
            #
            # As root the tests the sandbox has to skip do run, so the report
            # also covers the frontends and the RPC server. The script works in
            # a temporary directory of its own and never touches a checkout.
            coverageRunnerOf =
              {
                name,
                cov,
                extraRuntimeInputs ? [ ],
              }:
              let
                # Every output of every dependency, not just the one in
                # buildInputs: those carry a selected output (usually "dev") and
                # lib.getLib/getDev hand such a package back unchanged, while
                # headers and libraries live in different outputs - jitterentropy
                # is found with cc.find_library() and needs the shared object.
                deps = lib.concatMap (d: d.all or [ d ]) (
                  cov.buildInputs ++ cov.propagatedBuildInputs
                );
                pkgConfigPath = lib.concatStringsSep ":" (
                  lib.concatMap (d: [
                    "${d}/lib/pkgconfig"
                    "${d}/share/pkgconfig"
                  ]) deps
                );
                # The compiler wrapper is not driven by the stdenv setup hooks
                # here, so the search paths the buildInputs would contribute have
                # to be handed to it explicitly. It reads them from variables
                # carrying its own suffix salt - the unsalted names are what the
                # setup hooks consume, and are ignored by the wrapper itself.
                salt = pkgs.stdenv.cc.suffixSalt;
                cflags = lib.concatMapStringsSep " " (d: "-isystem ${d}/include") deps;
                ldflags = lib.concatMapStringsSep " " (d: "-L${d}/lib") deps;
              in
              pkgs.writeShellApplication {
                inherit name;
                # Order matters: the gcc wrapper has to come before anything that
                # also ships a "cc", or meson would configure the build around a
                # different compiler than the one gcov below is matched to.
                runtimeInputs = [
                  pkgs.meson
                  pkgs.ninja
                  pkgs.pkg-config
                  pkgs.gcovr
                  pkgs.stdenv.cc
                  pkgs.coreutils
                  pkgs.gnugrep
                  # for the "who holds the socket" hint of the preflight check
                  pkgs.iproute2
                  # pkill and umount for the cleanup of a failed run
                  pkgs.procps
                  pkgs.util-linux
                  # softhsm2-util, which the PKCS#11 test initializes its own
                  # token with - without it that test skips
                  pkgs.softhsm
                  # ea_non_iid for the output min-entropy test, which skips without it
                  pkgs.sp800-90b-entropyassessment
                ]
                ++ extraRuntimeInputs;
                text = ''
                  report_dir="''${1:-$PWD/esdm-coverage-report}"
                  shift || true

                  export PKG_CONFIG_PATH="${pkgConfigPath}''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
                  export NIX_CFLAGS_COMPILE_${salt}="${cflags} ''${NIX_CFLAGS_COMPILE_${salt}:-}"
                  export NIX_LDFLAGS_${salt}="${ldflags} ''${NIX_LDFLAGS_${salt}:-}"

                  if [ "$(id -u)" -ne 0 ]; then
                    echo "esdm-coverage-run: not running as root - every test that"
                    echo "  needs an esdm-server, the CUSE device files or the kernel"
                    echo "  entropy interfaces will report itself as skipped, and the"
                    echo "  code behind it will show up as uncovered."
                    echo
                  fi

                  # A test mode ESDM binds these fixed paths, so a leftover one -
                  # or a second coverage run - owns them and this run's clients
                  # connect to it instead. Nothing fails outright, the tests just
                  # wait for their timeout, so say so up front instead.
                  stale=0
                  for sock in /tmp/esdm-rpc-unpriv-testmode.socket \
                              /tmp/esdm-rpc-priv-testmode.socket; do
                    if [ -e "$sock" ]; then
                      echo "esdm-coverage-run: $sock is already there:"
                      ss -xlp 2>/dev/null | grep -F "$sock" || \
                        echo "  (no listener - a stale socket file)"
                      stale=1
                    fi
                  done
                  if [ "$stale" -ne 0 ]; then
                    echo
                    echo "  The test suite binds those paths itself, so it cannot run"
                    echo "  next to whatever holds them. Stop that ESDM (or remove the"
                    echo "  stale files) and try again; set ESDM_COVERAGE_FORCE=1 to"
                    echo "  run anyway."
                    if [ "''${ESDM_COVERAGE_FORCE:-0}" != 1 ]; then
                      exit 1
                    fi
                    echo "  ESDM_COVERAGE_FORCE is set - continuing."
                    echo
                  fi

                  for dev in /dev/tst-random /dev/tst-urandom; do
                    if [ -e "$dev" ]; then
                      echo "esdm-coverage-run: warning: $dev is left over from an" \
                           "interrupted CUSE test run."
                    fi
                  done

                  # The ESDM status segment is a System V singleton keyed by a
                  # fixed ftok() value. One left behind by a root run denies an
                  # unprivileged run write access, and then every test that brings
                  # up an ESDM fails with esdm_init() = -13 - which reads like a
                  # code failure and is not one.
                  if [ "$(id -u)" -ne 0 ]; then
                    ipcs -m 2>/dev/null \
                      | awk '$1 ~ /^0x(6d|65)/ && $3 != "'"$(id -un)"'" {
                               print "esdm-coverage-run: warning: shared memory " \
                                     "segment " $1 " (id " $2 ") belongs to " $3 \
                                     " - ESDM tests will fail with -13 until it " \
                                     "is removed: sudo ipcrm -m " $2 }' || true
                  fi

                  work="$(mktemp -d -t esdm-coverage-XXXXXX)"

                  # shellcheck disable=SC2329  # run from the EXIT trap below
                  cleanup() {
                    # A failed CUSE or RPC test leaves its esdm-server and
                    # frontends holding the fixed socket paths and /dev bind
                    # mounts, which every later test would talk to instead. Match
                    # on the work directory in their command line, so only this
                    # run's processes are hit.
                    pkill -TERM -f "$work" 2>/dev/null || true
                    sleep 2
                    pkill -KILL -f "$work" 2>/dev/null || true

                    # The frontends unmount these themselves when they shut down
                    # cleanly; after a kill they are left behind.
                    if [ "$(id -u)" -eq 0 ]; then
                      for dev in /dev/tst-random /dev/tst-urandom; do
                        umount "$dev" 2>/dev/null || true
                      done
                    fi

                    # Stopping the daemons above is always right; deleting the
                    # evidence is not. A run that failed - or was interrupted
                    # before it wrote a report - is exactly the one whose build
                    # tree and test log are still needed, so keep it and say
                    # where. keep_work is cleared once the report is safely out.
                    if [ "''${keep_work:-1}" = 1 ]; then
                      echo
                      echo "esdm-coverage-run: build tree kept for inspection at" \
                           "$work"
                      echo "  test log: $work/build/meson-logs/testlog.txt"
                      echo "  remove it with: rm -rf $work"
                    else
                      rm -rf "$work"
                    fi
                  }
                  keep_work=1
                  trap cleanup EXIT

                  # The sources come out of the store read-only, and the build
                  # writes the coverage counters next to the objects.
                  cp -r --no-preserve=mode,ownership ${cov.src}/. "$work/source"

                  meson setup "$work/build" "$work/source" \
                    --buildtype=${cov.mesonBuildType} \
                    ${lib.escapeShellArgs cov.mesonFlags}
                  ninja -C "$work/build"

                  # The esdm-server and the CUSE frontends drop privileges, and
                  # libgcov writes their counters into the build tree as the
                  # dropped user. mktemp's 0700 root owned directory is not even
                  # traversable for them, so those counters would be lost with
                  # "Cannot create directory". Only needed as root.
                  #
                  # Opened to the group of the dropped user and to nobody else:
                  # root runs the programs of this tree, so no other user of
                  # the machine may reach it. That group may create files in
                  # the directories - setgid passes it on - and the sticky bit
                  # keeps it from replacing what root owns.
                  if [ "$(id -u)" -eq 0 ]; then
                    chgrp -R "$(id -g nobody 2>/dev/null || echo 65534)" "$work"
                    chmod -R g+rX,g-w,o-rwx "$work"
                    find "$work" -type d -exec chmod 3770 {} +
                  fi

                  # The .gcda files appear during the run. Created 0644 by a
                  # root process, the privilege-dropped ones cannot open them
                  # to merge their counters, so make them 0664 for the duration
                  # and the merge works in either order. No stricter: the
                  # tests check the modes of what the ESDM creates, and the
                  # directories keep other users out. The RPC sockets are
                  # unaffected - the server chmod()s them explicitly rather than
                  # using the umask.
                  old_umask="$(umask)"
                  if [ "$(id -u)" -eq 0 ]; then
                    umask 0002
                  fi

                  # A failing test still leaves usable counters behind, so the
                  # report is written either way and the failure is reported at
                  # the end.
                  test_status=0
                  # The VM boots with fips=1, so every program of the suite
                  # runs the FIPS integrity self test - against reference
                  # values for the build tree, as fipsHmac provides them for
                  # an installation.
                  find "$work/build" ! -name '*.hmac' \( \
                    \( -type f -perm -u+x \) -o \
                    \( \( -type f -o -type l \) \
                       \( -name '*.so' -o -name '*.so.*' \) \) \
                    \) -exec ${fipsHmac} {} +

                  meson test -C "$work/build" --print-errorlogs \
                    --timeout-multiplier 5 "$@" || test_status=$?

                  umask "$old_umask"

                  # Get the test log out first: it is the thing needed to explain
                  # a failure, and it must not be lost if the report generation
                  # below is what goes wrong.
                  mkdir -p "$report_dir" "$work/report"
                  cp "$work/build/meson-logs/testlog.txt" "$report_dir/" || true

                  # gcov ships with the compiler itself rather than with its
                  # wrapper, and has to be the one matching the compiler that
                  # produced the notes - so name it instead of searching $PATH.
                  gcovr \
                    --gcov-executable '${pkgs.stdenv.cc.cc}/bin/gcov' \
                    --root "$work/source" \
                    --exclude '.*/tests/.*' \
                    --exclude '.*/frontends/tool/stress_.*' \
                    --exclude '.*\.skel\.h' \
                    --exclude-unreachable-branches \
                    ${gcovrIgnoreParseErrors} \
                    --html-details "$work/report/index.html" \
                    --html-title 'ESDM ${cov.version} test coverage' \
                    --txt "$work/report/coverage.txt" \
                    --print-summary \
                    "$work/build"

                  cp -r "$work/report/." "$report_dir/"
                  chmod -R u+w "$report_dir"

                  echo
                  echo "Coverage report written to $report_dir/index.html"
                  if [ "$test_status" -ne 0 ]; then
                    echo "WARNING: the test run failed (exit $test_status) - see" \
                         "$report_dir/testlog.txt"
                  else
                    # Everything is out and every test passed - nothing left in
                    # the build tree that anybody would want to look at.
                    keep_work=0
                  fi
                  exit "$test_status"
                '';
              };

            # One of the runners above, started inside a VM instead of on the
            # developer's machine, with the report copied back out:
            #
            #   nix build .#esdm-coverage-vm
            #   xdg-open result/coverage/index.html
            #
            # As root the run binds fixed socket paths, creates CUSE device
            # files, writes to the kernel entropy interfaces and leaves daemons
            # behind on failure - in a VM all of that is free of consequence.
            # The VM also carries the patched kernel and its esdm_es module,
            # without which the kernel entropy source disables itself.
            # A package rather than a check on purpose: a full build plus the
            # whole suite under ASan/UBSan in an emulated machine is not work
            # `nix flake check` should be doing.
            coverageVmOf =
              {
                name,
                runner,
                kernel,
                extraConfig ? { },
              }:
              pkgs.testers.nixosTest {
                inherit name;

                # A full build plus a sanitized run of the whole suite, emulated.
                # The default hour is not enough for that.
                globalTimeout = 4 * 60 * 60;

                nodes.machine =
                  { ... }:
                  {
                    imports = [
                      {
                        _module.args.kernel = kernel;
                        # On fipsKernel, which the coverage runs take
                        _module.args.fips = true;
                      }
                      baseModule
                      (
                        { ... }:
                        {
                          # baseModule leaves the daemon disabled (startEsdm =
                          # false), which is what this needs: the suite brings up
                          # test mode ESDMs of its own on fixed socket paths, and
                          # the runner's preflight check refuses to start if a
                          # running server already holds them.

                          # The CUSE frontends reach their device files through
                          # /dev/cuse. Without the module they cannot start, and
                          # every test driving /dev/random through them skips.
                          boot.kernelModules = [ "cuse" ];

                          environment.systemPackages = [ runner ];

                          virtualisation = {
                            # A software TPM, so the TPM 2.0 entropy source has
                            # a /dev/tpmrm0 to talk to. Without one its test
                            # only covers what the source does when the device
                            # is absent, and the command exchange and the
                            # response parsing stay unreached in the report.
                            tpm.enable = true;
                            # meson runs the suite in parallel, and several
                            # tests spend their time waiting for entropy rather
                            # than on the CPU - cores are what this is short of.
                            cores = 8;
                            # The sanitizer shadow map alongside a parallel run.
                            memorySize = 8192;
                            # The instrumented tree is unoptimized and unstripped
                            # and carries a coverage note next to every object.
                            # The image is sparse, so this is a ceiling rather
                            # than a cost.
                            diskSize = 30 * 1024;
                          };
                        }
                      )
                      extraConfig
                    ];
                  };

                testScript = ''
                  machine.wait_for_unit("multi-user.target")

                  # What the VM is here for. Checked up front: the run takes
                  # long enough that finding out from the report afterwards
                  # would be an expensive way to learn the module is missing.
                  machine.succeed("test -c /dev/esdm_es")

                  machine.succeed("mkdir -p /var/coverage")

                  # TMPDIR puts the build tree on the VM disk sized above; no
                  # timeout, as execute() defaults to 15 minutes and this is a
                  # full build.
                  status, _ = machine.execute(
                      "TMPDIR=/var/tmp ${lib.getExe runner} /var/coverage"
                      " > /var/coverage/coverage-run.log 2>&1",
                      timeout=None,
                  )

                  # A failed suite is recorded in the report rather than
                  # asserted on. The report is what this package exists to
                  # produce, and a failing run is the one whose numbers and test
                  # log are wanted most - asserting here would fail the
                  # derivation, and nix discards $out of a failed build, so
                  # exactly those runs would come back empty. Which tests failed
                  # is in coverage/testlog.txt.
                  machine.succeed(f"echo {status} >/var/coverage/status")
                  machine.copy_from_machine("/var/coverage")

                  if status != 0:
                      print(
                          f"WARNING: the coverage suite failed (exit {status})"
                          " - see coverage/coverage-run.log and"
                          " coverage/testlog.txt in the output"
                      )
                '';
              };
          in
          {
          jitterentropy = pkgs.jitterentropy.overrideAttrs (_: {
            version = "3.7.1";
            src = pkgs.fetchFromGitHub {
              owner = "smuellerDD";
              repo = "jitterentropy-library";
              rev = "8760e08ac3268946aedfcc6fc047dbadb02986ea";
              hash = "sha256-3N1yz+mBSYUIdtAMxKrUV56lE5q2SMfcyRmULfYwcqY=";
            };
            patches = [ ];
            cmakeFlags = [
              "-DINTERNAL_TIMER=OFF"
              "-DBUILD_SHARED_LIBS=ON"
            ];
          });

          # remove later, for testing the ChaCha20 DRNG with fast key erasure,
          # which came with Botan 3.14.0, before nixpkgs has it
          botan3 = pkgs.botan3.overrideAttrs (_: {
            version = "3.14.1";
            src = pkgs.fetchFromGitHub {
              owner = "randombit";
              repo = "botan";
              tag = "3.14.1";
              hash = "sha256-A9OBDsBB1DGQiNaMZXs76XlSo2wEV/XzxjwkaDsmYlM=";
            };
          });

          # json-c 0.19 with NDEBUG frees no non-empty object or array (the
          # free sits inside assert()), leaking every status document. Fixed
          # upstream after 0.19; drop the patch with the next release.
          json_c = pkgs.json_c.overrideAttrs (prev: {
            patches =
              (prev.patches or [ ])
              ++ lib.optional (prev.version == "0.19") (
                pkgs.fetchpatch {
                  name = "json-c-free-objects-outside-assert.patch";
                  url = "https://github.com/json-c/json-c/commit/f291fa81c6f21d925ea771a8cca597f5886309cc.patch";
                  hash = "sha256-ZffSw1pfEfOH2ylRpJShdx7sTQR2nmPM/JIj/26UrDM=";
                }
              );
          });

          # leancrypto, not in nixpkgs, built as the CI builds it.
          leancrypto = withFipsHmac (
            pkgs.stdenv.mkDerivation (finalAttrs: {
              pname = "leancrypto";
              version = "1.9.1";
              src = pkgs.fetchFromGitHub {
                owner = "smuellerDD";
                repo = "leancrypto";
                tag = "v${finalAttrs.version}";
                hash = "sha256-7+GWgGJsclKUegFKByVIlQ+71AwRljUwQrsqA5r2iZQ=";
              };
              # The header generation and checks the build runs
              postPatch = ''
                patchShebangs addon
              '';
              nativeBuildInputs = [
                pkgs.meson
                pkgs.ninja
                pkgs.pkg-config
              ];
              mesonBuildType = "release";
              mesonFlags = [
                "-Dtests=disabled"
                "-Dapps=disabled"
              ];
            })
          );

          # this currently defaults to the botan crypto backend
          esdm =
            (pkgs.esdm.override {
              selinux = false;
              esSched = true;
              esSchedEntropyRate = 0;
              esCPU = true;
              esCPUEntropyRate = 0;
              esIRQ = true;
              esIRQEntropyRate = 0;
              esHwrand = true;
              esHwrandEntropyRate = 0;
              esKernel = false;
              fips140 = true;
              # remove later, for testing with NTG.1 capable jitterentropy
              jitterentropy = withFipsHmac self.packages.${system}.jitterentropy;
              botan3 = withFipsHmac self.packages.${system}.botan3;
            }).overrideAttrs
              (prev: {
                buildInputs = prev.buildInputs ++ [
                  pkgs.libp11
                  self.packages.${system}.json_c
                ];
                mesonFlags =
                  # nixpkgs still knows the combined 'ais2031' option, which
                  # this tree replaced by 'es_jent_ntg1' and 'ais2031_drg4';
                  # drop the flag it passes and set the successor below. Nor
                  # does this tree buffer the Jitter RNG any more, and the
                  # auxiliary pool is one pool of 'num-aux-blocks' blocks.
                  (builtins.filter (
                    x:
                    (!lib.hasInfix "max_threads" x)
                    && (!lib.hasInfix "term-on-signal" x)
                    && (!lib.hasInfix "ais2031" x)
                    && (!lib.hasInfix "es_jent_entropy_blocks" x)
                    && (!lib.hasInfix "num-aux-pools" x)
                  ) prev.mesonFlags)
                  ++ lib.optionals debugEsdm [
                    "-Db_sanitize=address,undefined"
                    "-Dstrip=false"
                  ]
                  ++ [
                    "-Des_jent_osr=4"
                    "-Dbotan_drng_type=chacha20"
                    "-Dais2031_drg4=false"
                    # esdm-cdev-check, the checks of the esdm_cdev kernel
                    # module, which the VM of mkEsdmCdevCheck runs
                    "-Desdm-cdev-check=enabled"
                  ];
                mesonBuildType = if debugEsdm then "debug" else "release";
                doCheck = false;
                src = lib.cleanSource ./.;
                # Keep the derivation version in sync with the local tree
                # (parsed from meson.build) instead of inheriting nixpkgs'
                # pinned version, which produced misleading esdm-1.2.3 store
                # paths and modinfo for a 1.2.4 checkout.
                version =
                  let
                    lines = lib.splitString "\n" (builtins.readFile ./meson.build);
                    matches = builtins.filter (m: m != null) (
                      map (l: builtins.match "[[:space:]]*version: '([0-9.]+)',?[[:space:]]*" l) lines
                    );
                  in
                  builtins.head (builtins.head matches);
                dontStrip = debugEsdm;
                # Every program and library, not only esdm-server as nixpkgs
                # signs it - see fipsHmac.
                postFixup = ''
                  find $out/bin \( -type f -o -type l \) ! -name '*.hmac' \
                    -exec ${fipsHmac} {} +
                  find $out/lib -maxdepth 1 \( -type f -o -type l \) \
                    \( -name '*.so' -o -name '*.so.*' \) ! -name '*.hmac' \
                    -exec ${fipsHmac} {} +
                '';
              });

          # ESDM with the eBPF-based scheduler and interrupt entropy sources
          # (plus the raw measurement tooling). The eBPF programs only use
          # UAPI headers, so no kernel BTF is needed at build time.
          esdm-ebpf = self.packages.${system}.esdm.overrideAttrs (prev: {
            buildInputs = prev.buildInputs ++ [ pkgs.libbpf ];
            nativeBuildInputs = prev.nativeBuildInputs ++ [
              pkgs.clang
              pkgs.bpftools
            ];
            mesonFlags = prev.mesonFlags ++ [
              "-Des_sched_ebpf=enabled"
              "-Des_irq_ebpf=enabled"
              "-Des_ebpf_testing=enabled"
              "-Des_sched_ebpf_entropy_rate=256"
              "-Des_sched_ebpf_osr=3"
              "-Des_ebpf_testing=enabled"
              "-Dvalidation-helpers=enabled"
            ];
          });


          # ESDM under the German AIS 20/31 3.0 (2024) regime: the Jitter RNG in
          # its NTG.1 mode and the DRG.4 reseeding limits. Both are off in the
          # package above, so the code behind them - the NTG.1 seeding decision
          # of esdm_es_mgr.c and the capped reseed thresholds of
          # esdm_drng_mgr.c - is not covered there.
          #
          # FIPS needs nothing here: fips140 is already set on the base package,
          # and the VM boots with fips=1 (see baseModule), so
          # /proc/sys/crypto/fips_enabled makes fips_enabled() answer true for
          # everything this runs.
          #
          # NTG.1 wants 240 bits from a 3.7.0+ jitter RNG in its NTG.1 mode
          # (the jitterentropy pinned above is 3.7.1).
          # The ESDM with the leancrypto crypto backend in place of Botan
          esdm-leancrypto = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-leancrypto";
            buildInputs =
              builtins.filter (p: (p.pname or "") != "botan") prev.buildInputs
              ++ [ self.packages.${system}.leancrypto ];
            mesonFlags =
              (builtins.filter (
                x: (!lib.hasInfix "crypto_backend" x) && (!lib.hasInfix "botan_drng_type" x)
              ) prev.mesonFlags)
              ++ [ "-Dcrypto_backend=leancrypto" ];
          });

          esdm-ais2031 = self.packages.${system}.esdm.overrideAttrs (prev: {
            mesonFlags =
              (builtins.filter (x: !lib.hasInfix "ais2031" x) prev.mesonFlags)
              ++ [
                "-Des_jent_ntg1=enabled"
                "-Dais2031_drg4=true"
              ];
          });

          # The ESDM to AIS 20/31 3.0 (2024) DRG.3: the oversampling without
          # the reseeding limits that fips140 caps in the package above.
          esdm-drg3 = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-drg3";
            mesonFlags = prev.mesonFlags ++ [ "-Dais2031_drg3=true" ];
          });

          # The ESDM with esdm-es-kmip, the provider written in Rust: cargo
          # builds it from the crates Cargo.lock pins, fetched ahead.
          esdm-kmip = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-kmip";
            mesonFlags = prev.mesonFlags ++ [ "-Des_kmip=enabled" ];
            cargoRoot = "es-ext/kmip";
            # The cargo hook of nixpkgs has aws-lc-sys, the crypto provider
            # of rustls, use the AWS-LC that pkg-config finds
            buildInputs = prev.buildInputs ++ [ pkgs.aws-lc ];
            cargoDeps = pkgs.rustPlatform.importCargoLock {
              lockFile = ./es-ext/kmip/Cargo.lock;
            };
            nativeBuildInputs = prev.nativeBuildInputs ++ [
              pkgs.cargo
              pkgs.clippy
              pkgs.rustc
              pkgs.rustPlatform.cargoSetupHook
              # libclang for bindgen, which reads esdm_es_ext.h
              pkgs.rustPlatform.bindgenHook
            ];
          });

          # ais2031_drg3 and ais2031_drg4 exclude each other: the one option
          # skips the reseeding limits the other one configures. The build
          # succeeds if meson refuses the two together, for that reason.
          esdm-config-rejected = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-config-rejected";

            # Built like a configuration of complianceConfigurations: nothing
            # is compiled, and the check is not to wait for a build of Botan.
            buildInputs = configurationBuildInputs prev.buildInputs;
            mesonFlags = configurationBuildFlags ++ [
              "-Dais2031_drg3=true"
              "-Dais2031_drg4=true"
            ];

            # In a subshell: the phase ends the build where meson fails.
            configurePhase = ''
              runHook preConfigure

              set +e
              (
                set -e
                mesonConfigurePhase
              ) >setup.log 2>&1
              status=$?
              set -e
              cat setup.log

              if [ "$status" -eq 0 ]; then
                echo "meson accepted ais2031_drg3 together with ais2031_drg4"
                exit 1
              fi
              grep -q 'ais2031_drg3 and ais2031_drg4 are mutually exclusive' setup.log

              runHook postConfigure
            '';

            dontBuild = true;
            doCheck = false;
            installPhase = ''
              runHook preInstall
              install -Dm644 setup.log $out/share/doc/esdm/config-rejected.log
              runHook postInstall
            '';

            # The output holds the log of meson, not the programs - so there
            # is no esdm-server for the inherited FIPS integrity fixup to
            # sign.
            postFixup = "";

            meta = prev.meta // {
              description = "Log of meson refusing ais2031_drg3 together with ais2031_drg4";
            };
          });

          # The fuzz harnesses of tests/fuzz as tests/fuzz/README.md builds
          # them: with clang, whose libFuzzer makes each harness a fuzzer, and
          # the address and undefined behaviour sanitizers. The check phase
          # replays the seeds of every harness - the suite fuzz of meson - so
          # that a harness that stopped building, or a seed that starts to
          # fail, is found without anybody going fuzzing. The output holds the
          # fuzzers:
          #
          #   nix build .#esdm-fuzz
          #   result/libexec/esdm-fuzz/es_ext_protocol_fuzz corpus
          esdm-fuzz = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-fuzz";

            nativeBuildInputs = prev.nativeBuildInputs ++ [ pkgs.clang ];

            # The compilers meson finds: the stdenv sets CC and CXX to gcc.
            preConfigure = (prev.preConfigure or "") + ''
              export CC=clang CXX=clang++
            '';

            mesonFlags =
              (builtins.filter (
                x:
                (!lib.hasInfix "b_lto" x)
                && (!lib.hasInfix "b_sanitize" x)
                && (!lib.hasInfix "optimization" x)
                && (!lib.hasInfix "strip" x)
              ) prev.mesonFlags)
              ++ [
                "-Dfuzzing=enabled"
                "-Db_sanitize=address,undefined"
                # The sanitizer runtime stays undefined in the shared
                # libraries at link time.
                "-Db_lundef=false"
                "-Db_lto=false"
                "-Dstrip=false"
                "-Dtestmode=enabled"
              ];

            mesonBuildType = "debug";
            dontStrip = true;
            separateDebugInfo = false;

            doCheck = true;
            checkPhase = ''
              runHook preCheck

              # Without libFuzzer, meson builds the replay drivers alone and
              # says so in a message: the fuzzers are what this is for.
              for harness in tests/fuzz/*_fuzz_replay; do
                if [ ! -x "''${harness%_replay}" ]; then
                  echo "''${harness%_replay} was not built - no libFuzzer?"
                  exit 1
                fi
              done

              # A finding fails the seed it shows in.
              export ASAN_OPTIONS="halt_on_error=1 abort_on_error=1"
              export UBSAN_OPTIONS="halt_on_error=1 abort_on_error=1 print_stacktrace=1"
              meson test --suite fuzz --print-errorlogs --timeout-multiplier 5

              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall

              mkdir -p $out/libexec/esdm-fuzz $out/share/doc/esdm
              for harness in tests/fuzz/*_fuzz_replay; do
                cp "$harness" "''${harness%_replay}" $out/libexec/esdm-fuzz/
              done
              cp meson-logs/testlog.txt $out/share/doc/esdm/fuzz-testlog.txt

              runHook postInstall
            '';

            # The output holds the fuzzers, not the programs - so there is no
            # esdm-server for the inherited FIPS integrity fixup to sign.
            postFixup = "";

            meta = prev.meta // {
              description = "Fuzz harnesses of the ESDM, their seeds replayed";
            };
          });


          # The ESDM under the thread sanitizer, running the meson test suite
          # as its check phase: a race produces data rather than a failing
          # test, so the suite alone says nothing about one. A build of its
          # own - the sanitizer needs the whole program instrumented, and it
          # cannot be linked next to the address sanitizer of the coverage
          # build.
          esdm-tsan = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-tsan";

            mesonFlags =
              (builtins.filter (
                x:
                (!lib.hasInfix "b_lto" x)
                && (!lib.hasInfix "b_sanitize" x)
                && (!lib.hasInfix "optimization" x)
                && (!lib.hasInfix "strip" x)
              ) prev.mesonFlags)
              ++ [
                "-Db_sanitize=thread"
                # The sanitizer needs to see the calls it instruments, and with
                # link time optimization it no longer does reliably.
                "-Db_lto=false"
                # Enough optimization to keep a 10x slower suite bearable,
                # little enough to keep the frames in a report nameable.
                "-Doptimization=1"
                "-Dstrip=false"
                # Compiles in the test perturbation hooks, and shortens the
                # worker intervals so the threads meet during a test.
                "-Dtestmode=enabled"
              ];

            mesonBuildType = "debug";
            dontStrip = true;
            separateDebugInfo = false;

            doCheck = true;
            checkPhase = ''
              runHook preCheck

              # Report every race of a run rather than only the first (the
              # exit code 66 fails the test), with both sides of a lock order
              # inversion.
              export TSAN_OPTIONS="halt_on_error=0 second_deadlock_stack=1 history_size=7"

              # The sanitizer costs an order of magnitude in run time. The
              # reports are collected from the full log afterwards, as
              # --print-errorlogs only shows the tail of a failing test.
              if ! meson test --print-errorlogs --timeout-multiplier 10; then
                echo
                echo "=== every ThreadSanitizer report of this run ==="
                awk '/^WARNING: ThreadSanitizer/,/^SUMMARY: ThreadSanitizer/' \
                  meson-logs/testlog.txt
                exit 1
              fi

              runHook postCheck
            '';

            # The suite's log next to the binaries it ran.
            postInstall = (prev.postInstall or "") + ''
              mkdir -p $out/share/doc/esdm
              cp meson-logs/testlog.txt $out/share/doc/esdm/tsan-testlog.txt
            '';

            meta = prev.meta // {
              description = "ESDM built with the thread sanitizer, running the meson test suite";
            };
          });

          # The security tests, run as the check phase of a test mode build.
          # The output is what the report needs of that run: the JUnit log the
          # check phase writes, and the test list of "meson introspect --tests"
          # naming the file, function and description of each test - see
          # esdm-security-report. A test that does not pass does not fail the
          # build: nix would discard the log together with the output, and the
          # report is where a failure shows.
          esdm-security-tests = self.packages.${system}.esdm.overrideAttrs (prev: {
            pname = "esdm-security-tests";

            # The report tooling is not what is tested, so a change to it does
            # not run the tests again.
            src = lib.cleanSourceWith {
              src = prev.src;
              filter = path: _type: !(lib.hasSuffix "/tests/security/report" path);
            };

            # The security tests drive the ESDM through its test perturbation
            # hooks and skip without them.
            mesonFlags = prev.mesonFlags ++ [ "-Dtestmode=enabled" ];

            # ea_non_iid for the output min-entropy test, which skips without it
            nativeCheckInputs = (prev.nativeCheckInputs or [ ]) ++ [
              pkgs.sp800-90b-entropyassessment
            ];

            doCheck = true;
            checkPhase = ''
              runHook preCheck

              date -u +%Y-%m-%dT%H:%M:%SZ >meson-logs/run-date

              # The builder may be busy - give the tests that wait for entropy
              # room before they time out.
              meson test --suite security --print-errorlogs --timeout-multiplier 5 ||
                echo "not every security test passed - see esdm-security-report"

              runHook postCheck
            '';

            installPhase = ''
              runHook preInstall

              doc=$out/share/doc/esdm/security-tests
              mkdir -p $doc
              meson introspect --tests >$doc/tests.json
              cp meson-logs/testlog.junit.xml meson-logs/testlog.txt \
                meson-logs/run-date $doc/

              runHook postInstall
            '';

            # The output holds the log of a run, not the programs - so there is
            # no esdm-server for the inherited FIPS integrity fixup to sign.
            postFixup = "";

            meta = prev.meta // {
              description = "JUnit log and test list of a run of the ESDM security tests";
            };
          });

          # The report of the security tests, typeset with typst:
          #
          #   nix build .#esdm-security-report
          #   xdg-open result/share/doc/esdm/security-report/security-report.pdf
          #
          # tests/security/report/security_report.py collects it from
          # esdm-security-tests: the tests from "meson introspect --tests", the
          # test plan of each from the source of its test function, parsed with
          # tree-sitter, and what the run made of the plan from the JUnit log.
          esdm-security-report =
            let
              tests = self.packages.${system}.esdm-security-tests;
              # The C grammar is loaded from its library: the python binding
              # nixpkgs has for it depends on packages that fail to build.
              python = pkgs.python3.withPackages (ps: [ ps.tree-sitter ]);
              tooling = ./tests/security/report;
            in
            pkgs.runCommand "esdm-security-report-${tests.version}"
              {
                nativeBuildInputs = [
                  python
                  pkgs.typst
                ];
                meta.description = "PDF report of a run of the ESDM security tests";
              }
              ''
                run=${tests}/share/doc/esdm/security-tests
                doc=$out/share/doc/esdm/security-report
                mkdir -p $doc

                python3 ${tooling}/security_report.py \
                  --tests $run/tests.json \
                  --junit $run/testlog.junit.xml \
                  --source-root ${tests.src} \
                  --grammar ${pkgs.tree-sitter-grammars.tree-sitter-c}/parser \
                  --version ${tests.version} \
                  --revision ${self.shortRev or self.dirtyShortRev or "unknown"} \
                  --run-date "$(cat $run/run-date)" \
                  --output $doc/security-report.json
                cp ${tooling}/security_report.typ $doc/security-report.typ

                # Only the fonts typst carries, so the sandbox makes no
                # difference; it would keep its package cache below
                # XDG_CACHE_HOME.
                XDG_CACHE_HOME=$TMPDIR typst compile --ignore-system-fonts \
                  $doc/security-report.typ $doc/security-report.pdf

                cp $run/testlog.junit.xml $doc/
              '';

          # The design document, the formal verification report, the manual, the
          # slide deck and the poster from their Typst sources in
          # doc/typst, with doc/typst/Makefile: the figures are rendered
          # from their draw.io and PlantUML sources here.
          #
          #   nix build .#esdm-doc
          #   xdg-open result/share/doc/esdm/esdm-design-a4.pdf
          esdm-doc = pkgs.stdenvNoCC.mkDerivation rec {
            pname = "esdm-doc";
            inherit (self.packages.${system}.esdm) version;
            src = lib.fileset.toSource {
              root = ./.;
              fileset = lib.fileset.unions [
                ./doc/typst
                ./meson_options.txt
                # Inputs of check_identifiers.py and the documentation tools.
                (lib.fileset.fileFilter (file:
                  lib.any file.hasExt [ "c" "h" "in" "build" "py" ]
                ) ./.)
              ];
            };
            nativeBuildInputs = docTools;
            buildPhase = ''
              runHook preBuild
              ${docEnv}
              cores=$NIX_BUILD_CORES
              [ "$cores" -gt 0 ] || cores=$(nproc)
              make -C doc/typst -j"$cores" DRAWIO_SERIAL=1 VERSION=${version} \
                OUT="$out/share/doc/esdm"
              runHook postBuild
            '';
            dontInstall = true;
            meta.description = "ESDM design document, formal verification report, manual and slide deck";
          };

          esdm-coverage = coverageOf "esdm-coverage" self.packages.${system}.esdm;

          # The same, for the build carrying the eBPF entropy sources. A separate
          # report rather than more flags on the one above, because enabling them
          # changes which source is credited (es_sched_ebpf_entropy_rate against
          # a zeroed es_sched), so the numbers should not be pooled. The eBPF
          # programs themselves are not instrumented - clang builds them via a
          # custom_target that meson's b_coverage never reaches - so what the
          # report adds is the userspace side.
          esdm-coverage-ebpf =
            coverageOf "esdm-coverage-ebpf" self.packages.${system}.esdm-ebpf;

          # Likewise its own report rather than more flags on the default one:
          # NTG.1 changes when a DRNG counts as fully seeded and DRG.4 changes
          # how often it reseeds, so the two runs do not exercise the same
          # state machine and their numbers should not be pooled.
          esdm-coverage-ais2031 =
            coverageOf "esdm-coverage-ais2031" self.packages.${system}.esdm-ais2031;


          esdm-coverage-root = coverageRunnerOf {
            name = "esdm-coverage-run";
            cov = self.packages.${system}.esdm-coverage;
          };

          # clang and bpftool are only build time tools of the eBPF variant, so
          # they have to be on the path of the script that does the building -
          # esdm/es_ebpf/meson.build looks both of them up with find_program().
          esdm-coverage-ebpf-root = coverageRunnerOf {
            name = "esdm-coverage-ebpf-run";
            cov = self.packages.${system}.esdm-coverage-ebpf;
            extraRuntimeInputs = [
              pkgs.clang
              pkgs.bpftools
            ];
          };

          esdm-coverage-ais2031-root = coverageRunnerOf {
            name = "esdm-coverage-ais2031-run";
            cov = self.packages.${system}.esdm-coverage-ais2031;
          };

          # The runners above in a VM of their own - see coverageVmOf.
          # Tracking the rolling kernel for the same reason liveIso does: a
          # specific versioned attribute is one nixpkgs bump away from being
          # dropped.
          esdm-coverage-vm = coverageVmOf {
            name = "esdm coverage run as root in a VM";
            runner = self.packages.${system}.esdm-coverage-root;
            kernel = kernels.latest;
          };

          # The AIS 20/31 build on the patched kernel, with the kernel entropy
          # sources present.
          esdm-coverage-vm-ais2031 = coverageVmOf {
            name = "esdm AIS 20/31 coverage run as root in a VM";
            runner = self.packages.${system}.esdm-coverage-ais2031-root;
            kernel = kernels.latest;
          };

          # Unlike the ebpf_* checks - where running on a stock kernel is the
          # point, as needing no kernel patches is what the eBPF sources are
          # for - this one takes the patched kernel as well. The eBPF sources
          # are only part of what it covers, and es_kernel next to them needs
          # the module like it does in the run above.
          esdm-coverage-vm-ebpf = coverageVmOf {
            name = "esdm eBPF coverage run as root in a VM";
            runner = self.packages.${system}.esdm-coverage-ebpf-root;
            kernel = kernels.latest;
            extraConfig =
              { lib, ... }:
              {
                # See mkEbpfCheck: the test framework pins clocksource=acpi_pm,
                # which has no vDSO, so the eBPF sources' high resolution timer
                # probe fails and disables both of them before they ever load -
                # leaving the code this variant exists to cover unexecuted.
                boot.kernelParams = lib.mkAfter [ "clocksource=tsc" ];
              };
          };

          openssl-config =
            let
              esdm = self.packages.${system}.esdm;
            in
            pkgs.writeTextFile {
              name = "openssl.cnf";
              text = ''
                HOME                    = .
                RANDFILE                = $ENV::HOME/.rnd

                openssl_conf = openssl_init

                [openssl_init]
                providers = provider_sect

                [provider_sect]
                esdm = esdm_sect
                default = default_sect

                [default_sect]
                activate = 1

                [esdm_sect]
                activate = 1
                module = ${esdm}/lib/libesdm-rng-provider.so
              '';
            };

          openssl-config-pr =
            let
              esdm = self.packages.${system}.esdm;
            in
            pkgs.writeTextFile {
              name = "openssl.cnf";
              text = ''
                HOME                    = .
                RANDFILE                = $ENV::HOME/.rnd

                openssl_conf = openssl_init

                [openssl_init]
                providers = provider_sect

                [provider_sect]
                esdm = esdm_sect
                default = default_sect

                [default_sect]
                activate = 1

                [esdm_sect]
                activate = 1
                module = ${esdm}/lib/libesdm-rng-provider-pr.so
              '';
            };

        }
        # One build per compliant configuration, e.g. esdm-config-drg4: the
        # options of complianceConfigurations and configurationBuildFlags,
        # and the meson test suite as its check phase. Of the package esdm
        # it keeps the source, the build inputs and the fixup, not the meson
        # flags. The tests run unprivileged in the sandbox of the build, so
        # those needing root are skipped - see esdm-coverage-vm for these.
        # The log of the suite is kept next to the programs.
        // lib.mapAttrs' (
          name: flags:
          lib.nameValuePair "esdm-config-${name}" (
            self.packages.${system}.esdm.overrideAttrs (prev: {
              pname = "esdm-config-${name}";

              buildInputs = configurationBuildInputs prev.buildInputs;
              mesonFlags = configurationBuildFlags ++ flags;

              doCheck = true;
              checkPhase = ''
                runHook preCheck

                # The builder may be busy - give the tests that wait for
                # entropy room before they time out. Less than for the
                # instrumented builds: a test that hangs costs that time.
                meson test --print-errorlogs --timeout-multiplier 2

                runHook postCheck
              '';

              postInstall = (prev.postInstall or "") + ''
                mkdir -p $out/share/doc/esdm
                cp meson-logs/testlog.txt \
                  $out/share/doc/esdm/config-${name}-testlog.txt
              '';

              meta = prev.meta // {
                description = "ESDM in the compliant configuration ${name}, running the meson test suite";
              };
            })
          )
        ) complianceConfigurations
        # One out-of-tree esdm_es module build per defined kernel, e.g.
        # esdm_es_6_6 / esdm_es_latest, with the warnings of W=1 as errors.
        # These carry the debugfs testing interfaces, so they stay compiled
        # on every kernel; the module the checks and live systems load comes
        # from the kernel package set and leaves them out.
        // lib.mapAttrs' (
          name: kernel:
          lib.nameValuePair "esdm_es_${name}" (
            pkgs.callPackage ./kernel/esdm_es {
              inherit (pkgs) lib;
              inherit (kernel) kernel kernelModuleMakeFlags;
              enableTesting = true;
              werror = true;
            }
          )
        ) kernels
        # The same module without any entropy source, which only reports
        # system events to the ESDM (ESDM_ES_EVENTS), e.g.
        # esdm_es_events_6_6: against the stock kernels, as it needs no patch.
        // lib.mapAttrs' (
          name: kernel:
          lib.nameValuePair "esdm_es_events_${name}" (
            pkgs.callPackage ./kernel/esdm_es {
              inherit (pkgs) lib;
              inherit (kernel) kernel kernelModuleMakeFlags;
              buildIrq = false;
              buildSched = false;
              werror = true;
            }
          )
        ) stockKernels
        # One esdm_cdev module build per defined kernel, e.g. esdm_cdev_6_1 /
        # esdm_cdev_latest, with the warnings of W=1 as errors. Against the
        # stock kernels: the module needs no kernel patches.
        // lib.mapAttrs' (
          name: kernel:
          lib.nameValuePair "esdm_cdev_${name}" (
            pkgs.callPackage ./kernel/esdm_cdev {
              inherit (pkgs) lib;
              inherit (kernel) kernel kernelModuleMakeFlags;
              werror = true;
            }
          )
        ) stockKernels;

        # One live system per defined kernel version, e.g. live_6_18.
        nixosConfigurations = lib.mapAttrs' (
          name: kernel:
          lib.nameValuePair "live_${name}" (mkLiveSystem {
            inherit (self.packages.${system}) esdm;
            inherit kernel;
          })
        ) kernels;

        # nix develop
        devShells = {
          default = pkgs.mkShell {
            buildInputs = with pkgs; [
              libp11
              self.packages.${system}.botan3
              fuse3
              gnutls
              self.packages.${system}.json_c
              self.packages.${system}.leancrypto
              libbpf
              libkcapi
              libselinux
              openssl
              protobufc
              self.packages.${system}.jitterentropy
            ];
            nativeBuildInputs = with pkgs; [
              bpftools
              clang
              cmake
              meson
              ninja
              pkg-config
            ];
            packages = with pkgs; [
              bpftop
              bpftools
              bpftrace
              # clangd, clang-format, clang-tidy; same LLVM as clang above
              clang-tools
              sp800-90b-entropyassessment
            ];
          };

          # The tools and fonts of doc/typst/Makefile, the same as in
          # nix build .#esdm-doc:
          #   nix develop .#doc -c make -C doc/typst
          #
          # mkShell sets SOURCE_DATE_EPOCH to 1980: unset, make dates the
          # documents with the last commit.
          doc = pkgs.mkShell {
            packages = docTools ++ docDiffTools;
            shellHook = docFontEnv + ''
              unset SOURCE_DATE_EPOCH
            '';
          };

          # pcal and tlc of the check tla, for tests/tla/check.py:
          #   nix develop .#tla
          tla = pkgs.mkShell {
            packages = [
              pkgs.python3
              pkgs.tlaplus18
            ];
          };
        };

        # make diff of doc/typst/Makefile with the tools and fonts of
        # nix build .#esdm-doc: the three documents and the slide deck with
        # the changes since a git revision marked. It needs the history of
        # the checkout it is run in, so it is not a package:
        #   nix run .#esdm-doc-diff -- doc-1.2.3 [make variables, e.g. OUT=dir]
        apps.esdm-doc-diff = {
          type = "app";
          program = lib.getExe (
            pkgs.writeShellApplication {
              name = "esdm-doc-diff";
              runtimeInputs = docTools ++ docDiffTools;
              text = ''
                if [ $# -lt 1 ]; then
                  echo "usage: esdm-doc-diff <git revision> [make variables]" >&2
                  exit 2
                fi
                rev=$1
                shift
                top=$(git rev-parse --show-toplevel)
                export DRAWIO=drawio
                ${docFontEnv}
                exec make -C "$top/doc/typst" diff REV="$rev" "$@"
              '';
            }
          );
          meta.description = "ESDM documentation with the changes since a git revision marked";
        };

        # shortcut for development - track the rolling "latest" kernel so this
        # does not break when nixpkgs drops a specific versioned attribute.
        liveIso = self.nixosConfigurations.${system}.live_latest.config.system.build.isoImage;
      }
    );
}
