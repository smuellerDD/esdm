#import "../template.typ": *

= Integrations <sec:integrations>

This chapter addresses integrators. Applications draw random numbers from the
#ac("ESDM") through the libraries they already use – OpenSSL, Botan, libgcrypt –
and through the protocol of the #ac("EGD")\; #ac("HSM", pl: true) and
smart cards feed the #ac("ESDM") in the other direction. Figure
@fig:integrations shows how the libraries reach the #ac("ESDM") server; section
@sec:using-languages covers Rust and Python.

#figure(
  image("../figures/integrations.svg", width: 85%),
  caption: [How the libraries reach the #ac("ESDM") and the one gate all their
    output passes],
) <fig:integrations>

== No Output Before the ESDM Is Seeded <sec:integration-gate>

None of the integrations returns a byte of the #ac("ESDM") before the
#ac("ESDM") is operational, for four reasons; the integrations that fall
back to the kernel by design are named below.

#paragraph[One gate in the server][Every random number a #ac("DRNG") of the
#ac("ESDM") generates originates from `esdm_drng_get()`
(`esdm/esdm_drng_mgr.c`), which refuses to produce one while the #ac("ESDM")
is not operational – its initial #ac("DRNG") not fully seeded – or its self
tests have not passed:]

```c
	if (!esdm_get_available() || !esdm_state_operational())
		return -EOPNOTSUPP;

	/*
	 * No bits are handed out unless the crypto implementations producing
	 * them are known to work: neither before the self tests ran nor after
	 * one of them failed.
	 */
	if (!esdm_selftest_crypto_passed())
		return -EOPNOTSUPP;
```

It checks the verdict of the self tests again after each generation and
wipes the chunk it generated if they failed in the meantime.

#paragraph[No generator of their own][The integrations run no #ac("DRNG") that
could produce output in the meantime. The instantiate and reseed operations
of the OpenSSL providers do nothing and every generate operation is one
request to the #ac("ESDM"). Botan's `ESDM_RNG` forwards every request.
libgcrypt's pool fills from the socket only. The one exception, the seed
source provider of OpenSSL, feeds OpenSSL's own #ac("DRBG"), which produces
nothing before its seed source has delivered.]

#paragraph[Waiting instead of short answers][Before the #ac("ESDM") is
operational, the server answers a request of the full or the prediction
resistance path with `-EAGAIN`, and the #ac("RPC") client repeats it, backing
off from 1 to 16 ms, until the answer is complete. The #ac("EGD") server holds a
blocking read back until it can serve all of it. A caller receives its
whole request or an error, never a short or zeroed buffer; on an error, the
OpenSSL providers and the #ac("EGD") client wipe the buffer.]

#paragraph[No fallback][A provider or `ESDM_RNG` that cannot reach the
#ac("ESDM") fails the request instead of falling back to another generator;
otherwise, binding a library to the #ac("ESDM") would be advisory only.
Only the `getrandom` shim and the #ac("CUSE") devices fall back to the kernel,
by design (table @tab:interfaces).]

#figure(
  table(columns: (auto, auto, 1fr, 1fr),
    table.header([Integration], [Interface], [#ac("ESDM", cap: true) not
    operational],
      [#ac("ESDM", cap: true) unreachable]),
    [OpenSSL #ac("RPC") providers], [#ac("RPC", cap: true)], [Waits], [OpenSSL
    error], [OpenSSL #ac("EGD") providers], [#ac("EGD", cap: true) 0x02], [Waits
    up to 60 s, then an error],
      [OpenSSL error],
    [Botan `ESDM_RNG`], [#ac("RPC", cap: true)], [Waits],
    [`Botan::System_Error`], [libgcrypt `rndegd`], [#ac("EGD", cap: true) 0x01,
    0x02], [Blocks], [Aborts the process], [`libesdm-getrandom.so`],
    [#ac("RPC", cap: true)], [Waits; `GRND_NONBLOCK`: `EAGAIN`],
      [Kernel `getrandom(2)`],
    [#ac("CUSE", cap: true) `/dev/random`], [#ac("RPC", cap: true)], [Waits],
    [Kernel device], [`esdm_cdev`], [#ac("EGD", cap: true) 0xeb], [Waits;
    `O_NONBLOCK`: `EAGAIN`],
      [`random` waits, `urandom` fails],
  ),
  caption: [Behavior of the integrations while the #ac("ESDM") is not
    operational or cannot be reached],
) <tab:integration-gate>

#paragraph[Status queries][`RAND_status()` of OpenSSL returns 1 if the
generator has been seeded with enough data and 0 otherwise (`RAND_add`(3)
@openssl-src). The OpenSSL providers report the state of the
#ac("ESDM") to it: ready while it is fully seeded – operational for
the #ac("EGD") providers –, not ready before and an error while it cannot be
reached. Botan's `is_seeded()` of `ESDM_RNG` returns true unconditionally. The
gate is the request, not the status query; a program that must not block on
its first request, or that fails when `RAND_status()` reports not ready, is
started after the #ac("ESDM") is seeded, with `esdm-tool --wait-until-seeded`
or the boot gate of section @sec:usage-boot-gate.]

== OpenSSL <sec:integration-openssl>

Five OpenSSL 3 providers (meson option `openssl-rand-provider`,
`esdm-openssl-provider`(7)) answer OpenSSL's random number requests from
the #ac("ESDM"):

#figure(
  table(columns: (auto, 1fr),
    table.header([Module], [Serves]),
    [`libesdm-rng-provider.so`], [#ac("RPC", cap: true): the
    full path,
      the prediction resistance path when OpenSSL asks for it],
    [`libesdm-rng-provider-pr.so`], [#ac("RPC", cap: true):
    always the
      prediction resistance path],
    [`libesdm-seed-src-provider.so`], [#ac("RPC", cap: true):
    only the seed
      source of OpenSSL's own #ac("DRBG")],
    [`libesdm-egd-provider.so`], [#ac("EGD", cap: true)
    socket;
      refuses requests for prediction resistance],
    [`libesdm-egd-provider-pr.so`],
    [#ac("EGD", cap: true)
      socket; always the prediction resistance read 0xe1],
  ),
  caption: [The OpenSSL providers of the #ac("ESDM")],
) <tab:openssl-providers>

#par(first-line-indent: 0pt)[Table @tab:if-ossl gives the identifier, the
name, the property and the algorithms of each module.]

The two #ac("RPC") providers for random numbers and the #ac("EGD") providers
register the four RAND algorithms of
OpenSSL – #acs("CTR")-, HASH- and #acs("HMAC")-#acs("DRBG") and SEED-SRC – and
route all of them to the #ac("ESDM"): the name an application requests selects
no construction, as the data comes from the #ac("ESDM") in every case. The
seed source provider registers SEED-SRC only. The
configuration of section @sec:usage-reading replaces OpenSSL's #ac("DRBG")
chain; every `RAND_bytes()` and `RAND_priv_bytes()` is then a request to the
#ac("ESDM") of at most 256 bytes: the providers report 256 bytes as their
`max_request`, and OpenSSL splits a larger request into generate calls of at
most that size (`evp_rand_generate_locked` in `crypto/evp/evp_rand.c`
@openssl-src). A
failed request puts `ESDM_R_RPC_FAILURE` or `ESDM_R_SHORT_RANDOM_DATA` – with
the #ac("EGD") providers `ESDM_EGD_R_TRANSFER_FAILURE` – on
OpenSSL's error stack, wipes the buffer and returns 0, which makes
`RAND_bytes()` fail.

The seed source provider keeps OpenSSL's own #ac("DRBG") running and only seeds
and reseeds it from the #ac("ESDM"). The following fragment replaces the two
sections of these names in the configuration of section @sec:usage-reading:

```ini
[esdm_sect]
activate = 1
module = /usr/lib64/libesdm-seed-src-provider.so

[random_sect]
seed = SEED-SRC
seed_properties = provider=esdm
```

OpenSSL creates its primary #ac("DRBG") with the seed source that the key
`seed` names as its parent (`rand_get0_primary` in `crypto/rand/rand_lib.c`
@openssl-src). The primary #ac("DRBG") then blocks in its instantiation until
the #ac("ESDM") is operational and generates nothing before it is
instantiated.
Many small requests then do not each incur a request to the #ac("ESDM"), but
OpenSSL's #ac("DRBG") produces the output: its claims apply, and the
#ac("ESDM") only provides its seed, from the full path or, when OpenSSL
requests prediction resistance, from the prediction resistance path.

The #ac("EGD") providers need a single stream socket and no #ac("RPC") client,
which suits a chroot or a seccomp sandbox; section @sec:usage-egd-sandbox
shows OpenSSH using them. Every provider survives a `fork()`: the client
libraries reconnect in the child. The following commands show whether OpenSSL
uses the provider:

```sh
openssl list -random-generators
openssl rand -hex 32
```

== Botan <sec:integration-botan>

Botan 3.7.0 and later contain `Botan::ESDM_RNG` @botan-src, a
`RandomNumberGenerator` drawing every request from the #ac("ESDM") over the
#ac("RPC") client library. It is a separate module, `esdm_rng`, which is
not built by default and is enabled with `./configure.py --with-esdm_rng`
(`configure.py` @botan-src); it can be used wherever Botan takes
a `RandomNumberGenerator&` – key generation, #ac("TLS"), padding. The
statements of this section about `ESDM_RNG` refer to
`src/lib/rng/esdm_rng/` in Botan 3.14.1 @botan-src:

```cpp
#include <botan/esdm_rng.h>
#include <botan/hex.h>
#include <iostream>

int main()
{
	Botan::ESDM_RNG rng;            // full path; ESDM_RNG(true): PR path
	auto key = rng.random_vec(32);  // waits until the ESDM is operational
	std::cout << Botan::hex_encode(key) << "\n";
}
```

```sh
c++ -std=c++20 -o example example.cpp $(pkg-config --cflags --libs botan-3)
```

Every request for random bytes is one call of
`esdm_rpcc_get_random_bytes_full`, or `_pr` for `ESDM_RNG(true)`; a failure
throws `Botan::System_Error`. Input an application passes to the generator
goes to the #ac("ESDM") with `esdm_rpcc_write_data`, without entropy credit,
so that it can add to the state of the #ac("ESDM") but never weaken it. The
instances of a process share one initialization of the #ac("RPC") client
library, which is counted by reference; `Botan::esdm_rng()` returns a
process-wide instance of the full path.

Botan also serves as a crypto backend of the #ac("ESDM") itself
(`crypto_backend=botan`, Botan 3.2 or later, section @sec:backends): it
then provides the #ac("DRNG") – an #ac("HMAC") #ac("DRBG") with SHA-512 or, with
`botan_drng_type=chacha20`, Botan's ChaCha #ac("RNG") – and the hash inside the
server, behind the gate of section @sec:integration-gate. Botan's #ac("DRNG")
instances there have no seed source of their own: only the #ac("ESDM") seeds
them, and an unseeded instance throws an exception, which the #ac("ESDM")
reports as an error.

== libgcrypt and GnuPG <sec:integration-libgcrypt>

The statements of this section about libgcrypt refer to its version
1.12.4 @libgcrypt-src. Where the C library has `getentropy`, libgcrypt is
configured with its gatherer `rndgetentropy`, which calls `getrandom(2)` or
`getentropy(3)` (`configure.ac`, `random/rndgetentropy.c`);
`libesdm-getrandom.so` redirects both to the #ac("ESDM"). Built with
`--enable-random=egd`, its standard random number generator gathers from an
#ac("EGD") socket instead (section @sec:usage-egd):

```sh
./configure --enable-random=egd --with-egd-socket=/run/esdm-egd.socket
gpg --gen-random 2 32 | xxd      # GnuPG built against this libgcrypt
```

libgcrypt's gatherer `random/rndegd.c` requests the available data with
command 0x01, at most 255 bytes, and the remainder with command 0x02, in
chunks of 255 bytes, until its demand is met. It reads without a timeout;
after a failed read it connects again, and it aborts the process when it
cannot connect or cannot write its request. Before the #ac("ESDM") is
operational, 0x01 returns an empty answer and 0x02 is held back, so libgcrypt
blocks: its pool cannot fill, and it outputs
nothing. An #ac("ESDM") that becomes unreachable causes the process to abort
instead of letting libgcrypt continue with less. Only libgcrypt's standard
generator (`random/random-csprng.c`) has an #ac("EGD") path; its #ac("DRBG"),
which it uses in its #ac("FIPS") mode (`random/random.c`), and its system
generator have none (`random/random-drbg.c`, `random/random-system.c`): a
libgcrypt in #ac("FIPS") mode is not served over the #ac("EGD")
interface.

== OpenSSH <sec:integration-openssh>

OpenSSH, here in version 10.6p2 @openssh-src, draws random numbers from two
sources: OpenSSL for the operations it performs
with libcrypto – the generation of #ac("RSA") and #ac("ECDSA") keys,
#ac("ECDH") over the #ac("NIST") curves, Diffie-Hellman – and
`arc4random_buf()` for its own primitives – ML-KEM, sntrup761, Curve25519 and
Ed25519 keys. The key exchange `mlkem768x25519-sha256`, the first of the
default list of `sshd_config`(5) and used by default since OpenSSH 10.0
@openssh-release-10-0, belongs to the second group.

#paragraph[Through OpenSSL][An OpenSSL provider serves the former, configured
with `OPENSSL_CONF` for `sshd` and `sshd-keygen`; `sshd` confines its children
with seccomp and therefore requires the #ac("EGD") provider (section
@sec:usage-egd-sandbox). `sshd`, `ssh` and `ssh-keygen` check
`RAND_status()` when they start and exit unless it reports ready (`seed_rng`
in `entropy.c`), which the providers do only once the #ac("ESDM") is seeded:
start these programs after the #ac("ESDM") is seeded (section
@sec:usage-boot-gate):]

```ini
# systemctl edit sshd.service, and sshd-keygen.service where it exists
[Unit]
Requires=esdm-wait-until-fully-seeded.service
After=esdm-wait-until-fully-seeded.service

[Service]
Environment=OPENSSL_CONF=/etc/ssl/openssl-esdm-egd.cnf
```

#paragraph[`arc4random_buf()`][glibc provides it from version 2.36 on and
obtains the bytes from the kernel with an internal call of `getrandom`
(`NEWS`, `stdlib/arc4random.c` @glibc-news). Neither a provider nor the
shim nor the #ac("CUSE") devices reach this call. Only when built against a C
library without the function does OpenSSH use its own implementation, which
obtains its seed with `RAND_bytes()` of OpenSSL
(`openbsd-compat/arc4random.c`, `openbsd-compat/bsd-getentropy.c`). A
preloaded library could replace glibc's function, but the key exchange runs
in `sshd-auth`, whose seccomp filter kills it on `socket(2)` and `connect(2)`
(section @sec:usage-egd-sandbox), which an #ac("RPC") client calls. On glibc,
either let `esdm-kernel-seeder` seed the kernel from the #ac("ESDM") or
restrict the key exchange to algorithms of OpenSSL:]

```sshd_config
# /etc/ssh/sshd_config.d/esdm.conf: ephemeral keys from OpenSSL's RAND
KexAlgorithms ecdh-sha2-nistp384,ecdh-sha2-nistp256
```

The list removes the hybrid post-quantum key exchanges, the default
`mlkem768x25519-sha256` among them. It covers the key exchange only: Ed25519
keys, host keys included, are still generated with `arc4random_buf()`.

== strongSwan <sec:integration-strongswan>

The statements of this section about strongSwan refer to its version
6.1.0 @strongswan-src. charon requests random numbers of three qualities
from its plugins: weak for
nonces and #ac("IV", pl: true), strong for session keys, true for key material
(`rng.h`).
Of the generators registered with at least the requested quality, it takes
one of the lowest quality and, among those, the first registered
(`crypto_factory.c`), that is, the first loaded – by default in the order
`rdrand`, `random`, `openssl`, `botan` (`configure.ac`). With
`charon.load_modular = yes`,
the option `load` of a plugin disables it (`no`) or sets its priority
(a number). Three plugins can take their random numbers from the #ac("ESDM")\;
`rdrand`, which offers all three qualities, loads before all of them and must
therefore not be loaded.

#paragraph[`random`][It offers strong and true random numbers from two
files, which can be the devices of `esdm_cdev`: they wait until the #ac("ESDM")
is operational and never fall back to the kernel. It offers no weak random
numbers; the next plugin, `openssl` or `botan`, provides them and then
requires the #ac("ESDM") as well:]

```strongswan
# /etc/strongswan.d/charon/esdm.conf
charon {
    plugins {
        random {
            random = /dev/esdm_random
            urandom = /dev/esdm_urandom
            strong_equals_true = yes  # strong from random, the full path
        }
        rdrand {
            load = no
        }
    }
}
```

#paragraph[OpenSSL][The plugin `openssl` loads `openssl.cnf`, so the
provider configuration of section @sec:integration-openssl serves its weak
and strong random numbers and the key exchanges OpenSSL computes. `random`
offers strong random numbers as well and loads before `openssl`: by the rule
above, charon takes the strong ones from `random`. That plugin is therefore
disabled with `load = no` or reads the devices of `esdm_cdev` as shown above.
`openssl` offers no true random numbers; `random` or `botan` provides them.
The configuration is set for the unit:]

```ini
# systemctl edit strongswan.service
[Service]
Environment=OPENSSL_CONF=/etc/ssl/openssl-esdm.cnf
```

#paragraph[Botan][From strongSwan 6.0.6 on, the options
`charon.plugins.botan.rng.strong` and `charon.plugins.botan.rng.true` name
the generator of Botan that the plugin `botan` uses (`conf/plugins/botan.opt`,
`NEWS`). Botan 3.7 and later built with the module `esdm_rng` create a
`Botan::ESDM_RNG` for the names `esdm-full`, the full path, and `esdm-pr`,
the prediction resistance path (`botan_rng_init` in
`src/lib/ffi/ffi_rng.cpp` @botan-src). The plugin then serves all three
qualities from the
#ac("ESDM") and the key exchanges Botan computes; as it loads after the
other three, these are disabled:]

```strongswan
# /etc/strongswan.d/charon/esdm.conf
charon {
    plugins {
        botan {
            rng {
                strong = esdm-full  # weak and strong
                true = esdm-pr
            }
        }
        rdrand {
            load = no
        }
        random {
            load = no
        }
        openssl {
            load = no
        }
    }
}
```

#par(first-line-indent: 0pt)[`swanctl --list-algs` lists the loaded
algorithms with the plugin implementing each, the random number generators
among them.]

== The EGD Protocol <sec:integration-egd>

The #ac("EGD") sockets map the semantics of the protocol (section @sec:if-egd) onto
the gate:

#figure(
  table(columns: (auto, 1fr, 1fr),
    table.header([Command], [#ac("ESDM", cap: true) not operational],
    [Operational]), [0x01, 0xe0: read, non-blocking], [Empty answer], [Up to the
    requested
      bytes],
    [0x02, 0xe1: read, blocking], [Held back until complete], [The
      requested bytes],
    [0xe2: `/dev/urandom` read], [Empty answer], [Up to the requested bytes:
      short at a reseed limit of the #ac("DRNG") or on an error],
    [0xeb: bulk read], [Empty answer], [As the read it names: 0x01, 0xe0 or
      0xe2],
    [0x03: write], [Inserted, credited for #ac("UID") 0 only],
      [Inserted, credited for #ac("UID") 0 only],
    [0xec: bulk insert], [Inserted, never credited],
      [Inserted, never credited],
  ),
  caption: [The #ac("EGD") reads and writes before and after the #ac("ESDM") is
    operational
  – 0xe0
    and 0xe1 from the prediction resistance #ac("DRNG")],
) <tab:egd-gate>

The server never blocks on a client: a held-back read parks its
connection, which processes no further command until it is answered, so
the answers keep their order, while the single #ac("EGD") worker serves the
other clients. A read that finds the #ac("ESDM") operational but its
#ac("DRNG", pl: true) waiting for a reseed is held back for at most a second
instead of receiving an empty answer, so that an
empty answer means "not operational". An unknown or malformed command
closes the connection. Clients are, besides libgcrypt and the OpenSSL
providers, `esdm_cdev` (section @sec:host-guest) and the backend `rng-egd`
of QEMU, which obtains entropy from a daemon on the host over a character
device (`qemu-options.hx` @qemu-options).

== Other Integrations <sec:integration-other>

`libesdm-getrandom.so`, preloaded with `LD_PRELOAD`, serves `getrandom(2)`
and `getentropy(3)`, and the #ac("CUSE") daemons serve `/dev/random` and
`/dev/urandom`. Table @tab:interfaces gives the path each flag of these
interfaces selects, table @tab:integration-gate their behavior while the
#ac("ESDM") is not operational. Of them, only the #ac("CUSE") `/dev/urandom`
and `getrandom(2)` with `GRND_INSECURE` serve the kernel #ac("RNG") before the
#ac("ESDM") is operational, as they promise output without waiting (table
@tab:path-classes). `esdm-kernel-seeder` waits for a full buffer before it
credits entropy to the kernel.

== Testing the Integrations <sec:integration-tests>

The #ac("EGD") server tests (`tests/egd`) check the behavior before the
#ac("ESDM") is
operational with their own server: the state reads "not operational",
0xe2, 0xe0 and every bulk read return empty answers, a blocking read remains
unanswered, does not overtake a pipelined command and arrives once the
#ac("ESDM") is seeded, while other clients are served.
`tests/openssl-rand-provider` exercises `libesdm-rng-provider.so`,
`libesdm-seed-src-provider.so` and `libesdm-egd-provider.so` through
`RAND_bytes()` and `EVP_RAND`, with and without prediction resistance, and
both #ac("EGD") providers against a test peer that records their read
commands, the ordinary one also with the peer absent. Only the replay of its
fuzz harness covers `libesdm-rng-provider-pr.so` (section @sec:fuzzing). The
machines `egd_gnupg`
and `egd_openssh` run GnuPG and OpenSSH on the #ac("ESDM") and stop and restart
it: the consumers fail while it is stopped and recover once it runs again
(section
@sec:vm-tests). These tests start once the #ac("ESDM") is seeded; Botan's
`ESDM_RNG` has no test in the #ac("ESDM").

== Hardware Security Modules and Key Management Systems <sec:hsm>

An #ac("HSM"), a smart card or the random number generator of a key management
system feeds the #ac("ESDM") as an external entropy source (section
@sec:ext-es): a separate provider process reads the device and serves its data
on a Unix domain socket, which `esdm-server --es_ext` reads. The vendor code
runs in the provider, with the privileges the device needs, never in the
#ac("ESDM")\; a crash of a provider affects only the provider itself. The
#ac("ESDM") server reads one external entropy source; figure @fig:hsm-provider
shows the providers that can take this role.

#figure(
  image("../figures/hsm-provider.svg", width: 100%),
  caption: [#ac("HSM", pl: true, cap: true), smart cards, key management systems
  and #ac("REST") services as
    the external entropy source – solid the default, dashed the
    alternatives],
) <fig:hsm-provider>

#paragraph[PKCS\#11][`esdm-es-pkcs11` serves any #acs("PKCS")\#11 token – an
#ac("HSM"), a #ac("USB") token, a smart card, SoftHSM – through
`C_GenerateRandom`, which "generates random or pseudo-random data" (section
5.19.2 @pkcs11-base): the interface does not distinguish a physical
generator from a deterministic one; the operator therefore sets the rate. It
tests the token it binds, on binding and on every
self test of the #ac("ESDM"): two reads must differ. Section
@sec:tool-esdm-es-pkcs11 describes how it selects the token, obtains the
#ac("PIN") and searches for a missing token again, and shows the
configuration of its systemd unit:]

```sh
meson setup build -Des_pkcs11=enabled -Des_pkcs11_entropy_rate=256
esdm-es-pkcs11 --module /usr/lib/pkcs11/vendor-hsm.so --token_label RNG \
  --pin_file /etc/esdm/hsm.pin --socket /run/esdm-es-ext.socket \
  --entropy_rate 256 --group "$(id -gn nobody)"
esdm-server --es_ext /run/esdm-es-ext.socket   # in a second terminal
```

#paragraph[Smart cards, YubiKey, Nitrokey][Two providers cover these
devices. The tools of OpenSC, `pkcs11-tool --generate-random` and
`opensc-tool --send-apdu` @opensc-tools, show which of the two a device
answers, before the #ac("ESDM") is configured:]

- Devices with a #acs("PKCS")\#11 module use `esdm-es-pkcs11`, for example a
  YubiKey with `libykcs11.so` of yubico-piv-tool @yubico-ykcs11. The provider
  logs in only if the token requests it; whether `C_GenerateRandom` needs a
  login is left to the token, which may answer `CKR_USER_NOT_LOGGED_IN`
  @pkcs11-base.

  ```sh
  pkcs11-tool --module /usr/lib/libykcs11.so --generate-random 32 | xxd
  ```

- Cards answering the command GET CHALLENGE of ISO/IEC 7816-4 through
  `pcscd` use `esdm-es-pcsc`, without an application or a #ac("PIN"). The
  standard itself was not available; the OpenPGP card specification, which
  builds on it, gives the command as CLA 00, INS 84, P1 00, P2 00 with the
  length in Le, optional for a card and always permitted (sections 4.4.1 and
  7.2.15 @openpgp-card). The command below determines whether a card answers
  it.

  ```sh
  opensc-tool --send-apdu 00:84:00:00:10   # GET CHALLENGE, 16 bytes
  esdm-es-pcsc --socket /run/esdm-es-ext.socket --entropy_rate 256 \
    --group "$(id -gn nobody)"
  ```

#par(first-line-indent: 0pt)[`esdm-es-pcsc` declares no entropy rate:
configure the rate of the card's assessment, as above, or the #ac("ESDM")
credits its data with nothing. A request fails at once while another program
holds a transaction on the card – GnuPG's `scdaemon` assumes exclusive access
to a card unless its option `pcsc-shared` is set @gnupg-scdaemon. A chip certified with
a PTG.2 or PTG.3 generator is a source that the DRG.4 and PTG.3
configuration of section @sec:drg4-ptg3 admits (DRG.4.1 @ais2031).]

#paragraph[KMIP and REST][A key management system that speaks #ac("KMIP")
is served by `esdm-es-kmip`, with the operation #ac("RNG") Retrieve (section
4.35 @kmip-spec) over #ac("TLS") and a client certificate (section
@sec:tool-esdm-es-kmip). It requests the bytes when the #ac("ESDM") asks for
them; `--kmip_timeout` bounds each step, and a server that cannot be reached
delivers no entropy. No provider is shipped for a proprietary #ac("REST")
interface; a small provider built on `libesdm_es_ext` connects it (section
@sec:writing-es-ext). Its `get_entropy` must not block for long, as a
#ac("DRNG") waits for it: such a provider can fetch in the background, over
mutually authenticated #ac("TLS"), and answer from a buffer. An empty buffer
answers with an error, which the #ac("ESDM") credits with nothing:]

```c
/* get_entropy: from a buffer that a thread refills over REST */
static int kms_get_entropy(void *ctx, uint8_t *buf, size_t buflen,
			   uint32_t *entropy_bits)
{
	struct kms_source *kms = ctx;

	if (kms_buffer_take(kms, buf, buflen))	/* not enough fetched yet */
		return -EAGAIN;			/* credited with nothing */

	/* the rate of the vendor's assessment of the RNG of the KMS */
	*entropy_bits = (uint32_t)(buflen * 8 * kms->rate / 256);
	return 0;
}
```

#paragraph[Crediting][The #ac("ESDM") credits a block with the claim of the
provider, at most at the rate it declares and capped by
`es_ext_entropy_rate`; `es_ext_peer_uid` names the only user besides root a
provider may run as, so that no other user can feed data credited as
entropy. Credit an #ac("HSM") or a key management system at the rate its
certification gives. That certification also decides whether the device
counts for DRG.4. Requirement DRG.4.1 of
#ac("AIS") 20/31 version 3.0 @ais2031 requires seed material of a PTG.2 or
PTG.3 generator or of a physical true #ac("RNG") with a stated entropy per
bit. An `ais2031_drg4` build therefore claims DRG.4 with an #ac("HSM") only
when its certificate states such a generator and every other source is
credited with nothing (section @sec:physical-es). A credited external
entropy source is part of the randomness source of the #ac("ESDM").
Requirement DRT.1.2 places this source and all #ac("DRNG", pl: true) of a
tree inside one security boundary @ais2031. A key management system reached
over the network has to lie inside it for a DRT.1 claim (section
@sec:drt1), which the evaluation decides.]

#paragraph[Without a provider][A daemon can also write the data into the
auxiliary pool with `esdm_rpcc_rnd_add_entropy` or `RNDADDENTROPY`, credited
only for root. Such data has no slot, self test or status in the
#ac("ESDM")\; a provider is therefore preferable.]
