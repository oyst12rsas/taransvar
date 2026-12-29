# tarakernel VM test

Runtime test for `tarakernel/`. It loads the module into a disposable VM and runs real traffic through it. It complements the source checks in `tests/tarakernel_logging_test.py`; it does not replace review or a test on the TaraSec testbed.

**Never run it on a router or any machine you need.** It inserts a kernel module, floods traffic and loads and unloads the module repeatedly; a kernel bug can crash the machine.

## Quick start: compare two versions

On your workstation, with [Multipass](https://multipass.run) and git installed:

```
tests/tarakernel_vm/compare.sh                  # main vs. your current HEAD
tests/tarakernel_vm/compare.sh main my-branch   # any two git refs
```

The first run creates an Ubuntu 24.04 VM named `tarakernel-test` (override with `TK_VM=name`) and installs the build tools. Each version then runs in a freshly restarted VM, so memory leaked by one cannot affect the other. Both versions are tested with the harness from your working tree. The script prints each check, then a summary, and exits 0 only if the second ref passes everything.

## Running inside an existing VM

In any Linux VM with kernel headers:

```
sudo apt-get install -y build-essential linux-headers-$(uname -r) python3-scapy iperf3 hping3
sudo tests/tarakernel_vm/vm_test.sh tarakernel/
```

## What it checks

Two network namespaces (`10.1.0.2`, `10.2.0.2`) are routed through the VM, so their traffic crosses the PRE_ROUTING, FORWARD and POST_ROUTING hooks. Configuration is sent over netlink in taralink's format by `nlsend.py`.

| Check | Pass condition |
|---|---|
| T1 load | `insmod` succeeds (with `nf_conntrack` loaded) |
| T2 netlink | a `CONFIG` from an unprivileged user is not applied; a root `CONFIG` with `strlen % 4 == 0` and no NUL, as taralink sends it, is applied; a 70 KB payload is rejected |
| T3 malformed packets | ~9,900 truncated, inconsistent and fuzzed TCP/UDP/ICMP packets (`fuzz.py`), to the VM and through it, leave no kernel errors |
| T4 memory | during 15 s TCP, UDP and ICMP floods, unreclaimable slab grows less than 8 bytes per forwarded packet |
| T5 traffic | with a partner and tagging/reporting enabled: ping without loss, TCP throughput with iperf3 |
| T7 protected ports (before T6) | an infected LAN unit cannot reach `SSH_PORT` or `PROTECTED_PORTS` on the gateway's LAN address, through the gateway or through a port forward; other ports, clean units and severities at the threshold are unaffected; changed ports apply without a reload |
| T6 unload | unload, then 20 load/unload cycles without kernel errors |

After each step the kernel log is checked for `BUG:`, `Oops`, `WARNING:`, `Call Trace` and similar.

## Limits

- The stock Ubuntu kernel has no KASAN, so an out-of-bounds read or a use-after-free usually stays silent. "No kernel errors" is not proof of memory safety. A KASAN kernel would make those visible.
- No taralink, database or real partner routers: tagging between real partners still needs the TaraSec testbed.
- Throughput numbers are only comparable between runs on the same VM.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `compare.sh` | workstation | creates the VM, builds two git refs, runs both, prints a summary |
| `vm_test.sh` | VM, as root | builds one source tree and runs T1–T7 |
| `nlsend.py` | VM | sends one netlink message framed like taralink's `send_to_kernel()` |
| `protected_ports.sh` | VM | T7, run by `vm_test.sh` |
| `fuzz.py` | VM | sends malformed and fuzzed packets |
