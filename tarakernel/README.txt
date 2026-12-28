TaraSec kernel module — research prototype
==========================================

STATUS
------
This directory contains experimental kernel code used to test TaraSec's
cooperative-security and traffic-tagging concepts. It is not presented as a
production-hardened router/firewall module and should not be deployed on a
production router without independent security review, testing and hardening.

Security boundaries
-------------------
* TaraSec does not require application-payload inspection for its cooperative
  security model.
* The packet-interpreter hook is metadata-only. Application payload must not be
  copied or written to the kernel log.
* New packet parsing must validate skb/header bounds and use kernel-safe access
  methods before reading packet data.
* Experimental tagging currently uses TCP metadata and remains subject to
  protocol/interoperability research and independent validation.
* Debugging code that can destabilize the kernel must not be enabled in normal
  operation.

Development
-----------
Build against the running kernel headers with:

    make

The resulting tarakernel.ko is a development artifact. Load it only on a test
machine where a kernel failure or network interruption is acceptable:

    sudo insmod tarakernel.ko
    dmesg
    sudo rmmod tarakernel

Run `make clean` to remove generated build output.

Runtime test
------------
tests/tarakernel_vm/ loads the module in a disposable VM and checks the
netlink privilege rule, malformed packets, kernel memory per forwarded
packet, normal traffic and load/unload cycles. To compare your branch
against main (needs Multipass):

    tests/tarakernel_vm/compare.sh main HEAD

See tests/tarakernel_vm/README.md.

Logging
-------
Taralink resends the configuration every second, and every packet whose partner
tag changes is a separate event. Their trace lines ("Received: CONFIG",
"Instruction found", "IPs in array", "<PR|FW> to partner (changed)" and others)
use pr_debug, so normal operation does not fill the kernel log, the journal or
the dmesg table. Use pr_info only for state changes and errors. To see the
trace on a test machine (dynamic debug, no rebuild):

    echo 'module tarakernel +p' | sudo tee /sys/kernel/debug/dynamic_debug/control
    echo 'module tarakernel -p' | sudo tee /sys/kernel/debug/dynamic_debug/control

Before production use
---------------------
The kernel path needs a dedicated security review covering at least memory
safety, skb/header validation, concurrency/locking, malformed packets, resource
exhaustion, logging/privacy, fail-open/fail-closed behaviour, interoperability,
and fuzz/stress testing.

Logging
-------
Errors, infection changes and "configuration received" are logged with pr_info.
Per-packet detections (blacklisted address, traffic from an infected unit) use
pr_info_ratelimited so an attack cannot flood kern.log. The step-by-step
configuration parsing ("In the loop with configuration", "About to read
partners", "IPs in array", ...) is pr_debug and silent by default. To see it
while debugging, without rebuilding:

    echo 'module tarakernel +p' | sudo tee /sys/kernel/debug/dynamic_debug/control
    echo 'module tarakernel -p' | sudo tee /sys/kernel/debug/dynamic_debug/control
