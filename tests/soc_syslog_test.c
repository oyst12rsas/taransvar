/* Checks which syslog messages count as threats. No database or network is used. */
#define main taralink_main
#include "../taralink/taralink.c"
#undef main
#include <assert.h>

static void expect(const char *msg, const char *service, int noise)
{
    struct _AttackEvent ev;
    const char *found = identify_event(msg, &ev);
    if ((found == NULL) != (service == NULL) || (found && strcmp(found, service) != 0)) {
        fprintf(stderr, "expected %s, got %s: %s\n", service ? service : "none", found ? found : "none", msg);
        exit(1);
    }
    if (found && is_noise_event(&ev) != noise) {
        fprintf(stderr, "wrong noise result for: %s\n", msg);
        exit(1);
    }
    if (!found) assert(ev.src_ip[0] == 0 && ev.dst_ip[0] == 0);
}

int main(void)
{
    /* Recognised formats, as documented in soc_syslog.c. */
    expect("IN=eth0 OUT= MAC= SRC=1.2.3.4 DST=10.0.0.1 LEN=60 PROTO=TCP SPT=12345 DPT=22", "iptables", 0);
    expect("srcip=1.2.3.4 srcport=12345 dstip=10.0.0.1 dstport=22 proto=6 action=deny", "fortinet", 0);
    expect("%ASA-6-106100: access-list denied tcp 1.2.3.4/12345 -> 10.0.0.1/22", "cisco", 0);
    /* Status lines and free text are not threats. */
    expect("<30>1 2026-12-01T09:43:44.193941+00:00 wt-gw1 python3 - -  Status: {\"msg\":null,\"dbScan\":9,\"ip\":0}", NULL, 0);
    expect("<34>1 2026-04-09T08:33:12Z firewall1 app1 1234 ID47 something happened", NULL, 0);
    expect("", NULL, 0);
    /* Normal network chatter. */
    expect("IN=eth0 OUT= MAC= SRC=0.0.0.0 DST=255.255.255.255 LEN=328 PROTO=UDP SPT=68 DPT=67", "iptables", 1);
    expect("IN=eth0 OUT= MAC= SRC=10.0.0.5 DST=224.0.0.251 LEN=60 PROTO=UDP SPT=5353 DPT=5353", "iptables", 1);
    expect("IN=eth0 OUT= MAC= SRC=10.0.0.5 DST=255.255.255.255 LEN=60 PROTO=UDP SPT=1 DPT=2", "iptables", 1);
    /* Addresses at the edges of the multicast range. */
    struct _AttackEvent ev;
    struct { const char *src, *dst; int noise; } a[] = {
        {"1.2.3.4", "223.255.255.255", 0}, {"1.2.3.4", "224.0.0.0", 1}, {"1.2.3.4", "239.255.255.255", 1},
        {"1.2.3.4", "240.0.0.1", 0}, {"-1", "10.0.0.1", 1}, {"1.2.3.4", "", 1},
    };
    for (size_t i = 0; i < sizeof(a)/sizeof(a[0]); i++) {
        memset(&ev, 0, sizeof(ev));
        snprintf(ev.src_ip, sizeof(ev.src_ip), "%s", a[i].src);
        snprintf(ev.dst_ip, sizeof(ev.dst_ip), "%s", a[i].dst);
        if (is_noise_event(&ev) != a[i].noise) { fprintf(stderr, "wrong result %s -> %s\n", a[i].src, a[i].dst); return 1; }
    }
    puts("SOC syslog threat checks passed");
    return 0;
}
