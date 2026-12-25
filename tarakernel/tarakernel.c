//tarakernel.c
//Kernel 5.4.0 version originally taken from https://gist.github.com/arunk-s/c897bb9d75a6c98733d6

//(Originally taken from) https://stackoverflow.com/questions/15215865/netlink-sockets-in-c-using-the-3-x-linux-kernel?lq=1

//10 is full system, 1 is just running the core system without and hokks or messages sent...
#define SYSTEM_OPERATION_LEVEL 10

#define C_VERSION 16
#define DEBUG_VERSION C_VERSION

/*There is some unsolved problem related to C_SEGMENT_MAX_SIZE. If we use 4000, the system can only store around 10 addresses to block, 
partners or whatever before freezing. We should figure out why and find the optimal value before needing the big numbers.*/
//#define C_SEGMENT_MAX_SIZE 4000
//#define C_SEGMENT_MAX_SIZE 50 Test with this....
#define C_SEGMENT_MAX_SIZE 1000

#include <linux/module.h>
#include <net/sock.h>
#include <linux/netlink.h>
#include <linux/skbuff.h>

/*Netfilter includes*/
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_ecache.h>

#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/skbuff.h>
#include <linux/timer.h>
#include <linux/jiffies.h>



#include "module_globals.h"
#include "tarakernel.h"
//#define CONFIG_MODULE_SIG 0

#define KSOCKET_NAME	"tarakernel"
#define KSOCKET_VERSION	"0.0.1"
#define KSOCKET_DESCPT	"Taransvar Security Solution"
#define KSOCKET_AUTHOR	"http://taransvar.no"
#define KSOCKET_DATE	"2025-01-13"

MODULE_AUTHOR(KSOCKET_AUTHOR);
MODULE_DESCRIPTION(KSOCKET_NAME"-"KSOCKET_VERSION"\n"KSOCKET_DESCPT);
MODULE_LICENSE("Dual BSD/GPL");

//Notes... sturcts are mostly defined in taralink.h
static unsigned int bReceivedConfiguration = 0;

/* Root-only bounded test override. Expiry is enforced on every packet even if
 * userspace or the DB disappears; doTagging and assistance enforcement remain. */
static unsigned long demo5_pause_until;
static unsigned long demo5_pause_deadline;
static int demo5_pause_set(const char *value, const struct kernel_param *kp)
{
    unsigned long until;
    unsigned long now = (unsigned long)ktime_get_real_seconds();
    int rc = kstrtoul(value, 0, &until);
    if (rc)
        return rc;
    if (until && until == READ_ONCE(demo5_pause_until))
        return 0; /* Polling/replay must not extend the monotonic deadline. */
    if (until && (until <= now || until - now > 180))
        return -EINVAL;
    WRITE_ONCE(demo5_pause_deadline, until ? (unsigned long)ktime_get_boottime_seconds() + until - now : 0);
    WRITE_ONCE(demo5_pause_until, until);
    return 0;
}
static const struct kernel_param_ops demo5_pause_ops = {
    .set = demo5_pause_set,
    .get = param_get_ulong,
};
module_param_cb(demo5_pause_until, &demo5_pause_ops, &demo5_pause_until, 0600);
MODULE_PARM_DESC(demo5_pause_until, "Demo 5 tagging pause UTC expiry; root only, maximum 180 seconds");


void warn(char *lpMsg);
int isprintable(char ch);
//int packetInterpreter(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);
int initPacket(struct _PacketInspection *pPacket, struct sk_buff *skb, const struct nf_hook_state *state, bool bSetupOwned);
struct _PacketInspection *getPacketInfo(void *priv, struct sk_buff *skb, const struct nf_hook_state *state);
void checkFree(struct _PacketInspection *pPacket, bool bLeavingPostRouting);
int isRequestForThreatElaboration(char *lpPayload,  struct iphdr *iph, struct udphdr *udph);
struct _Remote_infection *initElaboratedThreatInfo(struct _PacketInspection *pPacket);
__be32 hexstr_to_ip(const char *str);


void sendMessage(int pid, char *msg);
void sendMessage2(int pid, char *lpReply);
void checkRequestForStatus(int pid, char *lpPayload);  //module_status.c
void test_send_message(int pid, char *lpMsg);
void checkTimedOperation(void);
int inspectThis(u32 sourceIp);
char *interpretSetup(char *lpBlockDescriptor, char *lpIpList);
char *interpretInspection(char *lpBlockDescriptor, char *lpIpList);
void listAssistRequests(void);
int requestedAssistance(unsigned int ipAddress, unsigned int nPort);
struct _InfectionSpecification *isInfected(volatile uint32_t ipAddress);
void removeInfection(volatile uint32_t ipAddress, volatile uint32_t ipNettmask, short port);
bool trafficReportToTaralinkFound(int nProcessId);
void sendCheckRequests(int nProcessId);
void checkPartner(u32 nIp);
unsigned int tagThePacket(struct _PacketInspection *pPacket, const struct nf_hook_state *state, struct _InfectionSpecification *pInfected);	//module_tagging.c
int isNewConnection(struct sk_buff *skb);
void saveStolenPackage(struct _PacketInspection *pPacket);
uint8_t getDscp(struct _PacketInspection *pPacket);
void setDscp(struct iphdr *iph, uint8_t newDscp);
void recalcChecksum(struct _PacketInspection *pPacket);
void listInfectionsPointerList(void);
void setRemoteInfection(struct _Remote_infection *pRemoteInfection, struct _PacketInspection *pPacket, unsigned int dOwners_id, unsigned int dInfected, unsigned int dVersion, unsigned int nInfectionId, unsigned int nSeverity, unsigned int nBotnetId, char *lpInfo);
int clearIncomingTag(struct _PacketInspection *pPacket);
void testing(char *lpCalledFrom, struct _PacketInspection *pPacket);

//Old one: static unsigned int sendUdpPackageAndQueueRetransmit(struct sk_buff *skb, const struct nf_hook_state *state, char *lpString);
static unsigned int sendUdpThreatPackage(__be32 destIp, __be32 sourceIp, __be16 sourcePort, struct _InfectionSpecification *pInfection);
static unsigned int queueRetransmit(struct sk_buff *skb, const struct nf_hook_state *state);

static int send_udp_json(__be32 daddr, __be16 dport, const char *json);

void checkThatTcp(struct _PacketInspection *pPacket, char *lpFromWhere);	//260320 - asdf... got problem with this....
//static void send_to_user(const char *msg);

//static int tcp_read_timestamp_option(struct sk_buff *skb, __be32 *tsval_be, __be32 *tsecr_be);
//static int tcp_set_timestamp_option(struct sk_buff *skb, bool set_tsval, __be32 new_tsval_be, bool set_tsecr, __be32 new_tsecr_be);

#define IPADDRESS(addr) \
	((unsigned char *)&addr)[3], \
	((unsigned char *)&addr)[2], \
	((unsigned char *)&addr)[1], \
	((unsigned char *)&addr)[0]

static char *cBlockDescriptor[] = {"SERVERS","INFECTIONS","WHITE_LIST","BLACK_LIST","PARTNERS","INSPECT","HONEYPORT","ASSIST","DROP"};

static struct _Setup *pSetup = NULL;
static struct timer_list my_timer;

/*
 * A newly observed threat tag is security-significant and should not wait for
 * the normal traffic batching interval. Wake the existing timer immediately;
 * the actual report remains serialized by sendTrafficReport().
 */
static void scheduleImmediateTrafficReport(void)
{
	if (!pSetup)
		return;

	if (!pSetup->bSendTrafficReport) {
		pSetup->bSendTrafficReport = true;
		mod_timer(&my_timer, jiffies + 1);
	}
}

/* Read-only capability flag used to distinguish this corrected fail-open build
 * from legacy builds that dropped forwarded traffic without configuration. */
static bool fail_open_without_config = true;
module_param(fail_open_without_config, bool, 0444);
MODULE_PARM_DESC(fail_open_without_config,
	"Forward packets while taralink configuration is unavailable");

/*
 * Runtime diagnostics. Level 0 keeps only warnings/errors, level 1 reports
 * lifecycle and security events, level 2 traces tagging decisions, and level
 * 3 enables packet-level tracing. Keep the production default inexpensive.
 */
static unsigned int debug_level = 1;
module_param(debug_level, uint, 0644);
MODULE_PARM_DESC(debug_level,
	"Diagnostics: 0=warnings, 1=events, 2=tag decisions, 3=packet trace");

#define tk_debug(level, fmt, ...) \
	do { if (unlikely(debug_level >= (level))) \
		pr_info("tarakernel: " fmt, ##__VA_ARGS__); } while (0)

#define tk_debug_ratelimited(level, fmt, ...) \
	do { if (unlikely(debug_level >= (level))) \
		pr_info_ratelimited("tarakernel: " fmt, ##__VA_ARGS__); } while (0)

#include "module_configuration.h"
#include "module_store_configuration.h"
#include "module_packet_interpreter.h"

#include "module_TCP_functions.c"

#include "module_pre_routing_handler.c"
#include "module_status.c"
#include "module_timed_operations.c"
#include "module_packet_interpreter.c"
#include "module_store_configuration.c"

#include "module_forwarding.c"
#include "module_configuration.c"
#include "module_pointer_list.c"
#include "module_tagging.c"
#include "module_stolen.c"

#define NETLINK_USER 31

void warn(char *lpMsg){
	/* Previously sprintf'd an unbounded message into an unchecked 255-byte
	 * kmalloc; printk can format it directly. */
	printk(KERN_DEBUG "tarakernel (ver %d): %s", DEBUG_VERSION, lpMsg);
}

void sendMessage(int pid, char *msg)
{
	struct nlmsghdr *nlh;
	int msg_size;
	int res;
	struct sk_buff *skb_out;
	msg_size=strlen(msg)+1;
	skb_out = nlmsg_new(msg_size,0);
	if(!skb_out)
	{
		printk(KERN_ERR "tarakernel: **** ERROR **** Failed to allocate new skb\n");
		return;
  	} 
	nlh=nlmsg_put(skb_out,0,0,NLMSG_DONE,msg_size,0);  
	if (!nlh)
	{
		kfree_skb(skb_out);
		return;
	}
	NETLINK_CB(skb_out).dst_group = 0; /* not in mcast group */
	memcpy(nlmsg_data(nlh),msg,msg_size);

	res=nlmsg_unicast(pSetup->nl_sk,skb_out,pid);

	if(res<0)
		printk(KERN_INFO "tarakernel: **** Error **** while sending to taralink\n");
	else
	{
		if (pSetup->cShowInstructions.bits.showOther)
			printk(KERN_INFO "tarakernel: Sent to taralink: %s\n", msg);
	}
}

void sendTestMessage(int nProcessId);
void sendTestMessage(int nProcessId)
{
}

int udpMsgFromSender(char *lpPayload);
int udpMsgFromSender(char *lpPayload)
{
    //************************ WARNING **************************** */
    //Exchanging threat info happens several places. Search for THREAT_INFO_EXCHANGE
    //Here is about sending extended threat info to new connections (altert is sent by tagging the packet header. The rest in UDP message)

	/*NOTE! This function is used both when:
		- Tarakernel at router forwards traffic from internal infected unit to new connections
		- When threat information is changed on router - it sends update info to partners that have established connection
		- MAYBE... also when target receives tagged traffic but doesn't have the extended threat info. E.g due to restart
		SO: DON'T CHANGE THE FORMAT WITHOUT ENSURING THAT IT CAN STILL HANDLE ALL INSTANCES
		CURRENTLY, the last one is not handled... it's only sending 5 fields, 9 are expected....
	*/

    /*260512 (reply to receivers request for info??):
	 ***** RECEIVED UDP message from sender via taralink: UDP_JSON:0A640069:50652^0^7^4^13^0^0^MMMMM

    What it looks like in taralink:
    UDP from 10.100.0.1:38003 -> UDP_JSON:0A640069:37334^0^7^4^13^0^0^MMMMM

    About to interprete: 0A640069:37334^0^7^4^13^0^0^MMMMM
    Unable to decode.. 1 fields founs
	Then it forwards to tarakernel (ends up here here)
    */

	if (!strcmp(lpPayload, "request_tarakernel_status"))
	{
//		pr_info("tarakernel: Request for info skipped: %s\n", lpPayload);
		return 0;
	}

	pr_info("tarakernel SENDING: ***** RECEIVED UDP message from sender: %s\n", lpPayload);

	//Search "Tagging UDP msg coding/decoding" for usage in source	(in module_tagging.c)
	//Coded by: sprintf(cUdpTagString, "%d:%d^%d^%d^%d", pPacket->ip_header->saddr, pPacket->tcp_header->source , cUnion.cTag.version_no, cUnion.cTag.presumed_infected, cUnion.cTag.botnet_id);
	unsigned int sIp, sPort, dVersion, dInfected, dOwners_id;
	char cSourceIp[100], cPrefix[100];
	unsigned int nInfectionId, nSeverity, nBotnetId;
	char cInfo[256];

	//Search for THREAT_INFO_EXCHANGE to find where it's generated
	int nFlds = sscanf(lpPayload, "%99[^ ] %99[^:]:%d^%d^%d^%d^%d^%d^%d^%255[^\n]", cPrefix, cSourceIp, &sPort, &dVersion, &dInfected, &dOwners_id, &nInfectionId, &nSeverity, &nBotnetId, cInfo);

	#define N_FIELDS_EXPECTED 10
		
	if (nFlds == N_FIELDS_EXPECTED)
	{
		sIp = hexstr_to_ip(cSourceIp);
		__be32 networkIp = sIp;	//asdfasdf was (htonl(sIp))
		__be16 networkPort = htons(sPort);
		bool bRegister = true;
		bool bRegistered;
		pr_info("tarakernel SENDING: ******* UDP threat info (via taralink) received: %pI4(%s):%d^%d^%d^%d, InfID: %d, sev: %d, botnet: %d, info: %s\n",
				&networkIp, cSourceIp, sPort, dVersion, dInfected, dOwners_id, nInfectionId, nSeverity, nBotnetId, cInfo);
		struct _Remote_infection *pRemoteInfection = findRemoteInfectionInfoReceived(networkIp, networkPort, bRegister = 1, &bRegistered);	

		if (!pRemoteInfection)
		{
			pr_warn("tarakernel: ********* ERROR ********** Unable to allocate memory for remote infection info.\n");
			return 0;
		}

		if (!bRegistered)
		{
			/*	bool bChanged = 0;

				if (!pRemoteInfection->lpInfo || strcmp(pRemoteInfection->lpInfo, cInfo))
				{
					pr_warn("tarakernel: ***** WARNING ***** Info is updated... Should have been changed... (%s -> %s)\n", pRemoteInfection->lpInfo, cInfo);
					bChanged = 1;
				}*/

			pr_info("tarakernel SENDING: Already have info for %pI4:%d - updated\n", &networkIp, sPort);
		}

		setRemoteInfection(pRemoteInfection, NULL, dOwners_id, dInfected, dVersion, nInfectionId, nSeverity, nBotnetId, cInfo);
		return 1;
	}

	pr_info("tarakernel SENDING: ****** ERROR ***** UDP message decoding failed. Found %d fields. Should have been %d\n", nFlds, N_FIELDS_EXPECTED);

	return 0;
}

/* Largest netlink payload accepted from taralink. Configuration batches are
 * well below this; anything larger is rejected rather than parsed. */
#define TK_NL_MAX_PAYLOAD (64 * 1024)

static void handle_nl_payload(struct nlmsghdr *nlhead, char *lpPayload);

static void hello_nl_recv_msg(struct sk_buff *skb)
{
	/*
	 * Netlink unicast to a kernel socket is permitted for any local process,
	 * so the sender must be authorised here: only a process with
	 * CAP_NET_ADMIN (taralink runs as root) may reconfigure the firewall.
	 * The message length is validated against the skb, and the payload is
	 * parsed from a private NUL-terminated copy: taralink does not always
	 * send a terminating NUL (no padding when strlen is a multiple of 4),
	 * and the configuration parser modifies the string in place.
	 */
	struct nlmsghdr *nlhead;
	int payload_len;
	char *lpPayload;

	if (!pSetup)
		return;

	if (!netlink_capable(skb, CAP_NET_ADMIN)) {
		pr_warn_ratelimited("tarakernel: rejected netlink message from unprivileged sender\n");
		return;
	}

	if (skb->len < NLMSG_HDRLEN)
		return;

	nlhead = nlmsg_hdr(skb);
	if (nlhead->nlmsg_len < NLMSG_HDRLEN || nlhead->nlmsg_len > skb->len)
		return;

	payload_len = nlmsg_len(nlhead);
	if (payload_len <= 0 || payload_len > TK_NL_MAX_PAYLOAD) {
		pr_warn_ratelimited("tarakernel: rejected netlink message with payload length %d\n", payload_len);
		return;
	}

	lpPayload = kmalloc(payload_len + 1, GFP_KERNEL);
	if (!lpPayload)
		return;
	memcpy(lpPayload, nlmsg_data(nlhead), payload_len);
	lpPayload[payload_len] = '\0';

	handle_nl_payload(nlhead, lpPayload);
	kfree(lpPayload);
}

static void handle_nl_payload(struct nlmsghdr *nlhead, char *lpPayload)
{
        //The idea here is that taralink manages the traffic by directing tarakernel on what to do. (lpPayload will hold the instructions)
	char cReply[100], *lpConfigPrefix;

	if (!pSetup->taralink_pid)
		pSetup->taralink_pid = nlhead->nlmsg_pid;

	if (!bReceivedConfiguration || pSetup->cShowInstructions.bits.showOther)
		pr_debug("tarakernel: Received: %s\n",lpPayload);

	//Check if it's config info (starts with CONFIG 0..n)
	lpConfigPrefix = strstr(lpPayload, "CONFIG ");
    
	if (lpConfigPrefix && (lpConfigPrefix == lpPayload))
	{
		module_storeConfiguration(lpPayload + strlen("CONFIG ")); //Check if this is the configuration....
		return;
	}

	//Now send reply...

	if (!bReceivedConfiguration)
		strcpy(cReply, "configuration 0?"); //Configuration not yet received.. Request it..
	else
	{
	    sendCheckRequests(nlhead->nlmsg_pid);    //Defined in module_timed_operations.c 
	    debugRoutine(); //Defined in module_timed_operations.c

		if (udpMsgFromSender(lpPayload))
			return;
		else
		    //*************** NOTE! Make changes here... probably never sends status as long as there's traffic....
			if (trafficReportToTaralinkFound(nlhead->nlmsg_pid)) //Defined in module_timed_operations.c
			{
			    //Also logged by trafficReportToTaralinkFound()
				//if (pSetup->cShowInstructions.bits.showOther)
				//	printk(KERN_INFO "tarakernel: Traffic report sent to taralink\n");
					
				return;
			}
			else
				if (!strcmp(lpPayload, "request_tarakernel_status"))
				{
			        //sendTestMessage(nlhead->nlmsg_pid); //Or do other debug stuff...
					checkRequestForStatus(nlhead->nlmsg_pid, lpPayload);   //Defined in module_status.c
					return;
				}
				else
    			{
        			strcpy(cReply, "Hello msg from kernel");
				}
        }
	sendMessage(nlhead->nlmsg_pid, cReply);
}

static void send_to_user(const char *msg)
{
	//Use this to send messages to user space initiated from kernel... 
	struct sk_buff *skb_out;
    struct nlmsghdr *nlh;
    int msg_size;
    int res;


	struct sock *nl_sk = pSetup->nl_sk;
	u32 pid = pSetup->taralink_pid;

	if (!pid)
	{
		pr_info("tarakernel: ****** ERROR ****** Taralink process id not yet initialized (maybe been cleared because stale)... Unable to send message - aborting: %s\n", msg);
		return;
	}

    msg_size = strlen(msg) + 1;

    skb_out = nlmsg_new(msg_size, GFP_KERNEL);
    if (!skb_out) {
        printk(KERN_ERR "Failed to allocate netlink skb\n");
        return;
    }

    nlh = nlmsg_put(skb_out, 0, 0, NLMSG_DONE, msg_size, 0);
    if (!nlh) {
        kfree_skb(skb_out);
        printk(KERN_ERR "nlmsg_put failed\n");
        return;
    }

    memcpy(nlmsg_data(nlh), msg, msg_size);

    res = nlmsg_unicast(nl_sk, skb_out, pid);
    if (res < 0)
	{
		if (res == -ECONNREFUSED) {			//-ECONNREFUSED == -111
    		printk(KERN_INFO "tarakernel:\n**** ERROR **** userspace netlink portid %u is stale - Setting to 0 for reinitialization\n\n", pid);	//Before: restart taralink and tarakernel
    		//WRONG??????  pid = 0;	- don't reset.. better try again and get same error for the logs
			pSetup->taralink_pid = 0;
		}		
		else
	        printk(KERN_INFO "tarakernel: Error while sending to user: %d\n", res);
	}
}


//Timer callback and includes


static void my_timer_cb(struct timer_list *t)
{
	//Call back function for timer
	//pr_info("tarakernel: For now not getting here..... (unless you read this message)\n");

	//printk("tarakernel: my_timer fired  ******************** DEBUGGING ONLY:::\n");
		
    checkTimedOperation();  //module_timed_operations.h	- should be implemented as true timed operation - don't delay packets here....

    // rearm [TIMER_SECONDS] seconds later (if wanted) - or much for debug
	if (1)
		mod_timer(&my_timer, jiffies + msecs_to_jiffies(TIMER_SECONDS * 1000));
	else
		pr_info("tarakernel: **************Dropping rearming timer for debug! ******************");


	//send_to_user("tarakernel here... I got a timer.. how are you?");
}


/* Allocate, fill in and register one IPv4 netfilter hook. On failure *ppOps
 * is left NULL so tk_unregister_hooks() skips it. */
static int tk_register_hook(struct nf_hook_ops **ppOps, nf_hookfn *fn,
			    unsigned int hooknum, int priority)
{
	struct nf_hook_ops *ops;
	int ret;

	ops = kzalloc(sizeof(*ops), GFP_KERNEL);
	if (!ops)
		return -ENOMEM;

	ops->hook = fn;
	ops->hooknum = hooknum;
	ops->pf = NFPROTO_IPV4;
	ops->priority = priority;

	ret = nf_register_net_hook(&init_net, ops);
	if (ret) {
		kfree(ops);
		return ret;
	}
	*ppOps = ops;
	return 0;
}

static void tk_unregister_hook(struct nf_hook_ops **ppOps)
{
	if (*ppOps) {
		nf_unregister_net_hook(&init_net, *ppOps);
		kfree(*ppOps);
		*ppOps = NULL;
	}
}

/* nf_unregister_net_hook() waits for in-flight hook calls, so after this no
 * hook can run (or re-arm the timer through scheduleImmediateTrafficReport). */
static void tk_unregister_hooks(void)
{
	tk_unregister_hook(&pSetup->nf_FORWARDING_hook_ops);
	tk_unregister_hook(&pSetup->nf_POST_ROUTING_hook_ops);
	tk_unregister_hook(&pSetup->nf_PRE_ROUTING_hook_ops);
}

static int __init tarakernel_init(void)
{
	struct netlink_kernel_cfg cfg = {
		.input = hello_nl_recv_msg,
	};
	int ret;

    pr_info("tarakernel: Started (version %d). Start taralink to send configuration.\n", C_VERSION);

	if (!configuration_init() || !pSetup)		//defined in module_configuration.c;
	{
		pr_err("tarakernel: configuration_init() failed\n");
		ret = -ENOMEM;
		goto err_setup;
	}

	tk_fwd_wq = alloc_workqueue("tarakernel_fwd", WQ_UNBOUND, 0);	//module_stolen.c
	if (!tk_fwd_wq)
	{
		ret = -ENOMEM;
		goto err_setup;
	}

	/* Timer is set up (not armed) before anything that can call mod_timer:
	 * the netlink handler and the hooks may schedule an immediate report. */
	timer_setup(&my_timer, my_timer_cb, 0);

	if (SYSTEM_OPERATION_LEVEL > 1) //Without this there's nothing
	{
       	//Create socket and register call back funciton (hello_nl_recv_msg) for receiving messages from user space program (taralink)
		pSetup->nl_sk = netlink_kernel_create(&init_net, NETLINK_USER, &cfg);

		if(!pSetup->nl_sk)
		{
			pr_alert("tarakernel: error creating netlink socket %d\n", NETLINK_USER);
			ret = -ENOMEM;
			goto err_wq;
		}
	}

	if (SYSTEM_OPERATION_LEVEL > 5)
	{
		//NOTE! PRE_ROUTING runs after CONNTRACK is attached to the packet
		ret = tk_register_hook(&pSetup->nf_PRE_ROUTING_hook_ops, module_ip4_pre_routing_handler,
				       NF_INET_PRE_ROUTING, NF_IP_PRI_CONNTRACK + 1);
		if (ret)
			goto err_hooks;

		ret = tk_register_hook(&pSetup->nf_POST_ROUTING_hook_ops, module_ip4_post_routing_handler,
				       NF_INET_POST_ROUTING, NF_IP_PRI_FIRST);
		if (ret)
			goto err_hooks;
	}

	if (SYSTEM_OPERATION_LEVEL > 2) //This is a main function
	{
		ret = tk_register_hook(&pSetup->nf_FORWARDING_hook_ops, module_forwarding_handler,
				       NF_INET_FORWARD, NF_IP_PRI_FIRST + 1);
		if (ret)
			goto err_hooks;
	}
	pr_info("tarakernel: Netfilter hooks registered\n");

	mod_timer(&my_timer, jiffies + msecs_to_jiffies(5 * 1000));
	return 0;

err_hooks:
	pr_err("tarakernel: failed to register netfilter hook: %d\n", ret);
	tk_unregister_hooks();
	if (pSetup->nl_sk)
		netlink_kernel_release(pSetup->nl_sk);
err_wq:
	timer_shutdown_sync(&my_timer);
	destroy_workqueue(tk_fwd_wq);
	tk_fwd_wq = NULL;
err_setup:
	kfree(pSetup);
	pSetup = NULL;
	return ret;
}

static void __exit tarakernel_exit(void)
{
    pr_warn("tarakernel: exit start\n");

	/* Order matters: hooks first (they can re-arm the timer and queue
	 * retransmits), then the timer (its callback uses the netlink socket),
	 * then the retransmit queue, then the socket. */
	tk_unregister_hooks();
	timer_shutdown_sync(&my_timer);

	if (tk_fwd_wq)
		destroy_workqueue(tk_fwd_wq);	//Drains pending retransmit jobs

	if (pSetup->nl_sk)
		netlink_kernel_release(pSetup->nl_sk);
	pSetup->nl_sk = NULL;

	/* Configuration lists are not freed yet (see releaseConfiguration()). */
	kfree(pSetup);
	pSetup = NULL;

    pr_warn("tarakernel: exit done\n");
}

module_init(tarakernel_init); 
module_exit(tarakernel_exit);

MODULE_LICENSE("GPL");


