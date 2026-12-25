
/*
This function is called whenever there's IPv4 TCP traffic and returns NF_ACCEPT or NF_DROP to tell how the package should be handled. It can also choose to repost the package and send NF_DROP
*/

//#define C_IP_BLOCK_ADDRESS1 "195.88.54.16"//VG.NO
//#define C_IP_BLOCK_ADDRESS2 "195.88.55.16"//VG.NO

//My address on the one.com VPS server little endian (least significant byte first)
//#define C_MY_IP 0x62125851
//#define C_MY_IP 0x51581262
//#define C_MY_IP "98.18.88.81"
//#define C_MY_IP "81.88.18.98"

//#define C_MY_IP "192.168.0.110"

static unsigned int requestActionOutbound(char *lpStr)	
{
	/* To be changed. Check in memory structure:
	- Two arrays of pointers, one for IPv4 and one for IPv6
	- Each element contains a struct of an "Array Type Identifier(ATI)" and an array of elements that specifies a range of addresses and instructions on how to handle them. 
	- Each range instruction has the format:
		<ip-from><port-from><ip-to><port-to><instruction>
		instructions on how to handle them.  
	- "Array Type Identifier (ATI)" can be (more to be included):
		1: 
		
*/ 
	//return NF_ACCEPT;
	return NF_DROP;
}

/*
 * Fill pPacket from skb. Returns 0 on success, or -EINVAL if the IPv4 header
 * (or, for TCP, the TCP header) is shorter than it claims or not present in
 * the skb. tcp_header is set only for TCP packets with a complete header;
 * for any other protocol it is NULL and ports/tag are 0. This runs on every
 * IPv4 packet in three hooks, before any protocol check, so it must not read
 * past the data the skb actually holds.
 */
int initPacket(struct _PacketInspection *pPacket, struct sk_buff *skb, const struct nf_hook_state *state, bool bSetupOwned)
{
	u32 ip; //NOTE! Need this one because the IPADDRESS macro seems not to work on pointers
	struct iphdr *iph;
	unsigned int ihl;

	memset(pPacket, 0, sizeof(*pPacket));
	pPacket->skb = skb;
	pPacket->state = state;
	pPacket->bSetupOwned = bSetupOwned;

	if (!pskb_may_pull(skb, sizeof(struct iphdr)))
		return -EINVAL;
	iph = ip_hdr(skb);
	ihl = iph->ihl * 4;
	if (ihl < sizeof(struct iphdr) || !pskb_may_pull(skb, ihl))
		return -EINVAL;

	if (iph->protocol == IPPROTO_TCP)
	{
		struct tcphdr *th;
		unsigned int thl;

		if (!pskb_may_pull(skb, ihl + sizeof(struct tcphdr)))
			return -EINVAL;
		th = (struct tcphdr *)(skb_network_header(skb) + ihl);
		thl = th->doff * 4;
		if (thl < sizeof(struct tcphdr) || !pskb_may_pull(skb, ihl + thl))
			return -EINVAL;
	}

	/* pskb_may_pull() may reallocate the skb head: re-read the pointers. */
	pPacket->ip_header = iph = ip_hdr(skb);

    ip = pPacket->sIp = ntohl(iph->saddr);
	snprintf(pPacket->cSourceIp, sizeof(pPacket->cSourceIp), "%u.%u.%u.%u", IPADDRESS(ip));

    ip = pPacket->dIp = ntohl(iph->daddr);
	snprintf(pPacket->cDestIp, sizeof(pPacket->cDestIp), "%u.%u.%u.%u", IPADDRESS(ip));

	pPacket->nTotLen = iph->tot_len;

	if (iph->protocol == IPPROTO_TCP)
	{
		pPacket->tcp_header = (struct tcphdr *)((unsigned char *)iph + ihl);
		pPacket->nTcpHeaderSize = pPacket->tcp_header->doff * 4;	//doff is number of 32bit words.. Change to bytes...

		pPacket->sPort = ntohs(pPacket->tcp_header->source);
		pPacket->dPort = ntohs(pPacket->tcp_header->dest);

		pPacket->nTag = pPacket->tcp_header->urg_ptr;	//OT_Changed -
	}
	return 0;
}

void checkFree(struct _PacketInspection *pPacket, bool bLeavingPostRouting)
{
	if (bLeavingPostRouting)
	{
		struct nf_conn *ct;
		enum ip_conntrack_info ctinfo;

		ct = nf_ct_get(pPacket->skb, &ctinfo);
		if (ct) {
			ct->mark = 0;
			//pr_info("tarakernel: Leaving POST_ROUTING - clearing ct-mark");
		}
	}

	if (!pPacket->bSetupOwned || bLeavingPostRouting)	//Tried not to clear after POST_ROUTING, but got messed up when tarakernel restarts because conntrack still keeps the session active... 
	{
//		pr_info("tarakernel: *********** Destroying pPacket\n"); //Should never get here anymore...
//		return;
		//pPacket should be freed

		//If owned by pSetup, then clear it from table...
		if (!pPacket->bSetupOwned)
			for (int n=0; n > N_MAX_PACKETS_PROCESS; n++)
				if (pSetup->cPacketsProcessing[n] == pPacket)
					//NOTE! Could do better testing... check if one has been found - and should be found...
					pSetup->cPacketsProcessing[n] = 0;

		kfree(pPacket);
	}
	//else, leave without kfree'ing
}

int isMeOrMine(unsigned int nIp)
{
	if (nIp == pSetup->nMyIp)
		return 1;

	if (!pSetup->nInternalIp || pSetup->nNettmask)
		return 0;

    //Is this one of my IP addresses or one in my subnet?
	if (nIp == pSetup->nInternalIp)
		return 1;
	
	if ((nIp & pSetup->nNettmask) == (pSetup->nInternalIp & pSetup->nNettmask))
	        return 1;
			
    return 0;	
}

int isSubNet(unsigned int nIp)
{
	//Note! Is this good enough? May have to call conntrack to distinguish between me and subnet...  (On the other hand may have to pick up in INPUT?? After NAT)
	if (!pSetup->nNettmask)
		return false;

	return ((nIp & pSetup->nNettmask) == (pSetup->nInternalIp & pSetup->nNettmask));
}

char *inspectIsItMe(unsigned int nIp, char *cBuf);

char *inspectIsItMe(unsigned int nIp, char *cBuf)
{
      sprintf(cBuf, "IP&N: %08X, Int&N: %08X",  
      (nIp & pSetup->nNettmask), (pSetup->nInternalIp & pSetup->nNettmask));
      return cBuf;
}

int dropFromLogging(struct _PacketInspection *pPacket);
int dropFromLogging(struct _PacketInspection *pPacket)
{
	for (int n = 0; n < N_MAX_IPs_NOT_TO_LOG_TO_DMESG && pSetup->dontDmesgIPs[n]; n++)
	{
		bool bDrop = pPacket->ip_header->saddr == pSetup->dontDmesgIPs[n] || pPacket->ip_header->daddr == pSetup->dontDmesgIPs[n];
		//pr_info("tarakernel: %s: %pI4 - checking %pI4 and %pI4", (bDrop?"Drop":"Don't drop"), &pSetup->dontDmesgIPs[0], &pPacket->ip_header->saddr, &pPacket->ip_header->daddr);

		if (bDrop)
			return 1;
	}
	return 0;
}


void reportInboundTraffic(struct _PacketInspection *pPacket); //To avoid compiler warning
void reportInboundTraffic(struct _PacketInspection *pPacket)
{
    if (!pSetup->cShowInstructions.bits.doReportTraffic)
    {
          pr_info("tarakernel: ******* ERROR should never get to reportInboundTraffic()\n");
          return;
    }

	//Check if one of the IP addresses is among those put in setup->dontDmesgIPs not to be handled (for now only handles one..). 
	if (dropFromLogging(pPacket))
	{
		//pr_info("tarakernel: ******* Dropping logging because one of IPs is listed as not to log to dmesg\n");
		return;
	}

	//If doing NAT and this is sub unit, then log as port 0 so don't have to send report for all ports...
	struct _ipPort2	cTraffic;
	cTraffic.sIp = pPacket->ip_header->saddr;
	cTraffic.sPort = pPacket->sPort;
	cTraffic.dIp = pPacket->ip_header->daddr;
	cTraffic.dPort = pPacket->dPort;

	if (0)//260810 - what matters is if sending partner is doing nat... Can't read that from setup...  !pSetup->bDoingNAT)	//260629
	{
		if (cTraffic.sIp != pSetup->nMyIp && isMeOrMine(cTraffic.sIp)) 	//From my subnet but not my IP address (forwarded but NOT NAT) Set to 0 to indicate that applies to all traffic from this IP
			cTraffic.sPort = 0;

		//Not sure if we should do this on outbound traffic.... It's only inbound traffic that is being logged, so drop this..
		//if (cTraffic.dIp != cSetup.nAdminIp && isMeOrMine(cTraffic.dIp)) 	//To my subnet but not my IP address (inbound but NOT NAT)
		//	cTraffic.dPort = 0;
	}

    //Queue this packet for sending to ABMonitor for further handling. 
    bool bImmediateTaggedReport = false;
    int n = 0;
    for (n = 0; n < sizeof(pSetup->cPendingIncomingReportArr) / sizeof(struct _ipPort2); n++)
    {
		if (pSetup->cPendingIncomingReportArr[n].sIp == cTraffic.sIp && 
				pSetup->cPendingIncomingReportArr[n].dIp == cTraffic.dIp && 
				pSetup->cPendingIncomingReportArr[n].sPort == cTraffic.sPort &&
				pSetup->cPendingIncomingReportArr[n].dPort == cTraffic.dPort)
		{
			//Already have registered traffic on this ip/port. Increase the count.
			pSetup->cPendingIncomingReportArr[n].nCount++;

			//Update tagging info so that the once that hits the DB is the most recent. 
			uint16_t nExTag = pSetup->cPendingIncomingReportArr[n].nTag;
			uint16_t nObservedTag = pPacket->tcp_header->urg_ptr;

			/*
			 * A TaraSec tag may appear only on the connection-opening packet.
			 * Subsequent ACK/data packets normally have urg_ptr=0. Preserve a
			 * nonzero tag for the lifetime of this reported flow instead of
			 * allowing an ordinary follow-up packet to erase the evidence.
			 */
			if (nObservedTag || !nExTag)
				pSetup->cPendingIncomingReportArr[n].nTag = nObservedTag;

			if (pSetup->cPendingIncomingReportArr[n].nTag != nExTag) {
				pr_info("Tag for traffic %pI4:%u changed from %u -> %u\n", &cTraffic.sIp, cTraffic.sPort, nExTag, pSetup->cPendingIncomingReportArr[n].nTag);
				if (pSetup->cPendingIncomingReportArr[n].nTag)
					bImmediateTaggedReport = true;
			}
                
         	//if (pSetup->cShowInstructions.bits.showOther)
                //        pr_info("tarakernel: PR: Reporting incoming traffic %s:%d -> %s:%d (increased count at #%d)\n",pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, n);
            break;
		}
        else
			if (!pSetup->cPendingIncomingReportArr[n].sIp)
            {
            	//Found an available slot...
                pSetup->cPendingIncomingReportArr[n].sIp = cTraffic.sIp;
            	pSetup->cPendingIncomingReportArr[n].dIp = cTraffic.dIp;
                pSetup->cPendingIncomingReportArr[n].sPort = cTraffic.sPort;
                pSetup->cPendingIncomingReportArr[n].dPort = cTraffic.dPort;
                pSetup->cPendingIncomingReportArr[n].nCount = 1;

				pSetup->cPendingIncomingReportArr[n].nTag = pPacket->tcp_header->urg_ptr;	//OT_Changed: 260225 - just testing if can get this through taralink to DB
				if (pSetup->cPendingIncomingReportArr[n].nTag)
					bImmediateTaggedReport = true;
				//pr_info("tarakernel: Traffic stored %pI4:%u - tag: %u\n", &cTraffic.sIp, cTraffic.sPort, pSetup->cPendingIncomingReportArr[n].nTag);

				//pSetup->cPendingIncomingReportArr[n].nTag = 316;//TESTING 260225 pPacket->tcp_header->urg_ptr;	//OT_Changed: 260225 - just testing if can get this through taralink to DB

                //    if (pSetup->cShowInstructions.bits.showOther)
              	//	      pr_info("tarakernel: PR: Reporting incoming traffic %s:%d -> %s:%d (put at #%d)\n",pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, n);
            	break;
            }
    }
    
    if (n == sizeof(pSetup->cPendingIncomingReportArr) / sizeof(struct _ipPort2))
    {
		//Array is full... Print warning...
    	if (pSetup->cShowInstructions.bits.showOther)
            pr_info("tarakernel: ******* Queue of traffic reports is full (n=%d)... Please inform support center\n", n);
    }
    else if (bImmediateTaggedReport)
    {
        scheduleImmediateTrafficReport();
    }
}

struct _PacketInspection *getPacketInfo(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	//Check first if this packet is stored in skb
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo;
	int nAvailable = -1; //Found an available slot (save it)

	ct = nf_ct_get(skb, &ctinfo);
	if (0)	//ØT 260316 - just testing... (ct) 
	{
		if (ct->mark == 0) 
		{
			int n=0;
			//mark is not set.. Create a new memory object - check first if stored....if so, then that's error?
			for (n=0; n > N_MAX_PACKETS_PROCESS; n++)
			{
				struct _PacketInspection *pTest = pSetup->cPacketsProcessing[n];
				if (pTest->skb == skb) 			
				{
					pr_info("tarakernel: skb already stored (ERROR *****but skb->mark not set*****).. reusing... (ndx n)\n");
					return pTest;
				}
				if (!pTest)
					if (nAvailable < 0)
						nAvailable = n;
			}

			struct _PacketInspection *pPacket = (struct _PacketInspection *)kmalloc(sizeof(struct _PacketInspection), GFP_KERNEL);
			initPacket(pPacket, skb, state, true /*bSetupOwned*/);

			if (nAvailable < 0 && n == N_MAX_PACKETS_PROCESS)
			{
				pr_info("tarakernel: ************* ERROR ***** Increase N_MAX_PACKETS_PROCESSING\n");
				return pPacket; //NOTE! This one is never being deleted..... Program will stop very soon
			}

			if (nAvailable < 0)
				nAvailable = n; 	//Occupy the current one..

			pSetup->cPacketsProcessing[nAvailable] = pPacket;	
			//pr_info("tarakernel: ***** New packet info stored at slot %d\n", nAvailable);			
        	ct->mark = nAvailable +1;	//NOTE! 1 based (not 0-based) to indicate that a value is set (default is 0)
			nf_conntrack_event_cache(IPCT_MARK, ct);	//Shouldn't be necessary but some are doing this...

			//printk(KERN_INFO "tarakernel: (After setting) ct=%px mark=%u ctinfo=%d\n", ct, ct->mark, ctinfo);		

			return pPacket;
    	}
		else
		{
			struct _PacketInspection *pPacket = pSetup->cPacketsProcessing[ct->mark-1];
			if (!pPacket)
			{
				//ØT 260314 - For now, not trusting the stored value..... just debugging...
				pr_info("tarakernel: ******** skb->mark was set but cleared again... so reinstated now..\n");
				struct _PacketInspection *pPacket = (struct _PacketInspection *)kmalloc(sizeof(struct _PacketInspection), GFP_KERNEL);
				initPacket(pPacket, skb, state, true /*bSetupOwned*/);
				pSetup->cPacketsProcessing[ct->mark-1] = pPacket;	
				return pPacket;
			}
			else
			{
				//pr_info("tarakernel: ******** skb->mark was set and is being used..\n");
				return pPacket; //NOTE! ct->mark is 1-based because 0 means not set...
			}
		}
	}
	else
	{
		//This happened when hook was registered with pSetup->nf_PRE_ROUTING_hook_ops->priority = NF_IP_PRI_FIRST; - Use NF_IP_PRI_CONNTRACK + 1;
		//ØT - 260316 - just disabled for testing.... pr_info("tarakernel: ****** ERROR ***** conntrack probably not activated. Can't store packet info cross hooks\n");
		/* Hooks run in softirq context: GFP_ATOMIC, and callers must
		 * accept a NULL result (allocation failure or malformed headers). */
		struct _PacketInspection *pPacket = kmalloc(sizeof(struct _PacketInspection), GFP_ATOMIC);
		if (!pPacket)
			return NULL;
		if (initPacket(pPacket, skb, state, false /*bSetupOwned*/))
		{
			kfree(pPacket);
			return NULL;
		}
		return pPacket;
	}

}

static int handleUdpPacket(struct _PacketInspection *pPacket);

/* Frees pPacket on every path (handleUdpPacket() has several early returns). */
int handleUdp(	struct _PacketInspection *pPacket);
int handleUdp(	struct _PacketInspection *pPacket)
{
	int nRetval = handleUdpPacket(pPacket);

	checkFree(pPacket, false /*bLeavingPostRouting*/);
	return nRetval;
}

static int handleUdpPacket(struct _PacketInspection *pPacket)
{
	struct udphdr *udph;

	if (!pskb_may_pull(pPacket->skb, (ip_hdr(pPacket->skb)->ihl * 4) + sizeof(struct udphdr))) 
	    return NF_ACCEPT;

	udph = udp_hdr(pPacket->skb);

	if  (ntohs(udph->dest) == TARAKERNEL_LISTENING_TO_PORT)
	{
		pr_info("tarakernel SENDING: Received UDP for tarakernel %pI4:%u -> %pI4:%u\n", &pPacket->ip_header->saddr, ntohs(udph->source), &pPacket->ip_header->daddr, ntohs(udph->dest));

		unsigned int ihl;
		unsigned int payload_offset;
		unsigned int payload_len;

		if (!pskb_may_pull(pPacket->skb, sizeof(struct iphdr)))
   			return NF_ACCEPT;

		struct iphdr *iph = ip_hdr(pPacket->skb);

		//if (iph->protocol != IPPROTO_UDP)
   		//	return NF_ACCEPT;

		ihl = iph->ihl * 4;

		if (!pskb_may_pull(pPacket->skb, ihl + sizeof(struct udphdr)))
   			return NF_ACCEPT;

		udph = (struct udphdr *)((unsigned char *)iph + ihl);

		payload_offset = ihl + sizeof(struct udphdr);
		payload_len = ntohs(udph->len) - sizeof(struct udphdr);

		char buf[256];
		unsigned int copy_len;

		if (payload_len == 0)
   			return NF_ACCEPT;

		copy_len = min(payload_len, (unsigned int)(sizeof(buf) - 1));

		if (skb_copy_bits(pPacket->skb, payload_offset, buf, copy_len) < 0)
   			return NF_ACCEPT;

		buf[copy_len] = '\0';

		//Should we also check IP address here?
		//TO_DO - This is where to catch request elaboration from other partner about infected traffic
		//Could also catch such info here instead of letting it go to user space and then sent back to kernel? ()

		/*if (strstr(buf, UDP_THREAT_INFO_REQUEST_PREFIX) == buf) {
		    pr_info("tarakernel: matched request string only\n");
   			checkFree(pPacket, false);
   			return NF_DROP;
		}*/

		pr_info("tarakernel SENDING: Checking if request for elaborated threat info\n");
		if (isRequestForThreatElaboration(buf, iph, udph))	//module_tagging.c
			return NF_DROP;

		pr_info("tarakernel: ********* WARNING ****** Unknown content to thread info service port.. Port scanning?\n");
	}

	return NF_ACCEPT;
}


void testing(char *lpCalledFrom, struct _PacketInspection *pPacket)
{
	//If you wanna print all these and nothing else: sudo dmesg -w | grep "(testing)"
	if (0)
	//if (pPacket->tcp_header->urg_ptr)
	{
		union _TagUnion cUnion;
		cUnion.nTag = pPacket->tcp_header->urg_ptr;
		char cStoredInfection[200];
		struct _Remote_infection *pInfection = initElaboratedThreatInfo(pPacket);	//module_tagging.c

		if (pInfection)
			snprintf(cStoredInfection, sizeof(cStoredInfection), "infection stored on this computer: Severity = %d", pInfection->nSeverity);
		else
			strcpy(cStoredInfection, "No infection store on this computer");

		pr_info("tarakernel: [testing - urg_ptr found] %s: %s -> %s, urg_ptr: %d, tag: %d. %s", 
			lpCalledFrom, pPacket->cSourceIp, pPacket->cDestIp, pPacket->tcp_header->urg_ptr, cUnion.nTag, cStoredInfection);
	}
}


static unsigned int module_ip4_pre_routing_handler(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
    int bToOrFromMe = 0;

	if (!skb)
		return NF_ACCEPT;

	struct _PacketInspection *pPacket = getPacketInfo(priv, skb, state);

	if (!pPacket)
		return NF_ACCEPT;	//Out of memory or malformed headers: leave it to the IP/TCP stack

	if (pPacket->ip_header->protocol == IPPROTO_UDP)
	{
		//This is UDP packet.. Can't use TCP methods to find port and other info...
		return handleUdp(pPacket);
	}
	else
		if (pPacket->ip_header->protocol != IPPROTO_TCP)
		{
			checkFree(pPacket, false /*bLeavingPostRouting*/);
			return NF_ACCEPT;
		}

    checkThatTcp(pPacket,"start of pre_routing");	//260320 - asdf... got problem with this....

	pSetup->cGlobalStatistics.nPreRouting++;
        
	if (!bReceivedConfiguration)
	{
        //NOTE! IF YOU CHANGE THIS TEXT, THEN ALSO CHANGE IN crontasks.pl. IT'S LOOKING FOR IT
		pr_warn_ratelimited("tarakernel: Protection unavailable: start taralink to send configuration; traffic is being allowed without TaraSec inspection.\n");
		checkFree(pPacket, false /*bLeavingPostRouting*/);
		return NF_ACCEPT;
	}

	testing("PR", pPacket);

	//ØT - 260305 - From now log everything if set to logging 
	if (pSetup->cShowInstructions.bits.doReportTraffic)
        reportInboundTraffic(pPacket);
	
	//Check TSval tagging

	/* sval in the option part of the TCP header is another possible way to send data we're exploring...
	__be32 tsval_be, tsecr_be;

	if (tcp_read_timestamp_option(skb, &tsval_be, &tsecr_be)) {
	    u32 tsval = ntohl(tsval_be);
    	//u32 tsecr = ntohl(tsecr_be);
		//printk(KERN_INFO "tarakernel: ****************** TSval was set: %d\n", tsval);
	}
	//else
	//	pr_info("tarakernel: ****************** Failed to read TSval values??\n");

	*/

	if(blackListed(pPacket->ip_header->saddr))  //See "W/B List" and "Domains" in localhost/dashboard for ip-addresses here.  
	{
		unsigned int nRetval = requestActionOutbound(NULL);//str);
		pSetup->cGlobalStatistics.nBlocked++;

		if (nRetval == NF_DROP)
		{
			if (!dropFromLogging(pPacket))
			    pr_info("tarakernel: ***** Dropping traffic from blacklisted sender.\n");
			checkFree(pPacket, true /*bLeavingPostRouting*/);
		}
		else
			checkFree(pPacket, false /*bLeavingPostRouting*/);

		return nRetval; //NF_ACCEPT or NF_DROP;
	}

	if (isListedForInspection(pPacket->dIp) || isListedForInspection(pPacket->sIp))
		packetInterpreter(pPacket);

	struct _InfectionSpecification *pInfected = isInfected(pPacket->ip_header->saddr);

    //if (pPacket->ip_header->saddr == pSetup->nInternalIp || pPacket->ip_header->daddr == pSetup->nInternalIp)
    if (isSubNet(pPacket->ip_header->saddr) && isSubNet(pPacket->ip_header->daddr))
	{
		if (pSetup->cShowInstructions.bits.showOther)
			if (!dropFromLogging(pPacket))
			{
				char cInfectedUnit[200];
				if (pInfected)
						snprintf(cInfectedUnit, sizeof(cInfectedUnit), "(infected - severity: %d)", pInfected->nSeverity);
				else
					*cInfectedUnit = 0;

				pr_info("tarakernel: PR: Traffic with subnet %s:%d -> %s:%d %s\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, cInfectedUnit);
			}

		checkFree(pPacket, false /*bLeavingPostRouting*/);
		return NF_ACCEPT;
	}

	if (pPacket->dPort == pSetup->nAdminSshPort && pInfected && pInfected->nSeverity > pSetup->nBlockSshThreshold)
	{
		pr_info("tarakernel: PR: Dropping traffic from infected unit to protected SSH port %u %s:%d -> %s:%d (severity/threshold: %d/%d)\n", pSetup->nAdminSshPort, pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, pInfected->nSeverity, pSetup->nBlockSshThreshold);
		checkFree(pPacket, false /*bLeavingPostRouting*/);
		return NF_DROP;
	}

	int bFromMeOrMine = isMeOrMine(pPacket->ip_header->saddr);
	int bToMeOrMine = isMeOrMine(pPacket->ip_header->daddr);

	if (bFromMeOrMine && bToMeOrMine)
	{
		//Internal traffic between me and subnet
		char szInfectionInfo[200];
		*szInfectionInfo = 0;
		if (pPacket->ip_header->daddr == pSetup->nInternalIp || pPacket->ip_header->daddr == pSetup->nMyIp)		//asdfasdf
		{
			if (pInfected)
				snprintf(szInfectionInfo, sizeof(szInfectionInfo), " (infected unit. severity: %d)", pInfected->nSeverity);

			//From subnet to me.
			if (!dropFromLogging(pPacket))
				pr_info("tarakernel: PR: Inbound from subnet %s:%d -> %s:%d%s\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, szInfectionInfo);
		}
		else
		{
			if (pSetup->cShowInstructions.bits.showOther)
				if (!dropFromLogging(pPacket))
					pr_info("tarakernel: PR: Outbound to subnet %s:%d -> %s:%d%s\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, szInfectionInfo);

		}

		checkFree(pPacket, false /*bLeavingPostRouting*/);
		return NF_ACCEPT;
	}

	if (bToMeOrMine)
	{
        /*
                    Is this where we check for tagging and match with information about servers in the network?
                    probably not because it has to be run through the NAT first to see where the packages are heading. 
                    Meaning the matching will be in module_forwarding.c
        */
		bToOrFromMe = 1;
		u32 nPartnerIp = isPartner(pPacket->ip_header->saddr);
              
		if (nPartnerIp) 	
		{
			/*
		    This is probably traffic both to this node and to nodes inside this network (NAT will translate to local IP address). Meaning the same
		    traffic will also show up in module_forwardning.c...
	        */
			union _TagUnion cUnion;
			cUnion.nTag = pPacket->tcp_header->urg_ptr;

			if (cUnion.nTag)
			{
				struct _Remote_infection *pInfection = initElaboratedThreatInfo(pPacket);	//module_tagging.c
				bool bDropping = cUnion.cTag.presumed_infected > pSetup->nBlockIncomingTaggedTrafficLevel;

				//ØT asdf 260526

				if (!pInfection || cUnion.cTag.presumed_infected != pInfection->nSeverity)
				{
					pr_warn("tarakernel: *** WARNING *** PR incoming tagged message (from %pI4:%u) and remote infection severity differs: Stored: %u, incoming msg: %u", &pPacket->ip_header->saddr, pPacket->tcp_header->source, cUnion.cTag.presumed_infected, pInfection ? pInfection->nSeverity : 0);
					pSetup->bSendTrafficReport = 1;	//Initiate sending of traffic data on next timer (in module_timed_operations.c -> checkTimedOperation() )
					//asdfasdf ... should mark pInfection so don't keep sending....
					if (pInfection)	//260623 - Added storing...
						pInfection->nSeverity = cUnion.cTag.presumed_infected;
					else
						pr_warn("tarakernel: ***** ERROR *** infection was not initialized..\n"); 
				}
				else
				{
					char cMsg[800];	//Frame size got > 1024 when set to 1000 - much smaller should be sufficient.
					snprintf(cMsg, sizeof(cMsg)-1, "%s Tag-severity %u/%u. %s->%s, severity: %d, botnet: %d, owner_id: %d, info: %s, rx+tx: %d/%d\n", 
							(bDropping?"**DROPPING packet**":"(tag removed)"), 
							cUnion.cTag.presumed_infected, 
							pSetup->nBlockIncomingTaggedTrafficLevel, 
							pPacket->cSourceIp, 
							pPacket->cDestIp, 
							pInfection->nSeverity, 
							pInfection->nBotnetId, 
							pInfection->dOwners_id, 
							pInfection->lpInfo, 
							pInfection->nByteCount, 
							pInfection->nPacketCount);

					if (strlen(cMsg) >= sizeof(cMsg)-1)	//NOTE c100 is now 200 chars
						if (!dropFromLogging(pPacket))
							pr_warn("tarakernel: ***** ERROR **** cMsg buffer is too short. %zu bytes required (currently %zu)\n", strlen(cMsg)+1, sizeof(cMsg));

					if (!dropFromLogging(pPacket))
						tk_debug_ratelimited(2, "PR infected: %s", cMsg);
				}

			    if (bDropping)
			    {
                    //pr_info("tarakernel: **DROPPING**: Tag-severity %u/%u. %s->%s, severity: %d, botnet: %d, owner_id: %d, info: %s, unrep traff: %d/%d (check gatekeeper)\n", 
					//	cUnion.cTag.presumed_infected, pSetup->nBlockIncomingTaggedTrafficLevel, pPacket->cSourceIp, pPacket->cDestIp, pInfection->nSeverity, pInfection->nBotnetId, pInfection->dOwners_id, pInfection->lpInfo, pInfection->nByteCount, pInfection->nPacketCount); 

					checkFree(pPacket, true /*bLeavingPostRouting*/);	//leaving POST_ROUTING or returning NF_DROP doesn't matter.. it's leaving the system.
                    return NF_DROP;
			    }

		        //Remove the tag by default. This is traffic to the server (forwarded traffic doesn't come here..??????)
		        //Note! Sometimes (always?) even a Ubuntu computer droppes the package if tagged this way... (maybe because of checksum error?)
		        //sprintf(pSetup->c100, "Tag was %04X (removed) Infected: %u, owners_id: %u, block threshold: %u",  pPacket->tcp_header->urg_ptr, cUnion.cTag.presumed_infected, cUnion.cTag.owners_id, pSetup->nBlockIncomingTaggedTrafficLevel);

				if (clearIncomingTag(pPacket))
				{
					pPacket->tcp_header->urg_ptr = 0; //Removing tag. 
	                pPacket->tcp_header->urg = 0;
				    checkThatTcp(pPacket,"after clearing urg_ptr");	//260320 - asdf... got problem with this....
				    recalcChecksum(pPacket);
				}
				else 
					pr_warn("tarakernel: KEEPING INCOMING TAG\n");

				//When an incoming packet on a Linux system is tagged using the urg_ptr field, often, the package
			    //still doesn't go through if the urg_ptr field is cleared at the receiver end. Is this because the URG flag is set somewhere?
			    //The line below gives compiler error. Is the URG flag somewhere else?
                //pPacket->tcp_header->URG = 0;
				//NOTE! THIS WAS MOST LIKELY BECASE THE CHECKSUM WAS WRONG. IT'S NOW BEING CALCULATED ABOVE
			}
			else
			{
				tk_debug_ratelimited(3, "Incoming from partner untagged: %pI4:%u -> %pI4:%u tag: %u",
					 &pPacket->ip_header->saddr, pPacket->sPort, &pPacket->ip_header->saddr, pPacket->dPort, cUnion.nTag);
			}

			//Check tagging based on DSCP part of ToS (Type of Service)
			uint8_t dscp = getDscp(pPacket);
			
			/* TaraSec reserves DSCP values 11 through 16 for its tags.
			 * Other non-zero values (for example EF/46) belong to normal QoS
			 * and must not be interpreted as a TaraSec severity or cleared. */
			if (dscp >= 11 && dscp <= 16)
			{
				bool bBlock = dscp > pSetup->nBlockIncomingTaggedTrafficLevel;

				if (!dropFromLogging(pPacket))
					printk ("tarakernel: Packet was tagged using the DSCP part of ToS.. Value: %d. System is set to block packets above %d, so %s\n", 
									dscp, pSetup->nBlockIncomingTaggedTrafficLevel, (bBlock?"BLOCKING" : "NOT blocking"));

				setDscp(ip_hdr(pPacket->skb), 0);	
			    checkThatTcp(pPacket,"after setting DSCP");	//260320 - asdf... got problem with this....
			    recalcChecksum(pPacket);

				if(bBlock)
				{
					checkFree(pPacket, true /*bLeavingPostRouting*/);	//POST_ROUTING or NF_DROP doesn't matter.. it's leaving the system.
					return NF_DROP;
				}
			}

			if (isPartner(pPacket->ip_header->daddr))
			{
				//Never gets here... This happens in FORWARD, not PRE_ROUTING
				//Routing between two partners?
				pr_info("tarakernel: PR Routing between two partners? : %s:%d -> %s:%d - might drop these\n", pPacket->cSourceIp, ntohs(pPacket->tcp_header->source), pPacket->cDestIp, ntohs(pPacket->tcp_header->dest)); 
			}
			else
			{
		        if (pSetup->cShowInstructions.bits.showPreRoutePartner) {
					//pr_info("tarakernel: PRE ROUTING: Inbound from partner: %s (%s -> %s)\n",pSetup->c100, pPacket->cSourceIp, pPacket->cDestIp);
					if (!dropFromLogging(pPacket))
						tk_debug(3, "PRE ROUTING inbound from partner(%pI4): (%s:%d -> %s:%d)\n", &nPartnerIp, pPacket->cSourceIp, ntohs(pPacket->tcp_header->source), pPacket->cDestIp, ntohs(pPacket->tcp_header->dest)); 
				}
				if (cUnion.cTag.version_no)
				  pSetup->cGlobalStatistics.nFromPartnerTagged++;
				else
				  pSetup->cGlobalStatistics.nFromPartnerUntagged++; 
			}
		}
//		else
//          	if (pSetup->cShowInstructions.bits.doReportTraffic)
//                reportInboundTraffic(pPacket);	//ØT 260305 - report everything PRE ROUTING....
		
    }    

	if (bFromMeOrMine)
	{
		//Outbound traffic

		bToOrFromMe = 1;

        if (isPartner(pPacket->ip_header->daddr)) 	
		{
		    /*
	        Is this where to tag outbound traffic? It may also be tagged in module_forwardning.c...
	        */

            /* Don't do the tagging here.... Handled in forwarding handled (module_forwarding.c)
        	if (pSetup->cShowInstructions.bits.doTagging)
        	{

				union _TagUnion cUnion;
		
				cUnion.cTag.version_no = TAG_VERSION_NO;
				cUnion.cTag.presumed_infected = 5; //Presumably bot. TO DO: Diversify this....
				cUnion.cTag.botnet_id = 99; //To be assigned by Akili Bomba.. To be implemented later...
				pPacket->tcp_header->urg_ptr= cUnion.nBe16;//(__be16)cTag;//htons(0xFF00);  //Tag the package.
				pSetup->cGlobalStatistics.nOutboundTagged++;
		        	if (pSetup->cShowInstructions.bits.showPreRoutePartner)
  					pr_info("tarakernel: PRE ROUTING: Tagging outbound for partner: Tag: (%04X) Infected: %u, botnetId: %u (%s -> %s)\n", pPacket->tcp_header->urg_ptr, cUnion.cTag.presumed_infected, cUnion.cTag.botnet_id, pPacket->cSourceIp, pPacket->cDestIp);
  		      }
  		      else
		        	if (pSetup->cShowInstructions.bits.showPreRoutePartner)
					pr_info("tarakernel: PR: Outbound for partner - BUT TAGGING IS DISABLED (%s -> %s)\n", pPacket->cSourceIp, pPacket->cDestIp);
			*/		
			if (pSetup->cShowInstructions.bits.showPreRoutePartner)
				if (!dropFromLogging(pPacket))
					pr_info("tarakernel: PR: Outbound for partner - not handling tagging in PRE_ROUTING (%s -> %s)\n", pPacket->cSourceIp, pPacket->cDestIp);
					
		}
		else
	    	if (pSetup->cShowInstructions.bits.showPreRouteNonPartner)
				if (!dropFromLogging(pPacket))
					pr_info("tarakernel: PR: Outbound for non-partner %s:%d -> %s:%d\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort); 
	}//from me or mine
	
	if (!bToOrFromMe)
	{
        if (pSetup->cShowInstructions.bits.showOwnerless)
        {
			char cBuf1[50], cBuf2[50];
			if (!dropFromLogging(pPacket))
				tk_debug_ratelimited(3, "PR: Neither to or from me: %s:%d (%s) -> %s:%d (%s)\n", 
					pPacket->cSourceIp, pPacket->sPort, inspectIsItMe(pPacket->ip_header->saddr, cBuf1),  
					pPacket->cDestIp, pPacket->dPort, inspectIsItMe(pPacket->ip_header->daddr, cBuf2));
		}
	}
	//else
	//NOTE! Probably already commented... Should check that with flag before printing anything here...
	//	if (pSetup->cShowInstructions.bits.showOther)
	//		pr_info("tarakernel: PR: To or from me or mine: %s -> %s\n", pPacket->cSourceIp, pPacket->cDestIp); 
	
	checkFree(pPacket, false /*bLeavingPostRouting*/);
	return NF_ACCEPT;
}// PRE ROUTING

void getMeAndMine(char *lpBuf, int nBufSize)
{
//
      //Put my external and internal
    u32 nLittleEndian = swappedEndian(pSetup->nMyIp);
    sprintf(lpBuf, "Me: %u.%u.%u.%u", IPADDRESS(nLittleEndian));
    nLittleEndian = swappedEndian(pSetup->nInternalIp);
    if (nBufSize > strlen(lpBuf) + 30)
        sprintf(lpBuf+strlen(lpBuf), ", internal: %u.%u.%u.%u", IPADDRESS(nLittleEndian));
    else
        strcpy(lpBuf, "BUFFER TOO SMALL!");

    nLittleEndian = swappedEndian(pSetup->nNettmask);

    if (nBufSize > strlen(lpBuf) + 30)
        sprintf(lpBuf+strlen(lpBuf), ", nett: %u.%u.%u.%u", IPADDRESS(nLittleEndian));
    else
        strcpy(lpBuf, "BUFFER TOO SMALL!");
}


// **************** POST ROUTING *******************
static unsigned int module_ip4_post_routing_handler(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
//pr_info("Abs: POST ROUTING ACCEPTING ALL\n"); 
//return NF_ACCEPT;

	int bToOrFromMe = 0;

    //No longer do this, handled by abmonitor... checkTimedOperation();  //module_timed_operations.h

	if (!skb)
		return NF_ACCEPT;

	//struct _PacketInspection *pPacket = (struct _PacketInspection *)kmalloc(sizeof(struct _PacketInspection), GFP_KERNEL);
	//initPacket(pPacket, skb, state);asdf
	struct _PacketInspection *pPacket = getPacketInfo(priv, skb, state);

	if (!pPacket)
		return NF_ACCEPT;	//Out of memory or malformed headers: leave it to the IP/TCP stack

	if (pPacket->ip_header->protocol != IPPROTO_TCP)
	{
		checkFree(pPacket, true);	//Now leaving POST_ROUTING - so kfree the memory
		return NF_ACCEPT;
	}

    //cGlobalStatistics.nPostRouting++;
        
	if (!bReceivedConfiguration)
	{
	    //Only warn in pre routing...
		//pr_info("tarakernel: Start abmonitor to send configuration! %s -> %s\n", pPacket->cSourceIp, pPacket->cDestIp); 
		checkFree(pPacket, true);	//Now leaving POST_ROUTING - so kfree the memory
		return NF_ACCEPT;
	}

	if (pPacket->ip_header->saddr == pSetup->nInternalIp || pPacket->ip_header->daddr == pSetup->nInternalIp)
	{
	    //To or from the router itself on LAN side (not to be forwarded to other..). This is probably not interesting to anybody. (except my firewall.....)
		//OT_Changed: 260225 - incoming traffic is interesting to "SampleBank" or "HoneyPot"... Start logging this....
		//reportInboundTraffic(pPacket);	//ØT 260305 - NOw report everything prerouting..//OT_Changed: 260225 - added this... 
		checkFree(pPacket, true);	//Now leaving POST_ROUTING - so kfree the memory
		return NF_ACCEPT;
	}
        
	if (pPacket->ip_header->daddr == pSetup->nMyIp) //Inbound on WAN side
	{
        bToOrFromMe = 1;
              
		if (isPartner(pPacket->ip_header->saddr)) 	
		{
			union _TagUnion cUnion;
			cUnion.nTag = pPacket->tcp_header->urg_ptr;
			sprintf(pSetup->c100, "Tag: (%04X) Infected: %u, owners_id: %u", pPacket->tcp_header->urg_ptr, cUnion.cTag.presumed_infected, cUnion.cTag.owners_id);

	        if (pSetup->cShowInstructions.bits.showPreRoutePartner)
				pr_info("tarakernel: POST ROUTING Inbound from partner: %s (%s:%d -> %s:%d)\n", pSetup->c100, pPacket->cSourceIp, ntohs(pPacket->tcp_header->source), pPacket->cDestIp, ntohs(pPacket->tcp_header->dest)); 

			if (cUnion.cTag.version_no)
				pSetup->cGlobalStatistics.nFromPartnerTagged++;
			else
				pSetup->cGlobalStatistics.nFromPartnerUntagged++;
		}		      
    }    

	if (pPacket->ip_header->saddr == pSetup->nMyIp)	//Outboud on WAN side
	{
        bToOrFromMe = 1;

        if (isPartner(pPacket->ip_header->daddr)) //If outbound traffic for partner.	
		{
	        //***** Do tagging in case it's a server and not only a router (routers are tagging while forwarding. See T001)
		    bool bForwarding = false;   //This is PRE ROUTING, not forwarding
			int nRetval = checkFixTagging(pPacket, bForwarding, state);  //Defined in module_forwarding.c
			checkFree(pPacket, true);	//Now leaving POST_ROUTING - so kfree the memory
			return nRetval;
		}
		else
        	if (pSetup->cShowInstructions.bits.showPreRouteNonPartner)
				if (!dropFromLogging(pPacket))
	  				pr_info("tarakernel: POST ROUTING Outbound for non-partner (no tagging) (%s:%d -> %s:%d).\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort);
	}
	
	if (!bToOrFromMe)
	{
		//Check if it's package to be forwarded to subnet
		char *lpTag = (pPacket->tcp_header->urg_ptr > 0 ? "" : "NOT ");
		
    	if (isMeOrMine(pPacket->ip_header->saddr))
    	{
        	if (pSetup->cShowInstructions.bits.showPreRouteNonPartner)
				if (!dropFromLogging(pPacket))
					pr_info("tarakernel: POST ROUTING From subnet to external (was %stagged) %s:%d -> %s:%d\n", lpTag, pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort);
	    }
		else
    		if (isMeOrMine(pPacket->ip_header->daddr))
  			{
		    	if (pSetup->cShowInstructions.bits.showPreRouteNonPartner)
					if (!dropFromLogging(pPacket))
		    				pr_info("tarakernel: POST ROUTING From external to subnet (was %stagged) %s:%d -> %s:%d\n", lpTag, pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort);
			}
		    else
		    {
	        	if (pPacket->ip_header->daddr == pSetup->nMyIp && portForwarded(pPacket->dPort))
	        	{
					if (pSetup->cShowInstructions.bits.showOther)
						if (!dropFromLogging(pPacket))
	        				pr_info("tarakernel: POST ROUTING to forwarded port (was %stagged) %s:%d -> %s:%d\n", lpTag, pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort); 
		    	}
    	    	else
    	       	{
					char cTemp[200];
   	                getMeAndMine(cTemp, sizeof(cTemp));
					if (pSetup->cShowInstructions.bits.showOther)
						if (!dropFromLogging(pPacket))
   	    			    	tk_debug_ratelimited(2, "PR: traffic outside configured local/partner networks: (%s:%d->%s:%d %s)\n", pPacket->cSourceIp, pPacket->sPort, pPacket->cDestIp, pPacket->dPort, cTemp);
				}
  			}
	}
	checkFree(pPacket, true);	//Now leaving POST_ROUTING - so kfree the memory
    return NF_ACCEPT;
}
