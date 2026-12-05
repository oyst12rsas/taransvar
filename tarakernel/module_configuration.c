//module_configuration.c

/*	This module is planned to hold functions for storing and retrieving configuration info
	For now(!!!), pConfiguration contains a table with one element for each of 
	BLOCK_DESCRIPTIOR_SERVERS and the others.. Each element holds a pointer to an array of elements
	of typre relevant to the BLOCK_DESCRIPTOR. Later, when the arrays get to big to fit in on erray 
	(max size seems to be 4096 byte??), each element can be and array of pointers to other blocks
	that holds the arrays..  
*/

int configuration_init(void)
{
    if (!pSetup)  //Just in case...
    {
		pSetup = kmalloc(sizeof (struct _Setup), GFP_KERNEL);
		if (pSetup)
		{
       		memset(pSetup, 0, sizeof(struct _Setup));
			strncpy(pSetup->cTrafficPrefix, C_TRAFFIC_REPORT_PREFIX, strlen(C_TRAFFIC_REPORT_PREFIX)); //Init buffer so can send the prefix + cPendingIncomingReportArr to report incoming traffic. 
		}
	
/*
        memset(pConfiguration, 0, sizeof(pConfiguration));
		memset(nConfigurationArraySize, 0, sizeof(nConfigurationArraySize));
		memset(nElementsInArray, 0, sizeof(nElementsInArray));
		memset(&cGlobalStatistics, 0, sizeof(cGlobalStatistics));
*/
    }

    if (elementStructSize(BLOCK_DESCRIPTIOR_LAST) == 0)
    {
		pr_info("tarakernel: ***** ERROR! elementStructSize() is not updated with latest element types.\n");
    }

	if (sizeof(cBlockDescriptor)/sizeof(cBlockDescriptor[0]) < BLOCK_DESCRIPTIOR_LAST+1)
	{
		pr_info("tarakernel: ***** ERROR! Too few elements in cBlockDescriptor. Gonna crash!\n");
		return 0;
	}
	else
	    return 1;
}

int elementStructSize(int nBlockDescriptor)
{
  switch (nBlockDescriptor) {
    case BLOCK_DESCRIPTIOR_SERVERS :      return sizeof(struct _ServerSpecification);
    case BLOCK_DESCRIPTIOR_INFECTIONS:    return sizeof(struct _InfectionSpecification);
    case BLOCK_DESCRIPTIOR_WHITE_LIST:    return sizeof(struct _ColoredIpSpecification);
    case BLOCK_DESCRIPTIOR_BLACK_LIST:    return sizeof(struct _ColoredIpSpecification);
    case BLOCK_DESCRIPTIOR_PARTNERS:      return sizeof(struct _PartnerSpecification);
    case BLOCK_DESCRIPTIOR_INSPECT:       return sizeof(struct _InspecitonSpecification);
    case BLOCK_DESCRIPTIOR_HONEYPORT:     return sizeof(struct _HoneyportSpecification);
    case BLOCK_DESCRIPTIOR_ASSIST:        return sizeof(struct _AssistanceRequest);
    case BLOCK_DESCRIPTIOR_DROP:          return sizeof(struct _InspecitonSpecification);
    default:  return 0;   //Should call elementStructSize(BLOCK_DESCRIPTIOR_LAST) != 0 to verify that the function is updated with new element types.
  }
}



u32 swappedEndian(u32 nUInt32Val)
{
	volatile uint32_t nConvertedIP;
        unsigned char* ipAddressBytes = (unsigned char*)&nUInt32Val;
	unsigned char* ipConvertedBytes = (unsigned char*)&nConvertedIP;

        ipConvertedBytes[0] = ipAddressBytes[3];
	ipConvertedBytes[1] = ipAddressBytes[2];
	ipConvertedBytes[2] = ipAddressBytes[1];
	ipConvertedBytes[3] = ipAddressBytes[0];
	return nConvertedIP; 
}

void listServers(void)
{
	int n;
	char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	struct _ServerSpecification *pServerArray = (struct _ServerSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_SERVERS];
	memset(cBuf, 0, C_SEGMENT_MAX_SIZE);	//ØT 260302 - was sizeof(cBuf);

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_SERVERS];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }
		//unsigned char* ipAddressBytes = (unsigned char*)&pServerArray[n].ipAddress;
		//sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X)", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pServerArray[n].ipAddress);
		sprintf(cBuf+strlen(cBuf), "%d-%d ", pServerArray[n].port, pServerArray[n].requests);
	}

	pr_debug("tarakernel: Servers in array: %s\n", cBuf);
	kfree(cBuf);
}

void listInspections(int nThelist)
{
	int n;
	char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	
        if (!nThelist)
        {
              pr_debug("IP addresses to inspect: ");
              listInspections(BLOCK_DESCRIPTIOR_INSPECT);    
              pr_debug("IP addresses to drop: ");
              listInspections(BLOCK_DESCRIPTIOR_DROP);
              return;
        }
	
	struct _InspecitonSpecification *pInspectionArray = (struct _InspecitonSpecification *)pSetup->pConfiguration[nThelist];

	for (n=0;n<pSetup->nElementsInArray[nThelist];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }

                unsigned char* ipAddressBytes = (unsigned char*)&pInspectionArray[n].ipAddress;
		sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X)", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pInspectionArray[n].ipAddress);
	}

	pr_debug("tarakernel: IPs in array: %s\n", cBuf);
	kfree(cBuf);
}

void listHoneyports(void)
{
	pr_debug("tarakernel: Don't know yet how to count honeyports...\n");
}

void listInfectionsPointerList(void)
{
	int nCount = 0;
	char cBuf[C_SEGMENT_MAX_SIZE];
	*cBuf = 0;
	//struct _InfectionSpecification *pInfectionArray = (struct _InfectionSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INFECTIONS];
	
	struct _Node *pNode = pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS];
		
	while (pNode) 
	{
	    nCount++;
	    if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	    {
			char * lpTruncString = "[truncated]";
			if (!strstr(cBuf, lpTruncString))
	        	strcpy(cBuf+strlen(cBuf), lpTruncString);
	        //break;	Better count them all..
	    }
		else
		{
			if (*cBuf)
				strcpy(cBuf+strlen(cBuf), ", ");

			//sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X)", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pNode->cInfection.ipAddress);
			sprintf(cBuf+strlen(cBuf), "%pI4(%u)", &pNode->cInfection.ipAddress, pNode->cInfection.nSeverity);
		}
	
		pNode = pNode->pNext;
	}

    int nBytesTaken = nCount * (sizeof(void*) + sizeof(struct _InfectionSpecification));
	pr_debug("tarakernel: Infections in pointer list (bytes taken by %d: %d): %s\n", nCount, nBytesTaken, cBuf);
	
}//listInfectionsPointerList()

void listInfections(void)
{
	pr_info("tarakernel: listInfections() is no longer supposed to be called... Aborting");
	return;
	int n;
	char cBuf[C_SEGMENT_MAX_SIZE];
	*cBuf = 0;
	struct _InfectionSpecification *pInfectionArray = (struct _InfectionSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INFECTIONS];

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }

		unsigned char* ipAddressBytes = (unsigned char*)&pInfectionArray[n].ipAddress;

		if (n)
			strcpy(cBuf+strlen(cBuf), ", ");

		sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X)", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pInfectionArray[n].ipAddress);
	}

        int nBytesTaken = (unsigned char*)&pInfectionArray[n] - (unsigned char*)&pInfectionArray[0];
        char *lpShow;
        if (n<10)
          lpShow = cBuf;
        else
          lpShow = "<too many to show>";
	pr_debug("tarakernel: Infections in array (bytes taken by %d: %d): %s\n", n, nBytesTaken, lpShow);
}//listInfections()


void listColored(int nBlockDescriptor)
{
	int n;
	char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	struct _ColoredIpSpecification *pServerArray = (struct _ColoredIpSpecification *)pSetup->pConfiguration[nBlockDescriptor];
	memset(cBuf, 0, C_SEGMENT_MAX_SIZE);	//ØT 260302 - was sizeof(cBuf);

	for (n=0;n<pSetup->nElementsInArray[nBlockDescriptor];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }
		unsigned char* ipAddressBytes = (unsigned char*)&pServerArray[n].ipAddress;
		sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X), ", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pServerArray[n].ipAddress);
	}

	pr_debug("tarakernel: IPs in array: %s\n", cBuf);

	kfree(cBuf);
}


int isListedForInspection(volatile uint32_t ipAddress)
{
	int n;
	//char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	struct _InspecitonSpecification *pInspectArray = (struct _InspecitonSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INSPECT];
	//unsigned char* ipAddressBytes;

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INSPECT];n++)
	{
		if (pInspectArray[n].ipAddress == ipAddress)
		{
		//	if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
		//	{
		//		strcpy(cBuf+strlen(cBuf), "[truncated]");
		//		break;
		//	}
		//	sprintf(cBuf, "%08X is tagged for inspection! Should tag..\n", pInspectArray[n].ipAddress);
		//	printk(cBuf);
			return 1;
		}
		
	}

	//sprintf(cBuf, "%08X is not tagged for inspection..\n", ipAddress);
	//printk(cBuf);
	//kfree(cBuf);
	return 0;
}//isListedForInspection()


u32 isPartner(volatile uint32_t ipAddress)
{
	int n;
	//char cBuf[255];
	struct _PartnerSpecification *pPartnerArray = (struct _PartnerSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_PARTNERS];

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS];n++)
	{
		//pr_info("tarakernel: Checking if partner: %pI4 : %pI4 -> %pI4\n", &pPartnerArray[n].ipAddress, &pPartnerArray[n].ipNettmask, &ipAddress);
		if ((pPartnerArray[n].ipAddress & pPartnerArray[n].ipNettmask) == (ipAddress & pPartnerArray[n].ipNettmask))
		//if (pPartnerArray[n].ipAddress == ipAddress)
		{
			//unsigned char* ipAddressBytes = (unsigned char*)&ipAddress;//pPartnerArray[n].ipAddress;

	/*		if (pPartnerArray[n].ipAddress == ipAddress)
				pr_warn("tarakernel: %d.%d.%d.%d(%08X) is identified as a partner.\n", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pPartnerArray[n].ipAddress);
			else
				pr_warn("tarakernel: %pI4 is identified as a partner for %pI4.\n", &(pPartnerArray[n].ipAddress), &ipAddress);
*/
			return pPartnerArray[n].ipAddress;	//Return the IP address of the identified partner so sender can print/utilize it
		}
		
	}

	unsigned char* ipAddressBytes;
    ipAddressBytes = (unsigned char*)&ipAddress;//&pPartnerArray[n].ipAddress;
	//pr_warn("tarakernel: %d.%d.%d.%d(%08X) is not a partner.. No tagging..\n", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], ipAddress);
	return 0;
}

void listPartners(void)
{
	int n;
	char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	struct _PartnerSpecification *pPartnerArray = (struct _PartnerSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_PARTNERS];
	memset(cBuf, 0, C_SEGMENT_MAX_SIZE);	//ØT 260302 - was sizeof(cBuf);

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }
		unsigned char* ipAddressBytes = (unsigned char*)&pPartnerArray[n].ipAddress;
		sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X)", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pPartnerArray[n].ipAddress);
	}

	pr_debug("tarakernel: IPs in array: %s\n", cBuf);
	kfree(cBuf);
}

void storeColoredIp(int nBlockDescriptor, struct _ColoredIpSpecification *pElementsArray, volatile uint32_t ipAddress)
{
	struct _ColoredIpSpecification cNewElement;
	
	pr_debug("tarakernel: Storing setup element. element#: %d, size of struct: %ld, slots in array: %d (tot size: %ld),  max block size: %d\n",
	      pSetup->nElementsInArray[nBlockDescriptor]+1,
	      sizeof(struct _ColoredIpSpecification),
	      pSetup->nConfigurationArraySize[nBlockDescriptor],
	      pSetup->nConfigurationArraySize[nBlockDescriptor] *sizeof(struct _ColoredIpSpecification), 
	      C_SEGMENT_MAX_SIZE);
	
	cNewElement.ipAddress = ipAddress;
	pElementsArray[pSetup->nElementsInArray[nBlockDescriptor]]= cNewElement;
	pSetup->nElementsInArray[nBlockDescriptor]++;
	listColored(nBlockDescriptor);
}

void storeColoredListElement(int nBlockDescriptor, volatile uint32_t ipAddress)
{
	unsigned char* ipAddressBytes = (unsigned char*)&ipAddress;
	void *pElement = pSetup->pConfiguration[nBlockDescriptor];
	pr_debug("tarakernel: About to store: %d.%d.%d.%d\n", (int)ipAddressBytes[3],
		(int)ipAddressBytes[2], (int)ipAddressBytes[1], (int)ipAddressBytes[0]);

	if (!pElement)
	{
		//void *pArrayPointer;
		struct _ColoredIpSpecification* servers;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[nBlockDescriptor]);
	
		switch (nBlockDescriptor) 
		{
			case BLOCK_DESCRIPTIOR_WHITE_LIST:
			case BLOCK_DESCRIPTIOR_BLACK_LIST:
//				pr_info("tarakernel: About to learn to store block descriptor %d\n",	nBlockDescriptor);
				break;
			default:
				pr_info("tarakernel: ERROR unknown block descriptor. Aborting: %d\n",	nBlockDescriptor);
				return;
		}

	
	 	pSetup->nConfigurationArraySize[nBlockDescriptor] = (int) (C_SEGMENT_MAX_SIZE / sizeof(struct _ColoredIpSpecification))-1;

/*	Error probably here....	*/	servers = (struct _ColoredIpSpecification*) kmalloc(pSetup->nConfigurationArraySize[nBlockDescriptor]*sizeof(struct _ColoredIpSpecification), GFP_KERNEL);

                if (!servers)
		{
                	pr_info("tarakernel: ******** ERROR! Unable to allocate new memory for B/W listing. Aborting.\n");
                        return;
                }

		pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[nBlockDescriptor], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[nBlockDescriptor]);

		pElement = pSetup->pConfiguration[nBlockDescriptor] = servers;
	}
	else
		pr_debug("tarakernel: Array exist with %d elements: %s\n", pSetup->nElementsInArray[nBlockDescriptor], cBlockDescriptor[nBlockDescriptor]);



	switch (nBlockDescriptor) 
	{
		case BLOCK_DESCRIPTIOR_WHITE_LIST:
		case BLOCK_DESCRIPTIOR_BLACK_LIST:
			storeColoredIp(nBlockDescriptor, pElement, ipAddress);
			break;
		default:
			pr_info("tarakernel: ERROR unknown block descriptor (in this func) : %s - aborting\n", cBlockDescriptor[nBlockDescriptor]);	
			return;
	}
}

int blackListed(__be32 ipAddress)
{
//	return 0;

	//***** NOTE! ipAddress in TCP package are Little Endian (Least significant byte first...Memory configuration will be stored the same way....)




	//iph->saddr = (__be32) ntohl(0xCC4FC5C8); - suggestion on how to write to saddr field
//	char cBuf[32];
//	u32 sip = ntohl(ipAddress);
	int n;
		
//	sprintf(cBuf, "%u.%u.%u.%u", IPADDRESS(sip));
//	pr_info("tarakernel: Checking if %s(%08X) is blacklisted\n", cBuf, ipAddress);

	struct _ColoredIpSpecification *pList = (struct _ColoredIpSpecification*) pSetup->pConfiguration[BLOCK_DESCRIPTIOR_BLACK_LIST];

	if (!pList)
	{
		//pr_info("tarakernel: No blacklist.. returning\n");
		return 0;
	}

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_BLACK_LIST];n++)	//asdf
	{
		struct _ColoredIpSpecification* pCheckThis = &pList[n];
		//char cBlack[30];
		//u32 sip = ntohl(pCheckThis->ipAddress);
		//pr_info("tarakernel: Checking: %u.%u.%u.%u(%08X)\n", IPADDRESS(sip),pCheckThis->ipAddress);

		if (pCheckThis->ipAddress == ipAddress)
		{
		        u32 sip = ntohl(ipAddress);
        	        if (pSetup->cShowInstructions.bits.doTagging)
                        {		
			        pr_info_ratelimited("tarakernel: Blacklisted address found: %u.%u.%u.%u(%08X)\n", IPADDRESS(sip), pCheckThis->ipAddress);
			        return 1;	//asdf
			}
			else
			{
			      pr_info_ratelimited("tarakernel: Blacklisted address found - BUT BLOCKING IS DISABLED: %u.%u.%u.%u(%08X)\n", IPADDRESS(sip), pCheckThis->ipAddress);
			      return 0;
			}
		}
	}


	return 0;

}

void storeServerInfo(int port, char *lpQuality)
{
	struct _ServerSpecification cNewElement, *pServerArray;
	cNewElement.port = port;
	cNewElement.requests = C_REQUESTS_CLEAN;

	pServerArray = (struct _ServerSpecification*) pSetup->pConfiguration[BLOCK_DESCRIPTIOR_SERVERS];
	pServerArray[pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_SERVERS]]= cNewElement;
	pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_SERVERS]++;
	listServers();
}

_Node *storeInfectionInPointerList(__be32 ipAddress, __be32 ipNettmask, char *lpQuality);
_Node *storeInfectionInPointerList(__be32 ipAddress, __be32 ipNettmask, char *lpQuality)	
{	
	int nMaxOwnersId = 0;
	struct _Node *pInfection;

	for (pInfection = pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS]; pInfection; pInfection = pInfection->pNext)
	{
		if (pInfection->cInfection.ipAddress == ipAddress)
		{
			pr_debug("tarakernel: %pI4 is already registered. Exit for updating it\n", &ipAddress);
			break;
		}

		if (pInfection->cInfection.cTag.owners_id > nMaxOwnersId)
			nMaxOwnersId = pInfection->cInfection.cTag.owners_id;
	}

	if (!pInfection)
	{
		pr_info("tarakernel: %pI4 is a new infection.. add it\n", &ipAddress);

		pInfection = getNewBefore(pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS], sizeof(struct _InfectionSpecification));

		if (!pInfection)
		{
			pr_info("tarakernel: *********** ERROR *********** Unable to allocate memory for new infection.. Aborting.\n");
			return NULL; 
		}

		pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS] = pInfection;
	}
	else
	{
		//Found an existing one... 
		if (pInfection->cInfection.lpInfo)
		{
			kfree(pInfection->cInfection.lpInfo);	//(probably) clearing because caller will reinstate...
			pInfection->cInfection.lpInfo = NULL;
		}
	}

	if (pInfection)
	{
		pInfection->cInfection.ipAddress = ipAddress;
		pInfection->cInfection.ipNettmask = ipNettmask;
		//NOTE! Caller will updae these...
		pInfection->cInfection.lpInfo = NULL;
		pInfection->cInfection.nTag = 0;	//Init all fields.
		pInfection->cInfection.cTag.owners_id = nMaxOwnersId + 1;

		/****** NOTE! This is not supposed to be decided in tarakernel.. I think this is given by the data from taralink.. */
		if (!strcmp(lpQuality, "firsttime"))
		{
			//cNewElement.cThreat. = C_REQUESTS_CLEAN;
			//NOTE! category is char:3 - value 0-7
			//pNode->cInfection.cThreat.category = 7; //Somewhere in the middle... Just for test for now...
			pInfection->cInfection.cTag.presumed_infected = 7;
		}
		else
			pInfection->cInfection.cTag.presumed_infected = 7;
			//pNode->cInfection.cThreat.category = 7; //Somewhere in the middle... Just for test for now...
	}
	else
		pr_info("tarakernel: ***** ERROR: Unable to allocate memory for new infection\n");

/*struct _threatSpecification {
	//Info to be passed on for specific address or range of addresses
	unsigned int category : 3; //See C_CAT_CLEAN++ definition above
	unsigned int targeting : 2; //See C_TARGET_CLEAN++ definition above
	unsigned int frequency : 3; //See C_FREQ_CLEAN++ definition above
	unsigned int botNetId;	//Assigned by AkiliBomba
};*/
	//listInfectionsPointerList();
	return pInfection;
}//storeInfectionInPointerList()


void storeInfection(volatile uint32_t ipAddress, volatile uint32_t ipNettmask, char *lpQuality)
{	
	/*struct _InfectionSpecification {
		volatile uint32_t ipAddress;
		volatile uint32_t ipNettmask;
		struct _threatSpecification cThreat;
	};*/

	//OT250221 - was #ifndef....
	#ifdef USE_POINTER_LIST
		storeInfectionInPointerList(ipAddress, ipNettmask, lpQuality);
	#else
      
	pr_info("tarakernel: ********** ERROR storeInfection() is no longer supposed to be called... Aborting\n");
    return;

/*	
		struct _InfectionSpecification cNewElement;
		struct _InfectionSpecification *pInfectionArray;
		cNewElement.ipAddress = ipAddress;
		cNewElement.ipNettmask = ipNettmask;
		int n;
	

	if (!strcmp(lpQuality, "firsttime"))
	{
		//cNewElement.cThreat. = C_REQUESTS_CLEAN;
		//NOTE! category is char:3 - value 0-7
		cNewElement.cThreat.category = 7; //Somewhere in the middle... Just for test for now...
	}
	else
		cNewElement.cThreat.category = 7; //Somewhere in the middle... Just for test for now...

	pInfectionArray = (struct _InfectionSpecification*) pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INFECTIONS];

	//First check if there's available slots
	for (n=0; n < pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS];n++)
	{
		if (pInfectionArray[n].ipAddress == 0 || pInfectionArray[n].ipAddress == ipAddress)
		{
			pInfectionArray[n]= cNewElement;
			break;
		}
	}

	if (n >= pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS])
	{
		pInfectionArray[pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS]]= cNewElement;
		pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS]++;
	}
	
	listInfections();
*/

#endif
	
}//storeInfection()

struct _InfectionSpecification *isInfectedPointerList(volatile uint32_t ipAddress);
struct _InfectionSpecification *isInfectedPointerList(volatile uint32_t ipAddress)
{
	//Commented out code is for listing internal infected units.
//	char cInfectedUnits[1000];
//	strcpy(cInfectedUnits, "");

	for (struct _Node *pNode = pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS]; pNode; pNode = pNode->pNext)
	{
/*		if (strlen(cInfectedUnits)<sizeof(cInfectedUnits)-50)
			sprintf(cInfectedUnits+strlen(cInfectedUnits), "%d:%pI4, ", pNode->cInfection.cTag.owners_id, &pNode->cInfection.ipAddress);	
		else
			if (strlen(cInfectedUnits)<sizeof(cInfectedUnits)-15)
				strcpy(cInfectedUnits+strlen(cInfectedUnits), "TRUNCATED");
*/

		if (pNode && ipAddress == pNode->cInfection.ipAddress)
		{
			//pr_info("tarakernel: **** Traffic from infected unit %pI4! (slot %d) Cat: %d, ID: %d, severity: %d, botnetId: %d, info: %s.\n", 
			//	&pNode->cInfection.ipAddress, nSlot++, pNode->cInfection.cTag.presumed_infected, pNode->cInfection.nInfectionId, pNode->cInfection.nSeverity, pNode->cInfection.nBotnetId, pNode->cInfection.lpInfo); 
		    return &pNode->cInfection;
		}
	}
	return 0;
}

struct _InfectionSpecification *isInfected(volatile uint32_t ipAddress)
{
    return isInfectedPointerList(ipAddress);
/*        
	int n;
	struct _InfectionSpecification *pInfectionArray = (struct _InfectionSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INFECTIONS];

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS];n++)
	{
		if (ipAddress == pInfectionArray[n].ipAddress)
		{
		        //NOTE! ******************* NEED TO FIX THE THREAT CATEGORIES *************
		        pr_info_ratelimited("tarakernel: **** Traffic from infected unit! Threat category: %d\n", pInfectionArray[n].cThreat.category); 
		        return pInfectionArray[n].cThreat.category;
                }
	}

	//pr_info("tarakernel: Not infected unit.....\n");
	return 0;
  */
}//isInfected()

void removeInfectionFromPointerList(uint32_t ipAddress, uint32_t ipNettmask, short port);
void removeInfectionFromPointerList(uint32_t ipAddress, uint32_t ipNettmask, short port)
{
	//int n;
	
	struct _Node **pNodePointer = (struct _Node **)(&pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS]);

	while (*pNodePointer)
	{
		
		if (ipAddress == (*pNodePointer)->cInfection.ipAddress)
		{
			struct _Node *pDeleteThis = *pNodePointer;
			*pNodePointer = pDeleteThis->pNext;
			pr_info("tarakernel: Infection %pI4 removed from pointer list\n", &(pDeleteThis->cInfection.ipAddress));			
			kfree(pDeleteThis);

			if (pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS])
				pr_debug("First infection in list is now %pI4\n", &((struct _Node*)pSetup->pConfigurationPointerList[BLOCK_DESCRIPTIOR_INFECTIONS])->cInfection.ipAddress);
			else
				pr_info("tarakernel: Infection list is now empty.\n");

		    return;
        }
        pNodePointer = &(*pNodePointer)->pNext;
    }

	pr_info("tarakernel: ***** WARNING Disabled infection (%pI4) not found when trying to remove if from pointer list.....\n", &ipAddress);
	return;
}

void removeInfection(volatile uint32_t ipAddress, volatile uint32_t ipNettmask, short port)
{
    removeInfectionFromPointerList(ipAddress, ipNettmask, port);
	//listInfectionsPointerList();
    return;
        
/*	int n;
	struct _InfectionSpecification *pInfectionArray = (struct _InfectionSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_INFECTIONS];

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_INFECTIONS];n++)
	{
		if (ipAddress == pInfectionArray[n].ipAddress)
		{
		        //NOTE! ******************* NOTE! Unused spaced will (probably?) be used next time *************
		        memset(&pInfectionArray[n], 0, sizeof(struct _InfectionSpecification));
		        return;
                }
	}

	pr_info("tarakernel: ***** WARNING Disabled infection not found when trying to remove if from list.....\n");
	return;
	*/
}


void storePartner(char *lpIP, char *lpNettmask)
{
	//NOTE! This function is based on the generic storeInstruction()
	struct _PartnerSpecification cNewElement;
	long unsigned int nVal;
	volatile uint32_t nUInt32Val;
	int nError, n;
	//unsigned char* ipAddressBytes;
	//char cConvertedIp[4];

        struct _PartnerSpecification* pPartners = pSetup->pConfiguration[BLOCK_DESCRIPTIOR_PARTNERS];

        if (!pPartners)
	{
		//void *pArrayPointer;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_PARTNERS]);
	
		pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_PARTNERS] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _PartnerSpecification)-1;

		pPartners = (struct _PartnerSpecification*) kmalloc(pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_PARTNERS]*sizeof(struct _PartnerSpecification), GFP_KERNEL);
		pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_PARTNERS], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_PARTNERS]);

		pSetup->pConfiguration[BLOCK_DESCRIPTIOR_PARTNERS] = pPartners;
	}
	else
		pr_debug("tarakernel: Array exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_PARTNERS]);
	
	if ((nError = kstrtoul(lpIP, 16, &nVal)))
		pr_info("tarakernel: kstrtoul returned %d for ip (ERANGE=%d, EINVAL=%d) for %s\n", nError, ERANGE, EINVAL, lpIP);
	
        //Make the IP address little endian (least significant byte first, because that's how we receive it in IP header)
        nUInt32Val = (volatile uint32_t)nVal;
        cNewElement.ipAddress = swappedEndian(nUInt32Val);

	pr_debug("tarakernel: Trying to turn IP: %08X -> %08X\n", nUInt32Val, cNewElement.ipAddress); 

	if ((nError = kstrtoul(lpNettmask, 16, &nVal)))
		pr_info("tarakernel: kstrtoul returned %d for nettmask\n", nError);
	
	cNewElement.ipNettmask = swappedEndian(nVal);
	
	//Check if partner is already there..
	//asdf
	for (n = 0; n < pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS]; n++)
	{
		if (pPartners[n].ipAddress == cNewElement.ipAddress)
		{
			pr_debug("tarakernel: %s is already registered\n", lpIP);
	        	break;
		}
	}
	
	if (n == pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS])
	{
		pPartners[pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS]]= cNewElement;
		pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_PARTNERS]++;
	}
	
	listPartners();
}//storePartner()


void storeInspectionDirective(int nBlockDescriptor, char *lpIP, char *lpNettmask)
{
	//NOTE! This function is based on the generic storePartner() (Because both are storing the IP in HEX format)
	struct _InspecitonSpecification cNewElement;
	long unsigned int nVal;
	volatile uint32_t nUInt32Val;
	int nError;
	unsigned char* ipAddressBytes;
	//char cConvertedIp[4];
	volatile uint32_t nConvertedIP;

        struct _InspecitonSpecification* pInspections = pSetup->pConfiguration[nBlockDescriptor];

        if (!pInspections)
	{
		//void *pArrayPointer;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[nBlockDescriptor]);
	
		pSetup->nConfigurationArraySize[nBlockDescriptor] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _InspecitonSpecification)-1;

		pInspections = (struct _InspecitonSpecification*) kmalloc(pSetup->nConfigurationArraySize[nBlockDescriptor]*sizeof(struct _InspecitonSpecification), GFP_KERNEL);
		pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[nBlockDescriptor], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[nBlockDescriptor]);

		pSetup->pConfiguration[nBlockDescriptor] = pInspections;
	}
	else
		pr_debug("tarakernel: Array exist: %s\n", cBlockDescriptor[nBlockDescriptor]);
	
	if ((nError = kstrtoul(lpIP, 16, &nVal)))
		pr_info("tarakernel: kstrtoul returned %d for ip (ERANGE=%d, EINVAL=%d) for %s\n", nError, ERANGE, EINVAL, lpIP);
	
        //Make the IP address little endian (least significant byte first, because that's how we receive it in IP header)
        nUInt32Val = (volatile uint32_t)nVal;
        ipAddressBytes = (unsigned char*)&nUInt32Val;
	unsigned char* ipConvertedBytes = (unsigned char*)&nConvertedIP;
	//Original: unsigned char* ipAddressBytes = (unsigned char*)&ipAddress;

        ipConvertedBytes[0] = ipAddressBytes[3];
	ipConvertedBytes[1] = ipAddressBytes[2];
	ipConvertedBytes[2] = ipAddressBytes[1];
	ipConvertedBytes[3] = ipAddressBytes[0];
	//nConvertedIP = (volatile uint32_t) &cConvertedIp; 
	
	//Original: unsigned char* ipAddressBytes = (unsigned char*)&ipAddress;
	
	
	cNewElement.ipAddress = nConvertedIP;//nVal;  
	pr_debug("tarakernel: Trying to turn IP: %08X -> %08X\n", nUInt32Val, nConvertedIP); 

	if ((nError = kstrtoul(lpNettmask, 16, &nVal)))
		pr_info("tarakernel: kstrtoul returned %d for nettmask\n", nError);
	
	cNewElement.ipNettmask = nVal;

	pInspections[pSetup->nElementsInArray[nBlockDescriptor]]= cNewElement;
	pSetup->nElementsInArray[nBlockDescriptor]++;
	listInspections(0);
}//storeInspectionDirective()





void storeHoneyport(char *lpPort, char *lpHandling)
{
	int nError;
	//NOTE! This function is based on the generic storeInspectionDirective() 
	struct _HoneyportSpecification cNewElement;
	//volatile uint32_t nUInt32Val;
	unsigned long nVal;

        struct _HoneyportSpecification* pHoneyports = pSetup->pConfiguration[BLOCK_DESCRIPTIOR_HONEYPORT];

        if (!pHoneyports)
	{
		//void *pArrayPointer;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_HONEYPORT]);
	
		pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_HONEYPORT] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _HoneyportSpecification)-1;

		pHoneyports = (struct _HoneyportSpecification*) kmalloc(pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_HONEYPORT]*sizeof(struct _HoneyportSpecification), GFP_KERNEL);
		pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_HONEYPORT], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_HONEYPORT]);

		pSetup->pConfiguration[BLOCK_DESCRIPTIOR_HONEYPORT] = pHoneyports;
	}
	else
		pr_debug("tarakernel: Array exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_HONEYPORT]);
	
	if ((nError = kstrtoul(lpPort, 16, &nVal)))
		pr_info("tarakernel: kstrtoul returned %d for port (ERANGE=%d, EINVAL=%d) for %s\n", nError, ERANGE, EINVAL, lpPort);
	
	cNewElement.port = (u32) nVal; 

	pHoneyports[pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_HONEYPORT]]= cNewElement;
	pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_HONEYPORT]++;
	listHoneyports();
}//storeInspectionDirective()

void listAssistRequests(void)
{
	int n;
	char *cBuf = memAlloc(C_SEGMENT_MAX_SIZE);
	struct _AssistanceRequest *pArray = (struct _AssistanceRequest *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_ASSIST];
	memset(cBuf, 0, C_SEGMENT_MAX_SIZE);	//ØT 260302 - was sizeof(cBuf);

	for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST];n++)
	{
	        if (strlen(cBuf) > C_SEGMENT_MAX_SIZE-30)
	        {
	            strcpy(cBuf+strlen(cBuf), "[truncated]");
	            break;
	        }
		unsigned char* ipAddressBytes = (unsigned char*)&pArray[n].ipAddress;
		sprintf(cBuf+strlen(cBuf), "%d.%d.%d.%d(%08X), ", (int)ipAddressBytes[0], (int)ipAddressBytes[1], (int)ipAddressBytes[2], (int)ipAddressBytes[3], pArray[n].ipAddress);
	}

	pr_debug("tarakernel: IPs in array: %s\n", cBuf);
	kfree(cBuf);
}



void storeAssistanceRequest(char *lpSpec)
{
        //Format: <ip>:<port>-<quality>-<want spoofed>-<active>^  e.g: 7F000001:0-0-0^
	char cIP[50];
	int nConverted, nError;
	char *lpFound; 
	long unsigned int nVal;
	unsigned int nPort, nQuality, nWantsSpoofed, nActive;
	//NOTE! This function is based on the generic storeInspectionDirective() 
	struct _AssistanceRequest cNewElement;

        pr_debug("tarakernel: Storing assist request... \n");

        struct _AssistanceRequest* pRequests = pSetup->pConfiguration[BLOCK_DESCRIPTIOR_ASSIST];

        if (!pRequests)
	{
		//void *pArrayPointer;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_ASSIST]);
	
		pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_ASSIST] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _AssistanceRequest)-1;

		pRequests = (struct _AssistanceRequest*) kmalloc(pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_ASSIST]*sizeof(struct _AssistanceRequest), GFP_KERNEL);
		pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_ASSIST], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_ASSIST]);

		pSetup->pConfiguration[BLOCK_DESCRIPTIOR_ASSIST] = pRequests;
	}
	else
		pr_debug("tarakernel: Array exist: %s\n", cBlockDescriptor[BLOCK_DESCRIPTIOR_ASSIST]);

	//Convert 7F000001:0-0-0-1 to  7F000001 0 0 0 1
	while ((lpFound = strchr(lpSpec, ':')))
		*lpFound = ' ';

	while ((lpFound = strchr(lpSpec, '-')))
    	*lpFound = ' ';

	pr_debug("tarakernel: About to convert: %s\n", lpSpec);
	if (sscanf(lpSpec, "%s %u %u %u %u", cIP, &nPort, &nQuality, &nWantsSpoofed, &nActive) == 5)
	{
		pr_debug("tarakernel: Able to convert...\n");
	}
	else
	{
		pr_info("tarakernel: *********** Error converting (got %d)...\n", nConverted);
	}

//	if ((nError = kstrtoul(lpPort, 16, &nVal)))
//		pr_info("tarakernel: kstrtoul returned %d for port (ERANGE=%d, EINVAL=%d) for %s\n", nError, ERANGE, EINVAL, lpPort);

	if ((nError = kstrtoul(cIP, 16, &nVal)))
		pr_info("tarakernel: *********** kstrtoul returned %d for ip (ERANGE=%d, EINVAL=%d) for %s\n", nError, ERANGE, EINVAL, cIP);

	cNewElement.ipAddress = swappedEndian(nVal);
	cNewElement.port = nPort;
	cNewElement.nQuality = nQuality;
	cNewElement.bWantsSpoofed = nWantsSpoofed;

        if (nActive)
        {
		/* Assistance updates are state, not append-only events. Reusing the
		 * existing slot prevents repeated start/configuration messages from
		 * leaving duplicate active entries that a later release cannot clear. */
		int n;
		int nUpdated = 0;
		for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST];n++)
		{
			if (pRequests[n].ipAddress == cNewElement.ipAddress)
			{
				if (!nUpdated)
				{
					pRequests[n] = cNewElement;
					nUpdated = 1;
				}
				else
				{
					memset(&pRequests[n], 0, sizeof(struct _AssistanceRequest));
				}
			}
		}
		if (!nUpdated)
		{
			pRequests[pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST]]= cNewElement;
			pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST]++;
		}
	}
	else
	{
	        pr_debug("********* Instructed to remove all matching assistance requests...\n");
		int n;
		struct _AssistanceRequest *pArray = (struct _AssistanceRequest *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_ASSIST];

		for (n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST];n++)
		{
		        if (pArray[n].ipAddress == swappedEndian(nVal))
		        {
				pr_info("tarakernel: Nulling matching assistance request at index %d...\n", n);
				memset(&pRequests[n], 0, sizeof(struct _AssistanceRequest));
		        }
		}
	}
	listAssistRequests();
}//storeAssistanceRequest()


int requestedAssistance(unsigned int ipAddress, unsigned int nPort)
{
	//Check if this ip (and port) has requrested assistance alleviating brute force /D-DOS attack
	//asdf
	struct _AssistanceRequest* pRequests = pSetup->pConfiguration[BLOCK_DESCRIPTIOR_ASSIST];

	for (int n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_ASSIST];n++)	
	{
		struct _AssistanceRequest* pCheckThis = &pRequests[n];
		//u32 sip = ntohl(pCheckThis->ipAddress);
		//pr_info("tarakernel: Checking assistance req: %u.%u.%u.%u(%08X)\n", IPADDRESS(sip),pCheckThis->ipAddress);

		if (pCheckThis->ipAddress == ipAddress)
		{
		        if (!pCheckThis->nQuality) {
		                pr_info("tarakernel: ****** ERROR Quality requested was 0, changing to 5\n");
		                pCheckThis->nQuality = 5;
		        }
	                return pCheckThis->nQuality;	//Found the IP (should also check if port is specified)
	        }
	}
	return 0; //IP address not found...
}


void *storeInstruction(int nBlockDescriptor, volatile uint32_t ipAddress, volatile uint32_t ipNettmask, int port, char *lpQuality)
{
	//Use this to extract the 4 unsighed chars if required:
	//	unsigned char* ipAddressBytes = (unsigned char*)&ipAddress;
	//	pr_info("%d.%d.%d.%d", (int)ipAddressBytes[3], (int)ipAddressBytes[2],
	//		(int)ipAddressBytes[1], (int)ipAddressBytes[0]);	//ØT 260303 - storeInstruction() seems generic, but then calls storeInfection only?????

    #ifdef USE_POINTER_LIST
        return storeInfectionInPointerList(ipAddress, ipNettmask, lpQuality);	//ØT 260303 - storeInstruction() seems generic, but then calls storeInfection only?????
    #endif

/*	
	void *pElement = pSetup->pConfiguration[nBlockDescriptor];
	if (!pElement)
	{
		void *pArrayPointer;
		pr_debug("tarakernel: Array doesn't exist: %s\n", cBlockDescriptor[nBlockDescriptor]);
	
		switch (nBlockDescriptor) 
		{
			case BLOCK_DESCRIPTIOR_SERVERS:
			{	//(struct _ServerSpecification)[]
				struct _ServerSpecification* servers;
				pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_SERVERS] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _ServerSpecification)-1;

				servers = (struct _ServerSpecification*) kmalloc(pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_SERVERS]*sizeof(struct _ServerSpecification), GFP_KERNEL);
				pr_debug("tarakernel: Array created for %s. Mem: %d elements: %d\n", cBlockDescriptor[nBlockDescriptor], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_SERVERS]);

				pArrayPointer = servers;
				break;
			}
			case BLOCK_DESCRIPTIOR_INFECTIONS:
			{
				if (USE_POINTER_LIST)
				{
					//Don't do anything here when using pointer list...
					pArrayPointer = NULL;
				}
				else
				{
					struct _InfectionSpecification* infections;
					//asdfasdf
					pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_INFECTIONS] = (int) C_SEGMENT_MAX_SIZE / sizeof(struct _InfectionSpecification)-1;

					infections = (struct _InfectionSpecification*) kmalloc(pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_INFECTIONS]*sizeof(struct _InfectionSpecification), GFP_KERNEL);
					pr_debug("tarakernel: Array created for %s. Bytes: %d elements: %d, element size: %ld\n", cBlockDescriptor[nBlockDescriptor], C_SEGMENT_MAX_SIZE, pSetup->nConfigurationArraySize[BLOCK_DESCRIPTIOR_INFECTIONS], sizeof(struct _InfectionSpecification));
					pArrayPointer = infections;
				}
				break;
			}
			case BLOCK_DESCRIPTIOR_WHITE_LIST:
//				break;
			case BLOCK_DESCRIPTIOR_BLACK_LIST:
				pr_info("tarakernel: ERROR black/while lists are saved elsewhere %d\n",	nBlockDescriptor);
				break;
			default:
				pr_info("tarakernel: ERROR unknown block descriptor: %d\n",	nBlockDescriptor);
		}

		pSetup->pConfiguration[nBlockDescriptor] = pArrayPointer;

	}
	else
		if (!USE_POINTER_LIST)
			pr_debug("tarakernel: Array exist: %s\n", cBlockDescriptor[nBlockDescriptor]);

	switch (nBlockDescriptor) 
	{
		case BLOCK_DESCRIPTIOR_SERVERS:
			storeServerInfo(port, lpQuality);
			pr_debug("tarakernel: Been storing server info\n");
			break;

		case BLOCK_DESCRIPTIOR_INFECTIONS:
			storeInfection(ipAddress, ipNettmask, lpQuality);
			break;
		case BLOCK_DESCRIPTIOR_WHITE_LIST:
		case BLOCK_DESCRIPTIOR_BLACK_LIST:
			pr_info("tarakernel: ERROR Colored lists are stored elsewhere.. %d\n",	nBlockDescriptor);
			break;
		default:
			pr_info("tarakernel: ERROR unknown block descriptor: %d\n",	nBlockDescriptor);
	}
*/

}//storeInstruction()

void releaseConfiguration(void)
{
	pr_debug("tarakernel: Should learn how to clean up the configuration properly/n");
/*	int n;
	for (n=0;n<sizeof(pSetup->pConfiguration);n++)
		if (pConfiguration[n])
			kfree(pSetup->pConfiguration[n]);
*/
}

bool portForwarded(unsigned int nCheckIfPortForwarding)
{
	struct _ServerSpecification *pServerArray = (struct _ServerSpecification *)pSetup->pConfiguration[BLOCK_DESCRIPTIOR_SERVERS];

	for (int n=0;n<pSetup->nElementsInArray[BLOCK_DESCRIPTIOR_SERVERS];n++)
		if (pServerArray[n].port == nCheckIfPortForwarding)
			return true;

	return false;
}//portForwarded()
