# SOC/ISP routing

SOC/ISP routing is the TaraSec concept for assessing selected traffic within a sending network and coordinating with receiving networks. The **SOC/ISP routing pilot** is the first implementation of this concept. **Demo 4** demonstrates parts of the concept in a controlled environment.

## Routing and coordination

- **Assessed route.** The sending ISP selects the traffic to assess and routes it to its own TaraSec router. An internal routed link can carry that traffic, optionally over a transit VLAN. TaraSec can tag traffic when there is evidence of abuse.
- **Standard internet route.** Traffic outside the assessment scope follows the ISP's ordinary routing policy. The operator controls which traffic enters the assessment scope and can expand it gradually.
- **Receiver policy.** The receiving network uses the tag as evidence and applies its own policy. A Request for Assistance (RfA) lets the receiving network ask the sending ISP to contain the suspected traffic at its source. The sending ISP decides what action to take. Threat reports and RfAs use a separate coordination link.

## First version: SOC/ISP routing pilot

Start with a dedicated test segment with a participating university or consenting customers. Verify that test traffic reaches the sending TaraSec router, other traffic continues on its normal route, the receiver observes the expected tag, and an RfA can be matched to the originating flow. Check the behavior during an assessed-route outage before expanding the scope. The ISP chooses how to implement flow tracking and any necessary address translation.

## Demo 4

The [assessed-routing preflight](https://github.com/oyst12rsas/taransvar/pull/376) and its [app companion](https://github.com/oyst12rsas/TaraSec_App/pull/132) were written for an earlier destination-based design. Align the next Demo 4 iteration with the pilot's test-segment-first flow. The [legacy hotspot demo](DEMO4_GOAL.md) demonstrates selective partner routing from behind NAT through a TaraSec egress router.
