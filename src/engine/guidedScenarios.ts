/**
 * MyDCCN - Guided Investigation Mode Data & Workflows
 * Interactive, pedagogical troubleshooting flows that guide students
 * through real packet evidence, hypothesis validation, limitations, and Windows 10 next steps.
 */

import { GuidedScenario } from '../types/network';

export const GUIDED_INVESTIGATION_TRACKS: GuidedScenario[] = [
  {
    id: 'GUIDE-TCP-SYN-DROP',
    title: 'Track A: Unanswered TCP SYN (Connection Timeout / Drop)',
    description: 'Investigate a TCP SYN packet sent to a remote service that received neither a SYN-ACK nor a RST.',
    applicableFindingCategory: 'TCP Connection',
    steps: [
      {
        id: 'STEP-1-OBSERVE',
        stepNumber: 1,
        question: 'What does the capture directly prove regarding the TCP SYN attempt?',
        context: 'A client machine sent a TCP SYN packet (flags [SYN], seq=1000) to destination port 443. No matching SYN-ACK or RST was found in the capture.',
        observedEvidence: 'Direct packet evidence confirms the client transmission of the SYN packet onto the local network interface.',
        options: [
          {
            id: 'OPT-A',
            label: 'The remote web server is definitively offline, powered down, or crashed.',
            isCorrectAnswer: false,
            explanation: 'Incorrect. A lack of response in the capture cannot distinguish between a dead server, a stateful firewall drop, asymmetric routing, or the capture stopping prematurely.',
          },
          {
            id: 'OPT-B',
            label: 'The client transmitted a SYN, but no matching response reached the capture interface during this window.',
            isCorrectAnswer: true,
            explanation: 'Correct! This is the precise empirical fact supported by the capture. It leaves hypotheses open for testing.',
          },
          {
            id: 'OPT-C',
            label: 'The network cable is disconnected on the client machine.',
            isCorrectAnswer: false,
            explanation: 'Incorrect. If the cable were unplugged, the client OS stack would have failed before transmitting the packet.',
          },
        ],
        verdictExplanation: 'Always separate observed packet facts from speculative assumptions.',
      },
      {
        id: 'STEP-2-HYPOTHESES',
        stepNumber: 2,
        question: 'Which of the following are technically valid alternative explanations for the missing SYN-ACK?',
        context: 'Students often assume a missing packet equals server failure. Consider firewalls and capture locations.',
        observedEvidence: 'SYN packet was transmitted. Zero incoming frames from destination IP on the target port.',
        options: [
          {
            id: 'OPT-A',
            label: 'Stateful firewall or cloud security group silently dropping unsolicited SYNs.',
            isCorrectAnswer: true,
            explanation: 'Correct. Standard firewall security policy (DROP/DROP table) discards unauthorized SYNs without sending an ICMP error or TCP RST.',
          },
          {
            id: 'OPT-B',
            label: 'The packet has exceeded maximum IPv6 hop limit on an IPv4 network.',
            isCorrectAnswer: false,
            explanation: 'Incorrect. IPv6 hop limits do not govern IPv4 frames.',
          },
          {
            id: 'OPT-C',
            label: 'The web server only speaks UDP.',
            isCorrectAnswer: false,
            explanation: 'Incorrect. HTTP/HTTPS (port 80/443) standardly runs over TCP.',
          },
        ],
        verdictExplanation: 'Firewalls with silent drop rules are the single most common cause of unanswered SYNs.',
      },
      {
        id: 'STEP-3-NEXT-STEP',
        stepNumber: 3,
        question: 'What is the most definitive, safe next command to run on Windows 10 to test port connectivity?',
        context: 'You have administrative access to the Windows 10 client machine and want to test whether the TCP port is reachable.',
        observedEvidence: 'Need active probing to differentiate host reachability from port filtering.',
        options: [
          {
            id: 'OPT-A',
            label: 'Run: Test-NetConnection -ComputerName <TargetIP> -Port <PortNumber>',
            isCorrectAnswer: true,
            explanation: 'Correct! Test-NetConnection in PowerShell evaluates both ICMP ping reachability and TCP port handshake with clear diagnostic output.',
          },
          {
            id: 'OPT-B',
            label: 'Format the C: drive and reinstall Windows.',
            isCorrectAnswer: false,
            explanation: 'Completely destructive and unrelated.',
          },
          {
            id: 'OPT-C',
            label: 'Run: ping <TargetIP> and assume if ping succeeds the web service is running.',
            isCorrectAnswer: false,
            explanation: 'Ping only tests ICMP echo on the IP layer; the web server daemon could still be stopped on port 443.',
          },
        ],
        recommendedCommand: 'Test-NetConnection -ComputerName 93.184.216.34 -Port 443 -InformationLevel Detailed',
        commandExplanation: 'Returns PingSucceeded, TcpTestSucceeded, and route hop diagnostics in native Windows PowerShell.',
      },
    ],
  },
  {
    id: 'GUIDE-DNS-RESOLUTION',
    title: 'Track B: DNS Resolution & Unanswered Query Investigation',
    description: 'Diagnose why a DNS lookup for a fully qualified domain name (FQDN) produced no answer or returned an error.',
    applicableFindingCategory: 'DNS Resolution',
    steps: [
      {
        id: 'STEP-DNS-1',
        stepNumber: 1,
        question: 'How are DNS queries and responses linked together in packet analysis?',
        context: 'A capture contains several DNS packets. We need to determine which response belongs to which query.',
        observedEvidence: 'DNS headers contain a 16-bit Transaction ID (TxID), and transport UDP ports must match symmetrically (srcPort <-> dstPort).',
        options: [
          {
            id: 'OPT-A',
            label: 'By matching the 16-bit Transaction ID (TxID) and symmetric IP/port endpoints.',
            isCorrectAnswer: true,
            explanation: 'Correct! RFC 1035 specifies that resolvers set a 16-bit TxID in the header which the server must mirror in its response.',
          },
          {
            id: 'OPT-B',
            label: 'DNS packets have no identifiers; we just assume the next packet is the answer.',
            isCorrectAnswer: false,
            explanation: 'Incorrect. In a multi-threaded system with concurrent queries, packet order cannot be assumed to indicate matching pairs.',
          },
          {
            id: 'OPT-C',
            label: 'By checking the MAC address timestamp.',
            isCorrectAnswer: false,
            explanation: 'MAC addresses do not have timestamps.',
          },
        ],
        verdictExplanation: 'Transaction ID matching is the foundation of DNS state tracking.',
      },
      {
        id: 'STEP-DNS-2',
        stepNumber: 2,
        question: 'What is the recommended Windows 10 command to bypass local resolver cache and test a specific upstream DNS server?',
        context: 'You want to query Google DNS (8.8.8.8) or Cloudflare (1.1.1.1) directly from Windows cmd/PowerShell.',
        observedEvidence: 'Local DNS forwarder (192.168.1.1) is suspect.',
        options: [
          {
            id: 'OPT-A',
            label: 'nslookup example.com 8.8.8.8',
            isCorrectAnswer: true,
            explanation: 'Correct! The second parameter instructs nslookup to send the query directly to 8.8.8.8 rather than the default adapter server.',
          },
          {
            id: 'OPT-B',
            label: 'tracert example.com',
            isCorrectAnswer: false,
            explanation: 'Tracert tests IP routing hops, not DNS server query decoding.',
          },
          {
            id: 'OPT-C',
            label: 'ipconfig /renew',
            isCorrectAnswer: false,
            explanation: 'Renews DHCP lease, does not perform an explicit targeted DNS query.',
          },
        ],
        recommendedCommand: 'nslookup example.com 8.8.8.8',
        commandExplanation: 'Allows comparing response from internal vs public DNS resolver.',
      },
    ],
  },
  {
    id: 'GUIDE-ICMP-PATH',
    title: 'Track C: ICMP Path Errors & TTL Exceeded Investigation',
    description: 'Investigate ICMP Type 3 (Destination Unreachable) and Type 11 (TTL Exceeded) control messages.',
    applicableFindingCategory: 'ICMP & Reachability',
    steps: [
      {
        id: 'STEP-ICMP-1',
        stepNumber: 1,
        question: 'An ICMP Type 3 Code 3 packet is observed. What does this specific code indicate?',
        context: 'Host 192.168.1.1 sent an ICMP packet with Type=3 and Code=3 to your client.',
        observedEvidence: 'ICMP Type 3 is Destination Unreachable. Code 3 is Port Unreachable.',
        options: [
          {
            id: 'OPT-A',
            label: 'Port Unreachable: The target IP was reached, but no process was listening on the destination port.',
            isCorrectAnswer: true,
            explanation: 'Correct! Unlike Code 1 (Host Unreachable), Code 3 indicates the target machine is UP and responsive, but closed that port.',
          },
          {
            id: 'OPT-B',
            label: 'Network is physically down and all cables have been severed.',
            isCorrectAnswer: false,
            explanation: 'Incorrect.',
          },
          {
            id: 'OPT-C',
            label: 'The DNS name expired.',
            isCorrectAnswer: false,
            explanation: 'ICMP is layer 3/4 network control; it does not represent DNS registry status.',
          },
        ],
        verdictExplanation: 'Understanding ICMP codes avoids mistaking a closed service for a completely dead server.',
      },
      {
        id: 'STEP-ICMP-2',
        stepNumber: 2,
        question: 'Which tool sends packets with gradually incrementing TTL values to map network routers?',
        context: 'You want to locate which intermediate router generated the ICMP error.',
        observedEvidence: 'Router IP in ICMP source header reveals intermediate hop.',
        options: [
          {
            id: 'OPT-A',
            label: 'tracert (Traceroute) on Windows',
            isCorrectAnswer: true,
            explanation: 'Correct! Tracert systematically sends packets with TTL=1, TTL=2, etc., provoking ICMP Type 11 Time Exceeded messages to discover each router.',
          },
          {
            id: 'OPT-B',
            label: 'ipconfig /all',
            isCorrectAnswer: false,
            explanation: 'Shows local network adapter settings only.',
          },
        ],
        recommendedCommand: 'tracert -d 8.8.8.8',
        commandExplanation: 'Using the -d switch prevents slow reverse DNS lookups for each hop IP.',
      },
    ],
  },
];
