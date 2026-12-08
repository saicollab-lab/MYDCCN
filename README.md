# MyDCCN — Network Traffic Monitoring and Analysis System
## Evidence-Based Network Packet Analyzer & Troubleshooting Engine

**Course:** Data Communication and Computer Networks (DCCN)  
**Academic Target:** Second-Year B.Tech Computer Science and Technology (Specializing in DevOps)  
**Submitted Project Title:** `MyDCCN — Network Traffic Monitoring and Analysis System`

---

## 1. Project Overview & Philosophy

Network analysis tools such as Wireshark provide extensive packet dissection, display filters, and statistics. However, raw packet tables often overwhelm students with hundreds of thousands of hexadecimal fields without explaining *what the evidence implies*, *what cannot be concluded*, or *what to test next*.

**MyDCCN** bridges this gap by shifting the paradigm from passive packet inspection to **Evidence-Based Network Troubleshooting and Guided Investigation**:
1. **Observable Facts vs. Hypotheses:** Strictly distinguishes empirical facts directly grounded in packet bytes from speculative interpretations.
2. **Explicit Limitations:** Highlights what cannot be concluded from a capture window alone (e.g., an unobserved SYN-ACK does *not* prove a server is dead; firewall filtering or asymmetric routing are valid hypotheses).
3. **Traceable Evidence:** Every finding links directly to exact packet numbers (`#1`, `#2`, etc.) with sequence numbers, flags, and hex payloads.
4. **Interactive Guided Mode:** Walks students through pedagogical diagnostic workflows with native Windows 10 verification commands (`Test-NetConnection`, `nslookup`, `tracert`).
5. **Controlled Test Lab:** Validates the diagnostic engine against 7 reproducible PCAP test scenarios with pass/fail assertions.

---

## 2. Core Features Implemented

* **Core Feature 1 — Advanced PCAP/PCAPNG Dissector:**
  * Binary parsing of standard libpcap format (`0xa1b2c3d4`, `0xa1b23c4d`) and PCAPNG blocks.
  * Multi-layer dissection: Ethernet II, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS.
  * Real-time packet explorer with search, protocol filters, TCP flag filters, and byte-level Hex/ASCII viewer.
* **Core Feature 2 — Evidence-Based Troubleshooting Engine:**
  * TCP connection analysis: 3-way handshakes, unacknowledged SYNs, repeated retransmissions, TCP RST aborts.
  * DNS analysis: Query-response correlation by 16-bit TxID & QNAME, response code evaluation (NoError, NXDOMAIN, SERVFAIL), timeout detection.
  * ICMP analysis: Destination Unreachable (Code 1 Host Unreachable, Code 3 Port Unreachable, Code 13 Filtered), Time-to-Live Exceeded (TTL=0 in transit).
  * Traffic concentration analysis with configurable thresholds.
  * Capture quality checks: Snaplen truncation (`incl_len < orig_len`), zero-length files.
* **Core Feature 3 — Chronological Investigation Timeline:**
  * Filterable event timeline of network conversations and anomaly triggers.
* **Core Feature 4 — Guided Investigation Mode:**
  * Pedagogical step-by-step troubleshooting wizards for TCP, DNS, and ICMP paths.
* **Core Feature 5 — Network Investigation Scorecard:**
  * Evidence quality ratings and transparent categorical statuses (avoiding arbitrary, misleading "health percentages").
* **Core Feature 6 — Explainable Alerts:**
  * Clear thresholds, observed values, supporting packets, and benign explanations.
* **Core Feature 7 — Professional Investigation Reports:**
  * PDF-ready printable audit reports with academic examiner signature blocks and CSV export for packets and findings.
* **Core Feature 8 — Controlled Test Lab:**
  * 7 reproducible test scenarios with live execution and instant pass/fail validation.
* **Core Feature 9 — Academic Viva & Methodology Guide:**
  * Complete project defense documentation, Wireshark architectural comparison, instructor demonstration script, and 12 expected viva Q&As.

---

## 3. Technology Stack

* **Web Application (Primary Interactive Interface):**
  * React 19, TypeScript, Vite, Tailwind CSS, Lucide Icons.
  * 100% Client-Side Local Binary PCAP Parser & Dissection Engine (Zero latency, total privacy, zero external cloud dependencies).
* **Python Companion Implementation (Windows 10 Local Execution):**
  * Python 3.10+, Streamlit, Scapy, Pandas, Plotly.
  * Located in `/python_app/mydccn_streamlit.py`.

---

## 4. Windows 10 Installation & Launch Instructions

### Option A: Running the Web Interface (Recommended)
The web application runs locally on any modern browser:
```bash
# 1. Install dependencies
npm install

# 2. Run automated unit tests
npx --yes tsx --test src/engine/pcapParser.test.ts src/engine/diagnosticEngine.test.ts

# 3. Start development server
npm run dev
```
Open `http://localhost:3000` in Google Chrome or Microsoft Edge on Windows 10.

### Option B: Running the Python / Streamlit Companion on Windows 10
If you prefer running the Python script locally:
1. Open PowerShell or Command Prompt on Windows 10.
2. Install Python 3.10+ and Npcap (required by Scapy for Windows packet handling):
   * Download Npcap from: `https://npcap.com/` (check &quot;WinPcap API-compatible mode&quot;).
3. Navigate to the project directory:
   ```powershell
   cd python_app
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   streamlit run mydccn_streamlit.py
   ```
4. Streamlit will launch automatically at `http://localhost:8501`.

---

## 5. Controlled Test Scenarios & Expected Results

The test suite validates the following 7 deterministic scenarios:
1. **Scenario 1: Normal TCP Handshake** &rarr; Identifies completed 3-way handshake (`#1` SYN, `#2` SYN-ACK, `#3` ACK), 0 false drop warnings.
2. **Scenario 2: TCP SYN Without Response** &rarr; Flags unacknowledged SYN and retransmissions, notes firewall/drop limitations without asserting host is dead.
3. **Scenario 3: DNS Query & Matching Response** &rarr; Correlates query & response by TxID (0x3f1a), extracts FQDN `example.com` and IP `93.184.216.34`.
4. **Scenario 4: DNS Query Without Observed Response** &rarr; Reports missing DNS response, explains UDP drop and firewall filtering causes.
5. **Scenario 5: ICMP Destination Unreachable** &rarr; Decodes ICMP Type 3 Code 3 (Port Unreachable), explains host reachability vs closed port.
6. **Scenario 6: High-Volume Endpoint Concentration** &rarr; Detects 80% traffic concentration against 45% threshold, notes benign streaming/backup causes.
7. **Scenario 7: Invalid or Empty Capture Handling** &rarr; Gracefully rejects short/empty buffer without throwing unhandled exceptions.

To run automated unit tests:
```bash
npx --yes tsx --test src/engine/pcapParser.test.ts src/engine/diagnosticEngine.test.ts
```

---

## 6. Known Limitations

* **Capture Window Boundaries:** Packet captures represent finite observation windows. Packets occurring before capture initiation or after termination cannot be established.
* **Encrypted Payloads:** HTTPS (TLS) and SSH application data are encrypted by design. MyDCCN does not attempt unauthorized decryption; it inspects TCP framing, handshake latency, and TLS SNI headers where present.
* **Absence vs. State:** The absence of a response packet does not prove a remote host is offline; intermediate firewall drops, asymmetric routing, and interface drops look identical from a local packet trace.
