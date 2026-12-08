"""
MyDCCN — Network Traffic Monitoring and Analysis System
Evidence-Based Network Packet Analyzer & Troubleshooting Engine
Companion Python / Streamlit implementation for Windows 10 Local Execution
"""

import streamlit as st
import pandas as pd
import plotly.express as px
from scapy.all import rdpcap, TCP, UDP, ICMP, IP, DNS, DNSQR, DNSRR, ARP
import io
import time

st.set_page_config(
    page_title="MyDCCN — Network Traffic Monitoring and Analysis System",
    page_icon="📡",
    layout="wide",
)

st.title("MyDCCN — Network Traffic Monitoring and Analysis System")
st.caption("Evidence-Based Network Packet Analyzer & Troubleshooting Engine | B.Tech CST (DevOps)")

# Sidebar Upload
st.sidebar.header("📁 Capture File Input")
uploaded_file = st.sidebar.file_uploader("Upload PCAP File", type=["pcap", "cap", "pcapng"])

def analyze_pcap(packets):
    records = []
    syn_packets = []
    syn_ack_packets = []
    dns_queries = {}
    dns_findings = []
    icmp_findings = []
    
    for idx, pkt in enumerate(packets, start=1):
        rel_time = float(pkt.time - packets[0].time) if len(packets) > 0 else 0.0
        proto = "OTHER"
        src = "Unknown"
        dst = "Unknown"
        s_port = None
        d_port = None
        info = f"Length {len(pkt)} bytes"
        
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            proto = "IPv4"
            
            if TCP in pkt:
                proto = "TCP"
                s_port = pkt[TCP].sport
                d_port = pkt[TCP].dport
                flags = pkt[TCP].flags
                flag_str = str(flags)
                info = f"{s_port} → {d_port} [{flag_str}] Seq={pkt[TCP].seq} Ack={pkt[TCP].ack}"
                
                if flags == 'S':  # SYN
                    syn_packets.append((idx, src, dst, s_port, d_port, pkt[TCP].seq))
                elif flags == 'SA':  # SYN-ACK
                    syn_ack_packets.append((idx, src, dst, s_port, d_port, pkt[TCP].ack))
                    
            elif UDP in pkt:
                proto = "UDP"
                s_port = pkt[UDP].sport
                d_port = pkt[UDP].dport
                info = f"{s_port} → {d_port} Len={pkt[UDP].len}"
                
                if DNS in pkt:
                    proto = "DNS"
                    dns_id = pkt[DNS].id
                    if pkt[DNS].qr == 0:  # Query
                        qname = pkt[DNSQR].qname.decode('utf-8', errors='ignore') if DNSQR in pkt else 'Unknown'
                        dns_queries[dns_id] = (idx, qname, src, dst)
                        info = f"Standard query 0x{dns_id:04x} A {qname}"
                    else:  # Response
                        rcode = pkt[DNS].rcode
                        rcode_name = "NoError" if rcode == 0 else f"Error ({rcode})"
                        info = f"Standard query response 0x{dns_id:04x} {rcode_name}"
                        if dns_id in dns_queries:
                            q_idx, q_name, _, _ = dns_queries[dns_id]
                            dns_findings.append({
                                "id": f"FIND-DNS-{idx}",
                                "title": f"DNS Resolution: {q_name}",
                                "packets": f"#{q_idx}, #{idx}",
                                "status": "Success" if rcode == 0 else "Error",
                                "explanation": f"Query #{q_idx} resolved with response code {rcode}."
                            })
                            
            elif ICMP in pkt:
                proto = "ICMP"
                t = pkt[ICMP].type
                c = pkt[ICMP].code
                info = f"ICMP Type {t} Code {c}"
                if t == 3:
                    icmp_findings.append({
                        "id": f"FIND-ICMP-{idx}",
                        "title": f"ICMP Destination Unreachable (Code {c})",
                        "packets": f"#{idx}",
                        "status": "Critical",
                        "explanation": f"Gateway {src} notified {dst} that target is unreachable."
                    })
                    
        elif ARP in pkt:
            proto = "ARP"
            src = pkt[ARP].psrc
            dst = pkt[ARP].pdst
            info = f"Who has {dst}? Tell {src}" if pkt[ARP].op == 1 else f"{src} is at {pkt[ARP].hwsrc}"

        records.append({
            "Packet": idx,
            "Time (s)": round(rel_time, 4),
            "Source": src,
            "Destination": dst,
            "Protocol": proto,
            "Length": len(pkt),
            "Info": info
        })
        
    # Check unanswered SYNs
    tcp_findings = []
    for s_idx, s_src, s_dst, s_sport, s_dport, s_seq in syn_packets:
        matched = any(
            sa_dst == s_src and sa_src == s_dst and sa_dport == s_sport and sa_sport == s_dport and sa_ack == s_seq + 1
            for _, sa_src, sa_dst, sa_sport, sa_dport, sa_ack in syn_ack_packets
        )
        if matched:
            tcp_findings.append({
                "id": f"FIND-TCP-HS-{s_idx}",
                "title": f"Completed TCP Handshake ({s_src}:{s_sport} → {s_dst}:{s_dport})",
                "packets": f"#{s_idx} and matching SYN-ACK",
                "status": "Healthy",
                "explanation": "Standard 3-way handshake initiated and acknowledged."
            })
        else:
            tcp_findings.append({
                "id": f"FIND-TCP-NOSYNACK-{s_idx}",
                "title": f"Unanswered TCP SYN to {s_dst}:{s_dport}",
                "packets": f"#{s_idx}",
                "status": "Investigate",
                "explanation": "Client sent SYN without observed SYN-ACK. May indicate firewall drop or offline host."
            })
            
    df = pd.DataFrame(records)
    all_findings = tcp_findings + dns_findings + icmp_findings
    return df, all_findings

if uploaded_file is not None:
    bytes_data = uploaded_file.read()
    with io.BytesIO(bytes_data) as f:
        pkts = rdpcap(f)
    
    st.success(f"Loaded capture: **{uploaded_file.name}** ({len(pkts)} packets parsed)")
    df, findings = analyze_pcap(pkts)
    
    # Overview metrics
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Packets", len(df))
    col2.metric("Total Bytes", f"{df['Length'].sum():,} B")
    col3.metric("Protocols", df['Protocol'].nunique())
    col4.metric("Diagnostic Findings", len(findings))
    
    # Tabs
    tab1, tab2, tab3 = st.tabs(["📊 Traffic Analysis", "🔍 Packet Explorer", "🛡️ Evidence-Based Troubleshooting"])
    
    with tab1:
        st.subheader("Protocol Distribution")
        proto_counts = df['Protocol'].value_counts().reset_index()
        proto_counts.columns = ['Protocol', 'Count']
        fig = px.pie(proto_counts, names='Protocol', values='Count', hole=0.4, title="Captured Protocol Breakdown")
        st.plotly_chart(fig, use_container_width=True)
        
    with tab2:
        st.subheader("Packet Table")
        st.dataframe(df, use_container_width=True, height=400)
        csv = df.to_csv(index=False).encode('utf-8')
        st.download_button("Download Packets CSV", data=csv, file_name="mydccn_packets.csv", mime="text/csv")
        
    with tab3:
        st.subheader("Diagnostic Findings")
        for f in findings:
            with st.expander(f"{f['id']}: {f['title']} [{f['status']}]"):
                st.write(f"**Supporting Evidence:** {f['packets']}")
                st.write(f"**Explanation:** {f['explanation']}")
                st.info("Windows 10 Next Step: Run `Test-NetConnection` or `nslookup` in PowerShell.")
else:
    st.info("👈 Please upload a .pcap file in the sidebar to begin analysis, or run the web interface.")
