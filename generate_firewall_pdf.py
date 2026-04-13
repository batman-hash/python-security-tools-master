#!/usr/bin/env python3
"""Generate a PDF cheat-sheet for firewall_listener.py and pf_firewall.py commands."""

from fpdf import FPDF
from datetime import datetime


class CommandPDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 16)
        self.cell(0, 10, "Firewall Tools - Command Reference", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(120, 120, 120)
        self.cell(0, 5, f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}", align="C", new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(140, 140, 140)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}}", align="C")

    def section_title(self, title):
        self.set_font("Helvetica", "B", 13)
        self.set_fill_color(40, 60, 90)
        self.set_text_color(255, 255, 255)
        self.cell(0, 9, f"  {title}", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)
        self.ln(3)

    def sub_title(self, title):
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(40, 60, 90)
        self.cell(0, 7, title, new_x="LMARGIN", new_y="NEXT")
        self.set_text_color(0, 0, 0)
        self.ln(1)

    def cmd_row(self, command, description):
        self.set_font("Courier", "", 9)
        self.set_fill_color(240, 240, 245)
        # Command cell
        cmd_w = 120
        desc_w = self.w - self.l_margin - self.r_margin - cmd_w
        y_before = self.get_y()
        self.multi_cell(cmd_w, 5, command, fill=True)
        y_after_cmd = self.get_y()
        # Description beside it
        self.set_xy(self.l_margin + cmd_w, y_before)
        self.set_font("Helvetica", "", 9)
        self.multi_cell(desc_w, 5, description)
        y_after_desc = self.get_y()
        self.set_y(max(y_after_cmd, y_after_desc))
        self.ln(2)

    def note(self, text):
        self.set_font("Helvetica", "I", 9)
        self.set_text_color(80, 80, 80)
        self.multi_cell(0, 5, text)
        self.set_text_color(0, 0, 0)
        self.ln(2)


def build_pdf(output_path: str):
    pdf = CommandPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # =====================================================================
    # firewall_listener.py (iptables)
    # =====================================================================
    pdf.section_title("firewall_listener.py  (iptables - Linux)")
    pdf.note("Detects listening ports/services and manages iptables rules.\nAccept incoming from your IP, allow all outgoing, drop the rest.\nRequires root / sudo.")

    pdf.sub_title("Detect Listeners")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py detect",
        "List all listening ports and services (uses ss -tulnp).",
    )

    pdf.sub_title("Show Current Rules")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py status",
        "Display current iptables INPUT, OUTPUT, and custom chain rules.",
    )

    pdf.sub_title("Apply Firewall (all incoming from my IP)")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py apply --my-ip 192.168.1.10",
        "Accept ALL incoming from your IP, allow all outgoing, drop rest.",
    )

    pdf.sub_title("Apply Firewall (specific ports only)")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py apply \\\n  --my-ip 192.168.1.10 --ports 22,80,443",
        "Accept incoming from your IP on ports 22, 80, 443 only.",
    )
    pdf.cmd_row(
        "sudo python3 firewall_listener.py apply \\\n  --my-ip 192.168.1.10 --ports 22 --proto tcp",
        "Accept TCP only on port 22 from your IP.",
    )

    pdf.sub_title("Protect (auto-detect + apply)")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py protect --my-ip 192.168.1.10",
        "Auto-detect all listeners, then apply rules allowing only your IP on those ports.",
    )

    pdf.sub_title("Flush / Remove Rules")
    pdf.cmd_row(
        "sudo python3 firewall_listener.py flush",
        "Remove all rules created by this tool (custom chain FIREWALL_LISTENER).",
    )

    # =====================================================================
    # pf_firewall.py (PF - BSD/macOS)
    # =====================================================================
    pdf.add_page()
    pdf.section_title("pf_firewall.py  (PF Packet Filter - BSD / macOS)")
    pdf.note("Full PF (pfctl) command manager. Uses anchors for safe dynamic rules.\nRequires root / sudo.")

    pdf.sub_title("Status & Control")
    pdf.cmd_row("sudo python3 pf_firewall.py status", "Show PF enabled/disabled status.")
    pdf.cmd_row("sudo python3 pf_firewall.py enable", "Enable PF firewall.")
    pdf.cmd_row("sudo python3 pf_firewall.py disable", "Disable PF firewall.")

    pdf.sub_title("Show Information")
    pdf.cmd_row("sudo python3 pf_firewall.py show-rules", "Show active filter rules.")
    pdf.cmd_row("sudo python3 pf_firewall.py show-nat", "Show active NAT/RDR rules.")
    pdf.cmd_row("sudo python3 pf_firewall.py show-states", "Show connection state table.")
    pdf.cmd_row("sudo python3 pf_firewall.py show-info", "Show PF stats, memory, timeouts.")
    pdf.cmd_row("sudo python3 pf_firewall.py show-tables", "Show all PF tables.")

    pdf.sub_title("Flush Rules")
    pdf.cmd_row("sudo python3 pf_firewall.py flush-rules", "Flush all filter rules.")
    pdf.cmd_row("sudo python3 pf_firewall.py flush-states", "Flush the state table.")
    pdf.cmd_row("sudo python3 pf_firewall.py flush-all", "Flush everything: rules, NAT, states.")

    pdf.add_page()
    pdf.sub_title("Load / Test Config Files")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py load --file /etc/pf.conf",
        "Load and activate rules from a pf.conf file.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py test --file /etc/pf.conf",
        "Dry-run syntax check of a pf.conf (no changes applied).",
    )

    pdf.sub_title("Quick Rules (anchor-based)")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py allow \\\n  --my-ip 192.168.1.10",
        "Allow all incoming from your IP, block everything else, allow all outgoing.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py allow \\\n  --my-ip 192.168.1.10 --ports 22,80,443",
        "Allow incoming from your IP on specific ports only.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py block --ip 10.0.0.5",
        "Block all traffic from a specific IP.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py block --ip 10.0.0.5 --log",
        "Block and log traffic from an IP.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py block-port --port 8080",
        "Block incoming on port 8080 (TCP+UDP).",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py block-port \\\n  --port 8080 --proto tcp --log",
        "Block TCP only on port 8080 with logging.",
    )

    pdf.sub_title("NAT / Port Forwarding")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py nat \\\n  --ext-if en0 --int-net 192.168.1.0/24",
        "NAT internal network through external interface.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py rdr --ext-if en0 \\\n  --ext-port 8080 --int-ip 192.168.1.100 \\\n  --int-port 80",
        "Redirect external port 8080 to internal host port 80.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py rdr --ext-if en0 \\\n  --ext-port 53 --int-ip 192.168.1.2 \\\n  --int-port 53 --proto udp",
        "Redirect UDP port 53 (DNS) to internal server.",
    )

    pdf.add_page()
    pdf.sub_title("Table Management (dynamic blocklists)")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py table-add \\\n  --table blocklist --ip 10.0.0.5",
        "Add an IP to a PF table.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py table-del \\\n  --table blocklist --ip 10.0.0.5",
        "Remove an IP from a PF table.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py table-show \\\n  --table blocklist",
        "Show all IPs in a table.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py table-flush \\\n  --table blocklist",
        "Flush all entries from a table.",
    )

    pdf.sub_title("Generate Complete pf.conf")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py generate \\\n  --my-ip 192.168.1.10 --ext-if en0 \\\n  --out /etc/pf.conf",
        "Generate a full pf.conf with anti-spoof, scrub, tables, default deny.",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py generate \\\n  --my-ip 192.168.1.10 --ext-if en0 \\\n  --int-net 192.168.1.0/24 \\\n  --ports 22,80,443 --out /etc/pf.conf",
        "Generate pf.conf with NAT + specific allowed ports.",
    )

    pdf.sub_title("Log Monitoring")
    pdf.cmd_row(
        "sudo python3 pf_firewall.py log",
        "Monitor PF logs on pflog0 in real-time (Ctrl+C to stop).",
    )
    pdf.cmd_row(
        "sudo python3 pf_firewall.py log --interface pflog1",
        "Monitor a specific PF log interface.",
    )

    # =====================================================================
    # Quick reference table
    # =====================================================================
    pdf.add_page()
    pdf.section_title("Quick Reference")

    pdf.set_font("Helvetica", "B", 10)
    col_w = (pdf.w - pdf.l_margin - pdf.r_margin) / 3
    pdf.set_fill_color(40, 60, 90)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(col_w, 7, "  Task", fill=True)
    pdf.cell(col_w, 7, "  iptables (Linux)", fill=True)
    pdf.cell(col_w, 7, "  PF (BSD/macOS)", fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0, 0, 0)

    rows = [
        ("Detect listeners", "detect", "-"),
        ("Show status", "status", "status"),
        ("Enable firewall", "-", "enable"),
        ("Disable firewall", "-", "disable"),
        ("Show rules", "status", "show-rules"),
        ("Allow my IP (all)", "apply --my-ip IP", "allow --my-ip IP"),
        ("Allow my IP (ports)", "apply --my-ip IP\n  --ports 22,80", "allow --my-ip IP\n  --ports 22,80"),
        ("Auto-protect", "protect --my-ip IP", "-"),
        ("Block an IP", "-", "block --ip IP"),
        ("Block a port", "-", "block-port --port N"),
        ("NAT", "-", "nat --ext-if IF\n  --int-net NET"),
        ("Port forward", "-", "rdr --ext-if IF ..."),
        ("Table add IP", "-", "table-add --table T\n  --ip IP"),
        ("Generate config", "-", "generate --my-ip IP\n  --ext-if IF --out F"),
        ("Flush / cleanup", "flush", "flush-all"),
        ("Monitor logs", "-", "log"),
    ]

    pdf.set_font("Helvetica", "", 8.5)
    fill = False
    for task, ipt, pf in rows:
        pdf.set_fill_color(245, 245, 250) if fill else pdf.set_fill_color(255, 255, 255)
        h = 6
        if "\n" in ipt or "\n" in pf:
            h = 10
        pdf.cell(col_w, h, f"  {task}", fill=True)
        pdf.set_font("Courier", "", 7.5)
        pdf.cell(col_w, h, f"  {ipt.replace(chr(10), ' ')}", fill=True)
        pdf.cell(col_w, h, f"  {pf.replace(chr(10), ' ')}", fill=True, new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 8.5)
        fill = not fill

    pdf.output(output_path)
    print(f"PDF saved: {output_path}")


if __name__ == "__main__":
    build_pdf("/home/kali/Downloads/Python-Security-Tools-master/firewall_commands.pdf")
