# 🛡️ Wazuh Active Response — Real-Time Malware Detection & Notification System

Final thesis project — *"Development of an Active Response and Real-Time Notification System for Malware Detection at PT. Wijaya Karya Beton, Tbk."*

Built on the [Wazuh](https://wazuh.com/) open-source SIEM/XDR platform, this project extends default detection capabilities with **automated active response actions** and **real-time alerting via Telegram**, triggered whenever malware indicators are detected on monitored endpoints (Linux & Windows).

## 📌 Background

Developed during an IT & Network Support internship at PT. Wijaya Karya Beton, Tbk., this system addresses a gap identified while maintaining company network infrastructure and websites: the need for **faster detection-to-response time** when malware or suspicious activity is flagged, instead of relying solely on manual log review.

## ⚙️ How It Works

1. **Detection** — Wazuh agents monitor endpoints and match activity against custom detection rules (`local_rules.xml`).
2. **Active Response** — When a rule is triggered, an active response script automatically executes a containment action on the affected host:
   - `active response linux.sh` — response script for Linux endpoints
   - `active response windows.py` — response script for Windows endpoints
3. **Threat Intelligence Enrichment** — Suspicious files/hashes are cross-checked against [VirusTotal](https://www.virustotal.com/) via API integration (`integration -VirusTotal.txt`) to confirm malicious indicators before escalation.
4. **Real-Time Notification** — Once confirmed, an alert is instantly pushed to a Telegram channel/group using a custom integration (`custom-telegram.py`, `custom-telegram.sh`, `integration-telegram.txt`), so the security/IT team can respond immediately without needing to be inside the Wazuh dashboard.

## 📂 Repository Structure

| File | Description |
|---|---|
| `local_rules.xml` | Custom Wazuh detection rules for identifying malware-related activity |
| `active response linux.sh` | Active response script executed on Linux endpoints when a rule triggers |
| `active response windows.py` | Active response script executed on Windows endpoints when a rule triggers |
| `integration -VirusTotal.txt` | Configuration for VirusTotal API integration (threat intelligence lookup) |
| `custom-telegram.py` | Python script for sending real-time alerts to Telegram |
| `custom-telegram.sh` | Shell wrapper for the Telegram notification integration |
| `integration-telegram.txt` | Wazuh integration configuration for routing alerts to Telegram |
| `trigger-activeresponse.txt` | Notes/configuration for how alerts trigger the active response pipeline |

## 🎯 Key Contributions

- Designed custom detection rules tailored to malware behavior patterns relevant to the organization's environment.
- Automated the detection → verification → containment pipeline, reducing reliance on manual monitoring.
- Integrated third-party threat intelligence (VirusTotal) to reduce false positives before an active response is triggered.
- Built a real-time notification channel (Telegram) to shorten the time between detection and human awareness.

## 🛠️ Tech Stack

`Wazuh` `Python` `Bash` `XML` `VirusTotal API` `Telegram Bot API` `Linux` `Windows`

## 📖 Related

This system was developed as part of an undergraduate thesis in Telecommunication Systems at Universitas Pendidikan Indonesia, in direct correlation with hands-on IT & Network Support experience at PT. Wijaya Karya Beton, Tbk.
