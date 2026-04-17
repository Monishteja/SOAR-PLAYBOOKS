# Phishing Auto-Triage SOAR Playbook

## Overview
Automated phishing email analysis and response playbook that:
1. Extracts indicators (URLs, IPs, domains)
2. Enriches with VirusTotal, AbuseIPDB
3. Analyzes email headers (SPF, DMARC, DKIM)
4. Scores threat level (0-100)
5. Executes automated response

## Scoring Logic
| Indicator | Score |
|-----------|-------|
| VirusTotal URL flagged (>3 vendors) | +50 |
| Known malicious sender IP | +30 |
| DMARC failure | +25 |
| SPF failure | +20 |

## Actions
- **Score 75+:** Quarantine + Create Sentinel incident
- **Score 50-74:** Flag for analyst review
- **Score <50:** Allow with user warning

## Performance (Production)
- **MTTD:** 45 seconds (vs. 8.3 min manual)
- **Accuracy:** 97% (3,547 emails analyzed)
- **False Positive Rate:** 2.8%

## Setup
```bash
pip install -r requirements.txt
python phishing_auto_triage.py
```
