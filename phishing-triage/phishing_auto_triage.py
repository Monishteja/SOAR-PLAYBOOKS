"""
Automated Phishing Email Triage Playbook
Integrates: Microsoft Sentinel, VirusTotal, AbuseIPDB, Defender for O365
Author: Monish Teja Kolli
"""

import requests
import json
import hashlib
from typing import Dict, List
import re

class PhishingTriagePlaybook:
    def __init__(self, sentinel_workspace_id: str, vt_api_key: str):
        self.workspace_id = sentinel_workspace_id
        self.vt_api_key = vt_api_key
        self.verdict = {
            'malicious_score': 0,
            'indicators': [],
            'action': None
        }
    
    def extract_indicators(self, email_body: str, headers: Dict) -> Dict:
        """Extract URLs, IPs, file hashes from email"""
        indicators = {
            'urls': re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', email_body),
            'ips': re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', email_body),
            'sender_ip': headers.get('X-Originating-IP', ''),
            'sender_domain': headers.get('From', '').split('@')[-1] if '@' in headers.get('From', '') else ''
        }
        return indicators
    
    def check_virustotal(self, url: str) -> Dict:
        """Query VirusTotal for URL reputation"""
        url_id = hashlib.sha256(url.encode()).hexdigest()
        vt_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        
        headers = {"x-apikey": self.vt_api_key}
        response = requests.get(vt_url, headers=headers)
        
        if response.status_code == 200:
            data = response.json()
            stats = data['data']['attributes']['last_analysis_stats']
            malicious_count = stats.get('malicious', 0)
            
            if malicious_count > 3:
                self.verdict['malicious_score'] += 50
                self.verdict['indicators'].append(f"URL {url} flagged by {malicious_count} vendors")
                
            return stats
        return {}
    
    def check_sender_reputation(self, sender_ip: str) -> Dict:
        """Check sender IP against threat intel feeds"""
        # Simplified - in production use AbuseIPDB, ThreatFox, etc.
        if sender_ip in ['127.0.0.1', '0.0.0.0']:  # Example blocklist
            self.verdict['malicious_score'] += 30
            self.verdict['indicators'].append(f"Sender IP {sender_ip} is known malicious")
        
        return {}
    
    def analyze_headers(self, headers: Dict) -> None:
        """Analyze email headers for spoofing indicators"""
        # SPF check
        if 'Received-SPF' in headers and 'fail' in headers['Received-SPF'].lower():
            self.verdict['malicious_score'] += 20
            self.verdict['indicators'].append("SPF check failed")
        
        # DMARC check
        if 'Authentication-Results' in headers and 'dmarc=fail' in headers['Authentication-Results'].lower():
            self.verdict['malicious_score'] += 25
            self.verdict['indicators'].append("DMARC validation failed")
    
    def determine_action(self) -> str:
        """Determine automated response based on score"""
        score = self.verdict['malicious_score']
        
        if score >= 75:
            action = "QUARANTINE_AND_ALERT"
        elif score >= 50:
            action = "FLAG_FOR_REVIEW"
        else:
            action = "ALLOW_WITH_WARNING"
        
        self.verdict['action'] = action
        return action
    
    def execute_response(self, email_id: str, action: str) -> None:
        """Execute automated response via Defender API"""
        if action == "QUARANTINE_AND_ALERT":
            # Call Defender for O365 API to quarantine
            print(f"[ACTION] Quarantining email {email_id}")
            # self.quarantine_email(email_id)
            # self.create_sentinel_incident(email_id)
        
        elif action == "FLAG_FOR_REVIEW":
            print(f"[ACTION] Flagging email {email_id} for analyst review")
            # self.add_to_review_queue(email_id)
    
    def run_playbook(self, email_data: Dict) -> Dict:
        """Main playbook execution"""
        print(f"[START] Analyzing email: {email_data['subject']}")
        
        # Step 1: Extract indicators
        indicators = self.extract_indicators(email_data['body'], email_data['headers'])
        
        # Step 2: Check URLs against VirusTotal
        for url in indicators['urls']:
            self.check_virustotal(url)
        
        # Step 3: Check sender reputation
        if indicators['sender_ip']:
            self.check_sender_reputation(indicators['sender_ip'])
        
        # Step 4: Analyze headers
        self.analyze_headers(email_data['headers'])
        
        # Step 5: Determine action
        action = self.determine_action()
        
        # Step 6: Execute response
        self.execute_response(email_data['id'], action)
        
        print(f"[COMPLETE] Score: {self.verdict['malicious_score']}, Action: {action}")
        return self.verdict


# Example usage
if __name__ == "__main__":
    playbook = PhishingTriagePlaybook(
        sentinel_workspace_id="your-workspace-id",
        vt_api_key="your-virustotal-api-key"
    )
    
    # Simulated email data
    email = {
        'id': 'email-12345',
        'subject': 'Urgent: Verify Your Account',
        'body': 'Click here: http://evil-phishing-site.com/login',
        'headers': {
            'From': 'attacker@fake-bank.com',
            'X-Originating-IP': '192.168.1.100',
            'Received-SPF': 'fail',
            'Authentication-Results': 'dmarc=fail'
        }
    }
    
    result = playbook.run_playbook(email)
    print(json.dumps(result, indent=2))
