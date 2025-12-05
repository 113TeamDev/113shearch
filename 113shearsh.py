#!/usr/bin/env python3
"""
OSINT Reconnaissance Tool
Usage éthique uniquement - Respectez les lois et la vie privée
"""

import re
import json
import socket
import requests
import dns.resolver
import whois
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from termcolor import colored
from tqdm import tqdm
import time
import sys
import argparse
from typing import Dict, List, Optional
import hashlib


TIMEOUT = 5
MAX_WORKERS = 10
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"


PLATFORMS = {
    "Instagram": "https://www.instagram.com/{}",
    "Twitter": "https://twitter.com/{}",
    "GitHub": "https://github.com/{}",
    "Reddit": "https://www.reddit.com/user/{}",
    "TikTok": "https://www.tiktok.com/@{}",
    "YouTube": "https://www.youtube.com/@{}",
    "Twitch": "https://www.twitch.tv/{}",
    "Steam": "https://steamcommunity.com/id/{}",
    "Discord": "https://discord.com/users/{}",
    "LinkedIn": "https://www.linkedin.com/in/{}",
    "Pinterest": "https://www.pinterest.com/{}",
    "Telegram": "https://t.me/{}",
    "Snapchat": "https://www.snapchat.com/add/{}",
    "SoundCloud": "https://soundcloud.com/{}",
    "Spotify": "https://open.spotify.com/user/{}",
    "Medium": "https://medium.com/@{}",
    "Patreon": "https://www.patreon.com/{}",
    "DeviantArt": "https://{}.deviantart.com",
    "Behance": "https://www.behance.net/{}",
    "Dribbble": "https://dribbble.com/{}",
    "GitLab": "https://gitlab.com/{}",
    "Keybase": "https://keybase.io/{}",
    "HackerNews": "https://news.ycombinator.com/user?id={}",
    "ProductHunt": "https://www.producthunt.com/@{}"
}


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443]


SUBDOMAIN_WORDLIST = [
    "www", "mail", "ftp", "admin", "dev", "test", "staging", "api", "blog",
    "shop", "store", "cdn", "app", "mobile", "portal", "support", "help",
    "vpn", "secure", "webmail", "remote", "panel", "cpanel", "m", "old"
]

class OSINTTool:
    def __init__(self):
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "user_osint": {},
            "network_osint": {}
        }
        
    def print_banner(self):
        """Affiche le banner de l'outil"""
        banner = """
╔═══════════════════════════════════════════════════════════╗
║         🛡️  OSINT RECONNAISSANCE TOOL 🛡️                 ║
║                                                           ║
║  ⚠️  USAGE ÉTHIQUE UNIQUEMENT - RESPECTEZ LA VIE PRIVÉE  ║
╚═══════════════════════════════════════════════════════════╝
        """
        print(colored(banner, "cyan", attrs=["bold"]))
        
    def print_section(self, title: str):
        """Affiche un titre de section"""
        print("\n" + colored("═" * 60, "yellow"))
        print(colored(f"  {title}", "yellow", attrs=["bold"]))
        print(colored("═" * 60, "yellow"))
        
    def validate_email(self, email: str) -> bool:
        """Valide le format d'un email"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return re.match(pattern, email) is not None
        
    def check_platform(self, platform: str, url: str) -> Dict:
        """Vérifie si un username existe sur une plateforme"""
        try:
            headers = {"User-Agent": USER_AGENT}
            response = requests.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=True)
            
            if response.status_code == 200:
                return {"platform": platform, "url": url, "status": "FOUND", "code": 200}
            elif response.status_code == 404:
                return {"platform": platform, "url": url, "status": "NOT_FOUND", "code": 404}
            else:
                return {"platform": platform, "url": url, "status": "UNKNOWN", "code": response.status_code}
        except requests.exceptions.RequestException:
            return {"platform": platform, "url": url, "status": "ERROR", "code": 0}
            
    def user_osint(self, identifier: str):
        """Effectue l'OSINT sur un utilisateur"""
        self.print_section("👤 USER OSINT")
        
        is_email = "@" in identifier
        
        if is_email:
            print(colored(f"📧 Analyse de l'email: {identifier}", "cyan"))
            
            # Validation email
            if self.validate_email(identifier):
                print(colored("  ✓ Format email valide", "green"))
                self.results["user_osint"]["email_valid"] = True
            else:
                print(colored("  ✗ Format email invalide", "red"))
                self.results["user_osint"]["email_valid"] = False
                
            # Hash de l'email pour recherche de leaks
            email_hash = hashlib.sha1(identifier.encode()).hexdigest()
            self.results["user_osint"]["email"] = identifier
            self.results["user_osint"]["email_sha1"] = email_hash
            
            print(colored(f"  🔐 SHA1 Hash: {email_hash}", "yellow"))
            print(colored("  ℹ️  Vérifiez sur: https://haveibeenpwned.com/", "blue"))
            
            # Extraction du domaine
            domain = identifier.split("@")[1]
            self.results["user_osint"]["email_domain"] = domain
            print(colored(f"  🌐 Domaine: {domain}", "cyan"))
            
        else:
            print(colored(f"👤 Recherche du pseudo: {identifier}", "cyan"))
            self.results["user_osint"]["username"] = identifier
            
        
        print(colored("\n🔍 Recherche sur les plateformes...", "cyan"))
        
        accounts_found = []
        accounts_not_found = []
        accounts_error = []
        
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {
                executor.submit(self.check_platform, name, url.format(identifier)): name 
                for name, url in PLATFORMS.items()
            }
            
            with tqdm(total=len(futures), desc="Scanning", colour="green") as pbar:
                for future in as_completed(futures):
                    result = future.result()
                    pbar.update(1)
                    
                    if result["status"] == "FOUND":
                        accounts_found.append(result)
                    elif result["status"] == "NOT_FOUND":
                        accounts_not_found.append(result)
                    else:
                        accounts_error.append(result)
        
        
        print(colored(f"\n✅ Comptes trouvés: {len(accounts_found)}", "green", attrs=["bold"]))
        for acc in accounts_found:
            print(colored(f"  • {acc['platform']}: {acc['url']}", "green"))
            
        self.results["user_osint"]["accounts_found"] = accounts_found
        self.results["user_osint"]["accounts_checked"] = len(PLATFORMS)
        self.results["user_osint"]["found_count"] = len(accounts_found)
        
        
        if len(accounts_found) > 5:
            risk = "ÉLEVÉ - Présence numérique importante"
        elif len(accounts_found) > 2:
            risk = "MOYEN - Présence numérique modérée"
        else:
            risk = "FAIBLE - Présence numérique limitée"
            
        print(colored(f"\n⚠️  Niveau de risque: {risk}", "yellow"))
        self.results["user_osint"]["risk_level"] = risk
        
    def network_osint(self, target: str):
        """Effectue l'OSINT sur un réseau/domaine"""
        self.print_section("🌐 NETWORK OSINT")
        
        print(colored(f"🎯 Cible: {target}", "cyan"))
        
        # Déterminer si c'est une IP ou un domaine
        is_ip = self.is_valid_ip(target)
        
        if is_ip:
            print(colored("  📍 Type: Adresse IP", "yellow"))
            self.results["network_osint"]["target_type"] = "IP"
            ip = target
        else:
            print(colored("  🌐 Type: Nom de domaine", "yellow"))
            self.results["network_osint"]["target_type"] = "Domain"
            # Résolution DNS
            try:
                ip = socket.gethostbyname(target)
                print(colored(f"  📍 IP résolue: {ip}", "green"))
                self.results["network_osint"]["resolved_ip"] = ip
            except socket.gaierror:
                print(colored("  ✗ Impossible de résoudre le domaine", "red"))
                return
                
        self.results["network_osint"]["target"] = target
        
        # WHOIS
        print(colored("\n🔍 Récupération WHOIS...", "cyan"))
        try:
            w = whois.whois(target)
            whois_data = {
                "registrar": w.registrar if hasattr(w, 'registrar') else "N/A",
                "creation_date": str(w.creation_date) if hasattr(w, 'creation_date') else "N/A",
                "expiration_date": str(w.expiration_date) if hasattr(w, 'expiration_date') else "N/A",
                "name_servers": w.name_servers if hasattr(w, 'name_servers') else []
            }
            self.results["network_osint"]["whois"] = whois_data
            
            print(colored(f"  • Registrar: {whois_data['registrar']}", "yellow"))
            print(colored(f"  • Création: {whois_data['creation_date']}", "yellow"))
            print(colored(f"  • Expiration: {whois_data['expiration_date']}", "yellow"))
            
        except Exception as e:
            print(colored(f"  ✗ Erreur WHOIS: {str(e)}", "red"))
            
        
        print(colored("\n🔍 Scan des ports courants...", "cyan"))
        open_ports = self.scan_ports(ip)
        
        print(colored(f"\n✅ Ports ouverts: {len(open_ports)}", "green"))
        for port_info in open_ports:
            print(colored(f"  • Port {port_info['port']}: {port_info['service']}", "green"))
            
        self.results["network_osint"]["open_ports"] = open_ports
        
        
        if not is_ip:
            print(colored("\n🔍 Recherche de sous-domaines...", "cyan"))
            subdomains = self.find_subdomains(target)
            
            print(colored(f"\n✅ Sous-domaines trouvés: {len(subdomains)}", "green"))
            for sub in subdomains[:10]:  # Afficher les 10 premiers
                print(colored(f"  • {sub}", "green"))
                
            self.results["network_osint"]["subdomains"] = subdomains
            
       
        if not is_ip:
            print(colored("\n🔍 Détection des technologies...", "cyan"))
            technologies = self.detect_technologies(target)
            
            if technologies:
                print(colored("  Technologies détectées:", "yellow"))
                for tech, info in technologies.items():
                    print(colored(f"    • {tech}: {info}", "green"))
                    
            self.results["network_osint"]["technologies"] = technologies
            
    def is_valid_ip(self, ip: str) -> bool:
        """Vérifie si une chaîne est une IP valide"""
        try:
            socket.inet_aton(ip)
            return True
        except socket.error:
            return False
            
    def scan_ports(self, ip: str) -> List[Dict]:
        """Scanne les ports courants"""
        open_ports = []
        
        services = {
            21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
            80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8080: "HTTP-Alt", 8443: "HTTPS-Alt"
        }
        
        with tqdm(total=len(COMMON_PORTS), desc="Port scan", colour="blue") as pbar:
            for port in COMMON_PORTS:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                
                if result == 0:
                    open_ports.append({
                        "port": port,
                        "service": services.get(port, "Unknown")
                    })
                    
                sock.close()
                pbar.update(1)
                
        return open_ports
        
    def find_subdomains(self, domain: str) -> List[str]:
        """Recherche des sous-domaines"""
        found = []
        
        with tqdm(total=len(SUBDOMAIN_WORDLIST), desc="Subdomain enum", colour="magenta") as pbar:
            for sub in SUBDOMAIN_WORDLIST:
                subdomain = f"{sub}.{domain}"
                try:
                    socket.gethostbyname(subdomain)
                    found.append(subdomain)
                except socket.gaierror:
                    pass
                pbar.update(1)
                
        return found
        
    def detect_technologies(self, domain: str) -> Dict:
        """Détecte les technologies utilisées"""
        technologies = {}
        
        try:
            url = f"http://{domain}"
            headers = {"User-Agent": USER_AGENT}
            response = requests.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=True)
            
            # Serveur
            if "Server" in response.headers:
                technologies["Server"] = response.headers["Server"]
                
            # Framework web
            if "X-Powered-By" in response.headers:
                technologies["Framework"] = response.headers["X-Powered-By"]
                
            # CMS Detection (basique)
            content = response.text.lower()
            if "wp-content" in content or "wordpress" in content:
                technologies["CMS"] = "WordPress"
            elif "drupal" in content:
                technologies["CMS"] = "Drupal"
            elif "joomla" in content:
                technologies["CMS"] = "Joomla"
                
            
            if "cloudflare" in str(response.headers).lower():
                technologies["CDN"] = "Cloudflare"
            elif "fastly" in str(response.headers).lower():
                technologies["CDN"] = "Fastly"
                
        except Exception as e:
            technologies["error"] = str(e)
            
        return technologies
        
    def save_results(self, filename: str):
        """Sauvegarde les résultats en JSON"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)
        print(colored(f"\n💾 Résultats sauvegardés: {filename}", "green", attrs=["bold"]))
        
    def generate_report(self):
        """Génère un rapport lisible"""
        report_lines = [
            "\n" + "="*60,
            "📊 RAPPORT OSINT",
            "="*60,
            f"⏰ Date: {self.results['timestamp']}",
            ""
        ]
        
        
        if self.results["user_osint"]:
            report_lines.extend([
                "👤 USER OSINT",
                "-" * 60
            ])
            
            if "username" in self.results["user_osint"]:
                report_lines.append(f"Pseudo: {self.results['user_osint']['username']}")
                
            if "email" in self.results["user_osint"]:
                report_lines.append(f"Email: {self.results['user_osint']['email']}")
                
            if "found_count" in self.results["user_osint"]:
                report_lines.append(f"Comptes trouvés: {self.results['user_osint']['found_count']}/{self.results['user_osint']['accounts_checked']}")
                
            if "risk_level" in self.results["user_osint"]:
                report_lines.append(f"Niveau de risque: {self.results['user_osint']['risk_level']}")
                
            report_lines.append("")
            
        
        if self.results["network_osint"]:
            report_lines.extend([
                "🌐 NETWORK OSINT",
                "-" * 60
            ])
            
            if "target" in self.results["network_osint"]:
                report_lines.append(f"Cible: {self.results['network_osint']['target']}")
                
            if "open_ports" in self.results["network_osint"]:
                report_lines.append(f"Ports ouverts: {len(self.results['network_osint']['open_ports'])}")
                
            if "subdomains" in self.results["network_osint"]:
                report_lines.append(f"Sous-domaines: {len(self.results['network_osint']['subdomains'])}")
                
        report_lines.append("="*60)
        
        report = "\n".join(report_lines)
        print(colored(report, "cyan"))
        
        # Sauvegarde du rapport
        report_file = f"osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(report)
        print(colored(f"📄 Rapport texte: {report_file}", "green"))

def main():
    parser = argparse.ArgumentParser(
        description="🛡️ OSINT Reconnaissance Tool - Usage éthique uniquement",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("-u", "--user", help="Username ou email pour User OSINT")
    parser.add_argument("-n", "--network", help="Domaine ou IP pour Network OSINT")
    parser.add_argument("-o", "--output", help="Fichier JSON de sortie", default="osint_results.json")
    
    args = parser.parse_args()
    
    if not args.user and not args.network:
        parser.print_help()
        sys.exit(1)
        
    tool = OSINTTool()
    tool.print_banner()
    
    print(colored("⚠️  AVERTISSEMENT:", "red", attrs=["bold"]))
    print(colored("Cet outil est destiné à un usage éthique et légal uniquement.", "yellow"))
    print(colored("Respectez la vie privée et les lois en vigueur.\n", "yellow"))
    
    try:
        if args.user:
            tool.user_osint(args.user)
            
        if args.network:
            tool.network_osint(args.network)
            
        # Sauvegarde et rapport
        tool.save_results(args.output)
        tool.generate_report()
        
        print(colored("\n✅ Analyse terminée avec succès!", "green", attrs=["bold"]))
        
    except KeyboardInterrupt:
        print(colored("\n\n⚠️  Analyse interrompue par l'utilisateur", "yellow"))
        sys.exit(0)
    except Exception as e:
        print(colored(f"\n❌ Erreur: {str(e)}", "red"))
        sys.exit(1)

if __name__ == "__main__":
    main()