import re
import requests
import sqlite3
import datetime
import argparse
from collections import defaultdict

# ==========================================
# 1. GELİŞMİŞ TEHDİT ALGILAMA MOTORU (CLASS)
# ==========================================
class SecurityAnalyzer:
    def __init__(self):
        # Statik Zafiyet İmzaları (Web, Sistem ve Araç İmzaları)
        self.signatures = {
            "SQL Enjeksiyonu (SQLi)": [r"(?i)\bUNION\b", r"(?i)\bSELECT.*FROM\b", r"(?i)OR\s+1=1", r"--"],
            "Siteler Arası Betik (XSS)": [r"(?i)<script>", r"(?i)alert\(", r"(?i)onerror="],
            "Dizin Atlama (LFI)": [r"\.\./\.\./", r"\.\.\\\.\.\\", r"(?i)/etc/passwd", r"(?i)boot\.ini"],
            "Zararlı Tarayıcı/Bot": [r"(?i)sqlmap", r"(?i)nikto", r"(?i)nmap", r"(?i)masscan", r"(?i)python-requests", r"(?i)Fuzz Faster U Fool"],
            "Yetki Yükseltme (Sudo/Su)": [r"(?i)sudo:.*authentication failure", r"(?i)FAILED su for"],
            "WordPress Zararlı Web Shell / Arka Kapı": [r"(?i)wp-content/.*\.php", r"(?i)r57\.php", r"(?i)c99\.php", r"(?i)shell\.php", r"(?i)backdoor\.php", r"(?i)backpanel"],
            "WordPress Tema/Eklenti Manipülasyonu": [r"(?i)wp-admin/theme-editor\.php", r"(?i)wp-admin/plugin-editor\.php", r"(?i)wp-admin/plugin-install\.php", r"(?i)wp-admin/update\.php"],
            "WordPress Kritik Dosya Erişimi": [r"(?i)wp-config\.php", r"(?i)\.htaccess"],
            "WordPress XML-RPC İstismarı / Taraması": [r"(?i)xmlrpc\.php"]
        }
        
        # Davranışsal Takipçiler ve Eşik Değerleri
        self.ip_404_tracker = defaultdict(int)
        self.ip_auth_fail_tracker = defaultdict(int)
        self.ip_wp_login_tracker = defaultdict(int)
        self.THRESHOLD_404 = 10
        self.THRESHOLD_AUTH_FAIL = 5
        self.THRESHOLD_WP_LOGIN = 5

        self.ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

    def analyze_line(self, log_line):
        """Log satırını analiz eder, IP ve tespit edilen alarmları döndürür."""
        alarms = []
        ip_match = self.ip_pattern.search(log_line)
        if not ip_match:
            return None, []
        
        ip_address = ip_match.group()

        # A) Statik İmza Analizi
        for attack_type, pattern_list in self.signatures.items():
            for pattern in pattern_list:
                if re.search(pattern, log_line):
                    alarms.append(f"Kritik İmza: {attack_type}")
                    break

        # B) Davranışsal Analiz
        if " 404 " in log_line or "HTTP/1.1\" 404" in log_line:
            self.ip_404_tracker[ip_address] += 1
            if self.ip_404_tracker[ip_address] == self.THRESHOLD_404:
                alarms.append("Davranışsal Alarm: Şüpheli Dizin Taraması (404 Seli)")

        if "Failed password" in log_line or "authentication failure" in log_line:
            self.ip_auth_fail_tracker[ip_address] += 1
            if self.ip_auth_fail_tracker[ip_address] == self.THRESHOLD_AUTH_FAIL:
                alarms.append("Davranışsal Alarm: Kaba Kuvvet (Brute-Force) Saldırısı")

        # WordPress Web Brute-force ve XML-RPC Kaba Kuvvet Takibi
        if "POST" in log_line and ("wp-login.php" in log_line or "xmlrpc.php" in log_line):
            self.ip_wp_login_tracker[ip_address] += 1
            if self.ip_wp_login_tracker[ip_address] == self.THRESHOLD_WP_LOGIN:
                alarms.append("Davranışsal Alarm: WordPress Web Kaba Kuvvet (Brute-Force) Girişimi")

        return ip_address, alarms


# ==========================================
# 2. TEHDİT İSTİHBARATI (API ENTEGRASYONU)
# ==========================================
def check_ip_reputation(ip_list, api_key):
    """IP adreslerinin itibarını AbuseIPDB üzerinden sorgular."""
    results = {}
    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {'Accept': 'application/json', 'Key': api_key}
    
    print("\n--- AbuseIPDB Tehdit İstihbaratı Sorguları Başlıyor ---")
    
    for ip in ip_list:
        if ip.startswith(('192.168.', '10.', '172.', '127.')):
            print(f"- {ip} (Yerel IP adresi, dış API sorgusu atlandı)")
            results[ip] = {'risk_skoru': 0, 'ulke': 'Local'}
            continue

        querystring = {'ipAddress': ip, 'maxAgeInDays': '90'}
        try:
            response = requests.get(url, headers=headers, params=querystring)
            if response.status_code == 200:
                data = response.json()['data']
                results[ip] = {
                    'risk_skoru': data['abuseConfidenceScore'],
                    'ulke': data['countryCode']
                }
                print(f"+ [Tamamlandı] IP: {ip} | Risk Skoru: %{data['abuseConfidenceScore']} | Ülke: {data['countryCode']}")
            else:
                print(f"- [Hata] {ip} sorgulanamadı. HTTP: {response.status_code}")
                results[ip] = {'risk_skoru': 0, 'ulke': 'Bilinmiyor'}
        except Exception as e:
            print(f"! Ağ hatası oluştu ({ip}): {e}")
            results[ip] = {'risk_skoru': 0, 'ulke': 'Hata'}
            
    return results


# ==========================================
# 3. VERİTABANI ENTEGRASYONU (SQLITE)
# ==========================================
def save_to_database(detected_events, intel_results, db_name="threat_intel.db"):
    """Tüm analiz bulgularını ve API istihbaratını SQL veritabanına kaydeder."""
    conn = sqlite3.connect(db_name)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT,
            risk_score INTEGER,
            country TEXT,
            alarms TEXT,
            scan_date TEXT
        )
    ''')

    print("\n--- Veritabanına Kayıt İşlemi Başlıyor ---")
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    for event in detected_events:
        ip = event['ip']
        alarms_str = ", ".join(event['alarms']) if event['alarms'] else "Şüpheli Yerel Hareket"
        
        # API verisi varsa al, yoksa varsayılan değer ver
        intel = intel_results.get(ip, {'risk_skoru': 0, 'ulke': 'Bilinmiyor'})

        cursor.execute('''
            INSERT INTO threat_logs (ip_address, risk_score, country, alarms, scan_date)
            VALUES (?, ?, ?, ?, ?)
        ''', (ip, intel['risk_skoru'], intel['ulke'], alarms_str, current_time))
        
        print(f"[+] DB'ye Yazıldı: {ip} | Alarmlar: {alarms_str}")

    conn.commit()
    conn.close()
    print("[Tamamlandi] Tum veriler veritabanina basariyla aktarildi.")


# ==========================================
# ANA ÇALIŞTIRMA BLOĞU (MAIN)
# ==========================================
if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Gelişmiş Tehdit Analiz Motoru")
    parser.add_argument("--log", type=str, default="sample_auth.log", help="Analiz edilecek log dosyasının yolu")
    args = parser.parse_args()

    log_file = args.log
    API_KEY = 'ff44c96e0b22e8c3d6bfafd18d1d8b88b76325ebcbb0da47f588a37c5bf869ffe826f502264fccf2'  # Kendi AbuseIPDB API anahtarınızı girin

    analyzer = SecurityAnalyzer()
    detected_events = []
    unique_ips = set()

    print(f"--- Log Dosyası Derinlemesine Taranıyor: {log_file} ---")
    try:
        with open(log_file, 'r', encoding='utf-8') as file:
            for line in file:
                ip, alarms = analyzer.analyze_line(line)
                if ip:
                    unique_ips.add(ip)
                    if alarms:  # Sadece alarm tetikleyen durumları olay listesine ekle
                        detected_events.append({'ip': ip, 'alarms': alarms})
    except FileNotFoundError:
        print(f"Hata: '{log_file}' adında bir dosya bulunamadı.")
        exit()

    print(f"Tarama Tamamlandı. Bulunan IP Sayısı: {len(unique_ips)}, Üretilen Alarm Sayısı: {len(detected_events)}")

    # API Anahtarı kontrolü ve Çalıştırma
    if API_KEY == 'BURAYA_API_KEY_GELECEK':
        print("\n[!] Lütfen koddaki 'API_KEY' değişkenine geçerli API anahtarınızı yapıştırın.")
    else:
        # 1. IP'leri API üzerinden sorgula
        intel_results = check_ip_reputation(list(unique_ips), API_KEY)
        
        # 2. Bulguları SQL veritabanına kaydet
        if detected_events:
            save_to_database(detected_events, intel_results)
        else:
            print("Veritabanına aktarılacak herhangi bir güvenlik alarmı üretilmedi.")