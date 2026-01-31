#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
🦅 SECURITY77 EAGLE EYE - Forensic Image Analysis System
Versi: 3.0 | Platform: Digital Forensics & OSINT Investigation
Fitur: Full Terminal Output + HTML Reporting
"""

import sys
import os
import json
import hashlib
import struct
import math
import re
import time
import mimetypes
import platform
import base64
import zlib
import csv
import subprocess
from datetime import datetime, timedelta
from collections import OrderedDict, Counter, defaultdict
from html import escape
from pathlib import Path
from typing import Dict, List, Tuple, Any, Optional, Union

# Third-party libraries
try:
    import exifread
    import requests
    from PIL import Image, ImageFilter, ImageOps
    import imagehash
    import numpy as np
    from colorama import init, Fore, Back, Style
    import pandas as pd
    from tabulate import tabulate
    import plotly.graph_objects as go
    from fpdf import FPDF
    import markdown
    from bs4 import BeautifulSoup

except ImportError as e:
    print("✅ Packages installed. Please run the script again.")
    sys.exit(1)

# Initialize colorama
init(autoreset=True)

# ===================================================================
# KONFIGURASI SISTEM
# ===================================================================

class Security77Config:
    """Konfigurasi sistem Security77 Eagle Eye"""
    
    VERSION = "3.0.0"
    SYSTEM_NAME = "Security77 Eagle Eye Forensic Platform"
    
    # Warna untuk terminal output
    COLORS = {
        'HEADER': Fore.MAGENTA + Style.BRIGHT,
        'SUCCESS': Fore.GREEN + Style.BRIGHT,
        'WARNING': Fore.YELLOW + Style.BRIGHT,
        'ERROR': Fore.RED + Style.BRIGHT,
        'INFO': Fore.CYAN + Style.BRIGHT,
        'DETAIL': Fore.WHITE + Style.BRIGHT,
        'SECTION': Fore.BLUE + Style.BRIGHT,
        'VALUE': Fore.GREEN,
        'LABEL': Fore.YELLOW,
        'RISK_HIGH': Back.RED + Fore.WHITE + Style.BRIGHT,
        'RISK_MEDIUM': Back.YELLOW + Fore.BLACK + Style.BRIGHT,
        'RISK_LOW': Back.GREEN + Fore.WHITE + Style.BRIGHT,
        'RESET': Style.RESET_ALL
    }
    
    @classmethod
    def print_header(cls, text):
        """Print header dengan styling"""
        width = 100
        print("\n" + "═" * width)
        print(f"{cls.COLORS['HEADER']}{text.center(width)}{cls.COLORS['RESET']}")
        print("═" * width)
    
    @classmethod
    def print_section(cls, text):
        """Print section header"""
        print(f"\n{cls.COLORS['SECTION']}▶ {text}{cls.COLORS['RESET']}")
        print("-" * 80)
    
    @classmethod
    def print_info(cls, label, value, indent=0):
        """Print informasi dengan label dan value"""
        spaces = " " * indent
        print(f"{spaces}{cls.COLORS['LABEL']}{label}:{cls.COLORS['RESET']} {cls.COLORS['VALUE']}{value}{cls.COLORS['RESET']}")
    
    @classmethod
    def print_alert(cls, level, message):
        """Print alert message"""
        if level == "HIGH":
            color = cls.COLORS['RISK_HIGH']
        elif level == "MEDIUM":
            color = cls.COLORS['RISK_MEDIUM']
        elif level == "LOW":
            color = cls.COLORS['RISK_LOW']
        else:
            color = cls.COLORS['WARNING']
        
        print(f"{color}⚠ {message}{cls.COLORS['RESET']}")
    
    @classmethod
    def print_table(cls, headers, data, title=None):
        """Print tabel di terminal"""
        if title:
            print(f"\n{cls.COLORS['SECTION']}{title}{cls.COLORS['RESET']}")
        
        try:
            from tabulate import tabulate
            print(tabulate(data, headers=headers, tablefmt="grid"))
        except:
            # Fallback jika tabulate tidak tersedia
            col_widths = [max(len(str(item)) for item in col) for col in zip(*([headers] + data))]
            
            # Print header
            header_row = " | ".join(str(h).ljust(w) for h, w in zip(headers, col_widths))
            print("+" + "-" * (len(header_row) + 2) + "+")
            print(f"| {header_row} |")
            print("+" + "=" * (len(header_row) + 2) + "+")
            
            # Print data
            for row in data:
                data_row = " | ".join(str(d).ljust(w) for d, w in zip(row, col_widths))
                print(f"| {data_row} |")
                print("+" + "-" * (len(header_row) + 2) + "+")

# ===================================================================
# MODUL ANALISIS UTAMA
# ===================================================================

class ForensicAnalyzer:
    """Modul utama analisis forensik"""
    
    def __init__(self):
        self.results = {}
        self.metadata = {}
        self.file_info = {}
        
    def analyze_file(self, file_path):
        """Analisis file secara menyeluruh"""
        Security77Config.print_header(f"🦅 SECURITY77 EAGLE EYE - ANALISIS FORENSIK")
        
        start_time = time.time()
        
        # 1. Analisis informasi file
        self._analyze_file_info(file_path)
        
        # 2. Ekstraksi metadata
        self._extract_metadata(file_path)
        
        # 3. Analisis metadata
        self._analyze_metadata()
        
        # 4. Analisis gambar visual
        self._analyze_visual(file_path)
        
        # 5. Analisis forensic lanjutan
        self._advanced_forensic_analysis(file_path)
        
        # 6. Analisis OSINT
        self._osint_analysis()
        
        # 7. Ringkasan dan kesimpulan
        self._generate_summary()
        
        execution_time = time.time() - start_time
        
        Security77Config.print_header(f"✅ ANALISIS SELESAI - {execution_time:.2f} detik")
        
        return self.results
    
    def _analyze_file_info(self, file_path):
        """Analisis informasi dasar file"""
        Security77Config.print_section("📁 INFORMASI FILE")
        
        try:
            stat = os.stat(file_path)
            self.file_info = {
                'path': os.path.abspath(file_path),
                'name': os.path.basename(file_path),
                'size': stat.st_size,
                'created': datetime.fromtimestamp(stat.st_ctime),
                'modified': datetime.fromtimestamp(stat.st_mtime),
                'accessed': datetime.fromtimestamp(stat.st_atime),
                'permissions': oct(stat.st_mode)[-3:],
                'inode': stat.st_ino
            }
            
            # Hitung hash
            with open(file_path, 'rb') as f:
                content = f.read()
                self.file_info['md5'] = hashlib.md5(content).hexdigest()
                self.file_info['sha1'] = hashlib.sha1(content).hexdigest()
                self.file_info['sha256'] = hashlib.sha256(content).hexdigest()
            
            # Tampilkan di terminal
            Security77Config.print_info("Nama File", self.file_info['name'])
            Security77Config.print_info("Path Lengkap", self.file_info['path'])
            Security77Config.print_info("Ukuran File", f"{self.file_info['size']:,} bytes ({self._format_size(self.file_info['size'])})")
            Security77Config.print_info("Dibuat", self.file_info['created'].strftime('%Y-%m-%d %H:%M:%S'))
            Security77Config.print_info("Dimodifikasi", self.file_info['modified'].strftime('%Y-%m-%d %H:%M:%S'))
            Security77Config.print_info("Permissions", self.file_info['permissions'])
            Security77Config.print_info("MD5 Hash", self.file_info['md5'])
            Security77Config.print_info("SHA256 Hash", self.file_info['sha256'])
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Gagal menganalisis file: {str(e)}")
    
    def _extract_metadata(self, file_path):
        """Ekstrak metadata dari gambar"""
        Security77Config.print_section("📊 EKSTRAKSI METADATA")
        
        self.metadata = {}
        
        try:
            with open(file_path, 'rb') as f:
                tags = exifread.process_file(f, details=False)
                
                if not tags:
                    Security77Config.print_info("Status", "Tidak ada metadata ditemukan")
                    return
                
                Security77Config.print_info("Total Tag", f"{len(tags)} ditemukan")
                
                # Kelompokkan metadata
                metadata_groups = {
                    'Camera Info': [],
                    'Image Settings': [],
                    'GPS Data': [],
                    'Date/Time': [],
                    'Software Info': [],
                    'Other Metadata': []
                }
                
                for tag, value in tags.items():
                    tag_name = str(tag)
                    tag_value = str(value)
                    
                    self.metadata[tag_name] = tag_value
                    
                    # Kategorisasi
                    if any(x in tag_name for x in ['Make', 'Model', 'Serial', 'Lens']):
                        metadata_groups['Camera Info'].append((tag_name, tag_value))
                    elif any(x in tag_name for x in ['FNumber', 'Exposure', 'ISO', 'Focal', 'WhiteBalance']):
                        metadata_groups['Image Settings'].append((tag_name, tag_value))
                    elif 'GPS' in tag_name:
                        metadata_groups['GPS Data'].append((tag_name, tag_value))
                    elif any(x in tag_name for x in ['Date', 'Time', 'DateTime']):
                        metadata_groups['Date/Time'].append((tag_name, tag_value))
                    elif 'Software' in tag_name:
                        metadata_groups['Software Info'].append((tag_name, tag_value))
                    else:
                        metadata_groups['Other Metadata'].append((tag_name, tag_value))
                
                # Tampilkan metadata di terminal
                for group_name, items in metadata_groups.items():
                    if items:
                        print(f"\n{Fore.CYAN}【{group_name}】{Style.RESET_ALL}")
                        for tag_name, tag_value in items[:5]:  # Tampilkan 5 item pertama
                            print(f"  {Fore.YELLOW}{tag_name}:{Style.RESET_ALL} {Fore.GREEN}{tag_value}{Style.RESET_ALL}")
                        
                        if len(items) > 5:
                            print(f"  ... dan {len(items) - 5} item lainnya")
                
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Gagal mengekstrak metadata: {str(e)}")
    
    def _analyze_metadata(self):
        """Analisis metadata yang diekstrak"""
        Security77Config.print_section("🔍 ANALISIS METADATA")
        
        analysis = {
            'camera_info': {},
            'dates': [],
            'software_used': [],
            'gps_data': None,
            'anomalies': [],
            'suspicious_patterns': []
        }
        
        # Analisis informasi kamera
        if 'Image Make' in self.metadata:
            analysis['camera_info']['make'] = self.metadata['Image Make']
            Security77Config.print_info("Merek Kamera", self.metadata['Image Make'])
        
        if 'Image Model' in self.metadata:
            analysis['camera_info']['model'] = self.metadata['Image Model']
            Security77Config.print_info("Model Kamera", self.metadata['Image Model'])
        
        # Analisis tanggal dan waktu
        date_fields = ['EXIF DateTimeOriginal', 'EXIF DateTimeDigitized', 'Image DateTime']
        for field in date_fields:
            if field in self.metadata:
                analysis['dates'].append({
                    'field': field,
                    'value': self.metadata[field]
                })
                Security77Config.print_info(field, self.metadata[field])
        
        # Deteksi software editing
        software_keywords = ['Photoshop', 'Lightroom', 'GIMP', 'Adobe', 'Snapseed', 'VSCO']
        for tag, value in self.metadata.items():
            for keyword in software_keywords:
                if keyword.lower() in str(value).lower():
                    if keyword not in analysis['software_used']:
                        analysis['software_used'].append(keyword)
        
        if analysis['software_used']:
            Security77Config.print_alert("MEDIUM", f"Software editing terdeteksi: {', '.join(analysis['software_used'])}")
        else:
            Security77Config.print_info("Software Editing", "Tidak terdeteksi")
        
        # Analisis GPS
        gps_fields = [k for k in self.metadata.keys() if 'GPS' in k]
        if gps_fields:
            analysis['gps_data'] = self._extract_gps_coordinates()
            if analysis['gps_data']:
                Security77Config.print_info("Koordinat GPS", f"{analysis['gps_data']['lat']}, {analysis['gps_data']['lon']}")
        
        # Deteksi anomali
        self._detect_metadata_anomalies(analysis)
        
        self.results['metadata_analysis'] = analysis
    
    def _extract_gps_coordinates(self):
        """Ekstrak koordinat GPS dari metadata"""
        try:
            # Metode sederhana untuk ekstraksi GPS
            # Implementasi lengkap akan membutuhkan parsing yang lebih detail
            gps_data = {}
            
            if 'GPS GPSLatitude' in self.metadata and 'GPS GPSLongitude' in self.metadata:
                # Parsing sederhana - dalam implementasi nyata perlu parsing yang lebih baik
                lat_str = self.metadata.get('GPS GPSLatitude', '')
                lon_str = self.metadata.get('GPS GPSLongitude', '')
                
                # Coba konversi sederhana
                try:
                    # Format: [34, 40, 3489/100] -> degrees, minutes, seconds
                    if '[' in lat_str and ']' in lat_str:
                        lat_parts = lat_str.strip('[]').split(', ')
                        if len(lat_parts) >= 3:
                            # Parsing sederhana
                            gps_data['lat'] = lat_str
                            gps_data['lon'] = lon_str
                            gps_data['decoded'] = True
                except:
                    gps_data['raw'] = {'lat': lat_str, 'lon': lon_str}
                    gps_data['decoded'] = False
            
            return gps_data if gps_data else None
            
        except Exception as e:
            return None
    
    def _detect_metadata_anomalies(self, analysis):
        """Deteksi anomali dalam metadata"""
        anomalies = []
        
        # 1. Cek perbedaan waktu
        if len(analysis['dates']) >= 2:
            dates = []
            for date_info in analysis['dates']:
                try:
                    dt_str = date_info['value']
                    if ':' in dt_str:
                        dt = datetime.strptime(dt_str[:19], '%Y:%m:%d %H:%M:%S')
                        dates.append((date_info['field'], dt))
                except:
                    pass
            
            if len(dates) >= 2:
                # Urutkan berdasarkan waktu
                dates.sort(key=lambda x: x[1])
                
                # Hitung perbedaan
                for i in range(len(dates)-1):
                    name1, dt1 = dates[i]
                    name2, dt2 = dates[i+1]
                    diff_seconds = abs((dt2 - dt1).total_seconds())
                    
                    if diff_seconds > 3600:  # > 1 jam
                        anomaly = f"Perbedaan waktu besar antara {name1} dan {name2}: {diff_seconds/3600:.1f} jam"
                        anomalies.append(anomaly)
                        Security77Config.print_alert("MEDIUM", anomaly)
        
        # 2. Cek metadata yang dihapus
        if len(self.metadata) < 20:
            anomaly = "Metadata sangat sedikit (<20 tag), mungkin telah dihapus"
            anomalies.append(anomaly)
            Security77Config.print_alert("LOW", anomaly)
        
        # 3. Cek software yang tidak konsisten
        software_tags = [k for k in self.metadata.keys() if 'Software' in k]
        if len(software_tags) > 1:
            anomaly = f"Multiple software tags ditemukan: {len(software_tags)}"
            anomalies.append(anomaly)
            Security77Config.print_info("Software Tags", f"{len(software_tags)} ditemukan")
        
        analysis['anomalies'] = anomalies
    
    def _analyze_visual(self, file_path):
        """Analisis visual gambar"""
        Security77Config.print_section("👁️ ANALISIS VISUAL")
        
        try:
            with Image.open(file_path) as img:
                visual_analysis = {
                    'format': img.format,
                    'size': img.size,
                    'mode': img.mode,
                    'info': img.info,
                    'is_animated': getattr(img, 'is_animated', False),
                    'frames': getattr(img, 'n_frames', 1)
                }
                
                Security77Config.print_info("Format Gambar", img.format or "Unknown")
                Security77Config.print_info("Dimensi", f"{img.size[0]} x {img.size[1]} pixels")
                Security77Config.print_info("Mode Warna", img.mode)
                Security77Config.print_info("Frame Count", visual_analysis['frames'])
                
                # Analisis tambahan
                if img.mode == 'RGB':
                    # Konversi ke array numpy untuk analisis
                    img_array = np.array(img)
                    
                    # Hitung statistik warna
                    color_stats = {
                        'mean': np.mean(img_array, axis=(0, 1)),
                        'std': np.std(img_array, axis=(0, 1)),
                        'min': np.min(img_array, axis=(0, 1)),
                        'max': np.max(img_array, axis=(0, 1))
                    }
                    
                    Security77Config.print_info("Rata-rata Warna (RGB)", 
                                               f"({color_stats['mean'][0]:.1f}, {color_stats['mean'][1]:.1f}, {color_stats['mean'][2]:.1f})")
                    
                    # Deteksi noise sederhana
                    from scipy.ndimage import gaussian_filter
                    gray = np.mean(img_array, axis=2)
                    smoothed = gaussian_filter(gray, sigma=1)
                    noise = gray - smoothed
                    noise_level = np.std(noise)
                    
                    Security77Config.print_info("Tingkat Noise", f"{noise_level:.2f}")
                    
                    if noise_level < 5:
                        Security77Config.print_info("Kualitas Gambar", "Sangat baik, kemungkinan diedit")
                    elif noise_level > 20:
                        Security77Config.print_info("Kualitas Gambar", "Noisy, kemungkinan asli")
                
                self.results['visual_analysis'] = visual_analysis
                
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Gagal menganalisis visual: {str(e)}")
            self.results['visual_analysis'] = {'error': str(e)}
    
    def _advanced_forensic_analysis(self, file_path):
        """Analisis forensic lanjutan"""
        Security77Config.print_section("🔬 ANALISIS FORENSIK LANJUTAN")
        
        advanced_analysis = {
            'file_structure': {},
            'hex_analysis': {},
            'entropy_analysis': {},
            'embedded_files': [],
            'suspicious_patterns': []
        }
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                file_size = len(content)
                
                # Analisis struktur file
                advanced_analysis['file_structure']['size'] = file_size
                advanced_analysis['file_structure']['magic_bytes'] = content[:8].hex()
                
                Security77Config.print_info("Magic Bytes", content[:8].hex())
                
                # Deteksi tipe file berdasarkan magic bytes
                file_type = self._detect_file_type(content[:8])
                Security77Config.print_info("Tipe File Terdeteksi", file_type)
                
                # Analisis entropy
                entropy = self._calculate_entropy(content[:4096])  # Analisis 4KB pertama
                advanced_analysis['entropy_analysis']['first_4kb'] = entropy
                
                Security77Config.print_info("Entropy (4KB pertama)", f"{entropy:.2f} bits")
                
                if entropy > 7.5:
                    Security77Config.print_alert("HIGH", "Entropy tinggi, kemungkinan terenkripsi atau dikompresi")
                
                # Analisis hex patterns
                hex_patterns = self._analyze_hex_patterns(content[:512])  # 512 byte pertama
                advanced_analysis['hex_analysis'] = hex_patterns
                
                # Deteksi embedded files
                embedded = self._detect_embedded_files(content)
                if embedded:
                    advanced_analysis['embedded_files'] = embedded
                    Security77Config.print_alert("MEDIUM", f"Ditemukan {len(embedded)} kemungkinan file tersembunyi")
                    for emb in embedded[:3]:
                        Security77Config.print_info(f"File tersembunyi {emb['type']}", f"di offset {emb['offset']}")
                
                # Deteksi string mencurigakan
                suspicious_strings = self._find_suspicious_strings(content)
                if suspicious_strings:
                    advanced_analysis['suspicious_patterns'] = suspicious_strings
                    Security77Config.print_alert("MEDIUM", f"Ditemukan {len(suspicious_strings)} string mencurigakan")
                    for string in suspicious_strings[:3]:
                        Security77Config.print_info("String mencurigakan", string)
                
                self.results['advanced_analysis'] = advanced_analysis
                
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Gagal analisis lanjutan: {str(e)}")
    
    def _detect_file_type(self, magic_bytes):
        """Deteksi tipe file berdasarkan magic bytes"""
        signatures = {
            b'\xFF\xD8\xFF': 'JPEG',
            b'\x89PNG\r\n\x1a\n': 'PNG',
            b'GIF87a': 'GIF 87a',
            b'GIF89a': 'GIF 89a',
            b'BM': 'BMP',
            b'II*\x00': 'TIFF (little-endian)',
            b'MM\x00*': 'TIFF (big-endian)',
            b'\x00\x00\x01\x00': 'ICO',
            b'%PDF': 'PDF',
            b'PK\x03\x04': 'ZIP/Office Document',
            b'\x7FELF': 'ELF Executable',
            b'MZ': 'Windows Executable'
        }
        
        for sig, filetype in signatures.items():
            if magic_bytes.startswith(sig):
                return filetype
        
        return "Unknown"
    
    def _calculate_entropy(self, data):
        """Hitung entropy Shannon"""
        if not data:
            return 0
        
        entropy = 0
        length = len(data)
        
        # Hitung frekuensi byte
        freq = Counter(data)
        
        # Hitung entropy
        for count in freq.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _analyze_hex_patterns(self, data):
        """Analisis pola hex"""
        patterns = {
            'null_bytes': data.count(b'\x00'),
            'printable_ascii': sum(1 for b in data if 32 <= b <= 126),
            'control_chars': sum(1 for b in data if b < 32 or b == 127),
            'repeated_patterns': []
        }
        
        # Cari pola berulang
        for i in range(len(data) - 8):
            pattern = data[i:i+4]
            if data.count(pattern) > 3:
                patterns['repeated_patterns'].append(pattern.hex())
        
        return patterns
    
    def _detect_embedded_files(self, content):
        """Deteksi file yang tertanam"""
        embedded = []
        
        # Signature file umum
        file_signatures = {
            b'\xFF\xD8\xFF': 'JPEG',
            b'\x89PNG\r\n\x1a\n': 'PNG',
            b'%PDF': 'PDF',
            b'PK\x03\x04': 'ZIP',
            b'Rar!\x1a\x07': 'RAR',
            b'\x1f\x8b\x08': 'GZIP',
            b'\x42\x5a\x68': 'BZIP2'
        }
        
        for signature, filetype in file_signatures.items():
            positions = []
            start = 0
            while True:
                pos = content.find(signature, start)
                if pos == -1:
                    break
                if pos > 100:  # Bukan di header utama
                    positions.append(pos)
                start = pos + 1
            
            for pos in positions[:3]:  # Batasi 3 temuan per tipe
                embedded.append({
                    'type': filetype,
                    'offset': pos,
                    'signature': signature.hex()
                })
        
        return embedded
    
    def _find_suspicious_strings(self, content):
        """Cari string mencurigakan"""
        suspicious = []
        
        # Decode sebagai ASCII dengan ignore errors
        try:
            text = content.decode('ascii', errors='ignore')
            
            # Pola mencurigakan
            patterns = [
                r'password[\s=:]+[\w@#$%^&*]+',
                r'secret[\s=:]+[\w@#$%^&*]+',
                r'key[\s=:]+[\w@#$%^&*]+',
                r'token[\s=:]+[\w@#$%^&*]+',
                r'admin[\s=:]+[\w@#$%^&*]+',
                r'root[\s=:]+[\w@#$%^&*]+',
                r'login[\s=:]+[\w@#$%^&*]+',
                r'http://[\w\./-]+',
                r'https://[\w\./-]+',
                r'[\w\.-]+@[\w\.-]+\.\w+',  # Email
                r'\d{3}-\d{2}-\d{4}',  # SSN pattern
                r'\+\d{1,3}[\s-]?\d{3,14}'  # Nomor telepon
            ]
            
            for pattern in patterns:
                matches = re.findall(pattern, text, re.IGNORECASE)
                suspicious.extend(matches[:5])  # Batasi 5 per pola
        
        except:
            pass
        
        return list(set(suspicious))[:10]  # Batasi 10 unique strings
    
    def _osint_analysis(self):
        """Analisis OSINT berdasarkan metadata"""
        Security77Config.print_section("🌐 ANALISIS OSINT")
        
        osint_data = {
            'device_info': {},
            'location_info': {},
            'temporal_analysis': {},
            'threat_assessment': {}
        }
        
        # Analisis perangkat
        if 'Image Make' in self.metadata:
            make = self.metadata['Image Make']
            model = self.metadata.get('Image Model', 'Unknown')
            
            osint_data['device_info'] = {
                'make': make,
                'model': model,
                'type': self._classify_device(make, model)
            }
            
            Security77Config.print_info("Tipe Perangkat", osint_data['device_info']['type'])
        
        # Analisis lokasi
        gps_data = self.results.get('metadata_analysis', {}).get('gps_data')
        if gps_data:
            osint_data['location_info'] = {
                'has_gps': True,
                'coordinates': gps_data,
                'maps_link': self._generate_maps_link(gps_data)
            }
            Security77Config.print_info("Data GPS", "Tersedia")
        else:
            Security77Config.print_info("Data GPS", "Tidak tersedia")
        
        # Analisis temporal
        dates = self.results.get('metadata_analysis', {}).get('dates', [])
        if dates:
            osint_data['temporal_analysis'] = {
                'dates_found': len(dates),
                'timeline': dates
            }
            Security77Config.print_info("Data Temporal", f"{len(dates)} timestamp ditemukan")
        
        # Threat assessment
        threat_score = self._calculate_threat_score()
        osint_data['threat_assessment'] = threat_score
        
        # Tampilkan threat assessment
        risk_level = threat_score.get('risk_level', 'LOW')
        score = threat_score.get('score', 0)
        
        if risk_level == "HIGH":
            Security77Config.print_alert("HIGH", f"RISK TINGGI - Skor: {score}/100")
        elif risk_level == "MEDIUM":
            Security77Config.print_alert("MEDIUM", f"RISK SEDANG - Skor: {score}/100")
        else:
            Security77Config.print_info("Risk Level", f"RENDAH - Skor: {score}/100")
        
        self.results['osint_analysis'] = osint_data
    
    def _classify_device(self, make, model):
        """Klasifikasi tipe perangkat"""
        make_lower = make.lower()
        model_lower = model.lower()
        
        if any(x in make_lower for x in ['canon', 'nikon', 'sony', 'fujifilm', 'olympus']):
            return "Digital Camera"
        elif any(x in model_lower for x in ['iphone', 'ipad', 'ipod']):
            return "Apple iOS Device"
        elif any(x in model_lower for x in ['samsung', 'galaxy']):
            return "Android Device"
        elif 'dji' in make_lower or 'dji' in model_lower:
            return "Drone"
        elif 'webcam' in model_lower or 'camera' in model_lower:
            return "Webcam"
        else:
            return "Unknown Device"
    
    def _generate_maps_link(self, gps_data):
        """Generate Google Maps link dari koordinat GPS"""
        # Implementasi sederhana
        # Dalam implementasi nyata, parse koordinat dengan benar
        if 'lat' in gps_data and 'lon' in gps_data:
            return f"https://maps.google.com/?q={gps_data['lat']},{gps_data['lon']}"
        return None
    
    def _calculate_threat_score(self):
        """Hitung skor threat assessment"""
        score = 0
        factors = []
        
        # 1. Metadata anomalies
        anomalies = self.results.get('metadata_analysis', {}).get('anomalies', [])
        score += len(anomalies) * 10
        if anomalies:
            factors.append(f"{len(anomalies)} metadata anomalies")
        
        # 2. Software editing detected
        software_used = self.results.get('metadata_analysis', {}).get('software_used', [])
        if software_used:
            score += 20
            factors.append(f"Software editing: {', '.join(software_used)}")
        
        # 3. GPS data
        gps_data = self.results.get('metadata_analysis', {}).get('gps_data')
        if gps_data:
            score += 15
            factors.append("GPS data available")
        
        # 4. Suspicious patterns in hex
        suspicious_patterns = self.results.get('advanced_analysis', {}).get('suspicious_patterns', [])
        if suspicious_patterns:
            score += len(suspicious_patterns) * 5
            factors.append(f"{len(suspicious_patterns)} suspicious patterns")
        
        # 5. Embedded files
        embedded_files = self.results.get('advanced_analysis', {}).get('embedded_files', [])
        if embedded_files:
            score += 25
            factors.append(f"{len(embedded_files)} embedded files")
        
        # Tentukan risk level
        if score >= 70:
            risk_level = "HIGH"
        elif score >= 40:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            'score': min(score, 100),
            'risk_level': risk_level,
            'factors': factors
        }
    
    def _generate_summary(self):
        """Buat ringkasan analisis"""
        Security77Config.print_section("📋 RINGKASAN DAN KESIMPULAN")
        
        summary = {
            'file_integrity': {},
            'forensic_findings': [],
            'recommendations': []
        }
        
        # Integrity check
        if self.file_info.get('size', 0) > 0:
            summary['file_integrity']['size_ok'] = True
        
        # Forensic findings
        findings = []
        
        # Metadata findings
        anomalies = self.results.get('metadata_analysis', {}).get('anomalies', [])
        if anomalies:
            findings.append(f"Ditemukan {len(anomalies)} anomali metadata")
            for anomaly in anomalies[:2]:
                Security77Config.print_info("Anomali Metadata", anomaly)
        
        # Visual findings
        visual = self.results.get('visual_analysis', {})
        if visual.get('is_animated', False):
            findings.append("Gambar animasi (GIF)")
        
        # Advanced findings
        embedded = self.results.get('advanced_analysis', {}).get('embedded_files', [])
        if embedded:
            findings.append(f"Ditemukan {len(embedded)} file tersembunyi")
        
        # Threat assessment
        threat = self.results.get('osint_analysis', {}).get('threat_assessment', {})
        if threat.get('risk_level') == "HIGH":
            findings.append("RISK LEVEL: TINGGI - Perlu investigasi mendalam")
        
        # Tampilkan findings
        if findings:
            print(f"\n{Fore.YELLOW}【TEMUAN FORENSIK】{Style.RESET_ALL}")
            for i, finding in enumerate(findings, 1):
                print(f"  {i}. {finding}")
        else:
            Security77Config.print_info("Temuan Forensik", "Tidak ada temuan mencurigakan")
        
        # Recommendations
        recommendations = [
            "Simpan hash file untuk integritas bukti",
            "Backup file asli sebelum analisis lebih lanjut",
            "Verifikasi metadata dengan sumber lain jika tersedia",
            "Gunakan tools forensik khusus untuk analisis mendalam"
        ]
        
        if threat.get('risk_level') == "HIGH":
            recommendations.append("SEGERA laporkan ke pihak berwenang jika ditemukan aktivitas ilegal")
        
        print(f"\n{Fore.CYAN}【REKOMENDASI】{Style.RESET_ALL}")
        for i, rec in enumerate(recommendations, 1):
            print(f"  {i}. {rec}")
        
        summary['forensic_findings'] = findings
        summary['recommendations'] = recommendations
        
        self.results['summary'] = summary
    
    def _format_size(self, size_bytes):
        """Format ukuran file menjadi readable string"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} PB"

# ===================================================================
# MODUL REPORT GENERATOR
# ===================================================================

class ReportGenerator:
    """Generator laporan HTML dan terminal"""
    
    def __init__(self, results):
        self.results = results
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
    def generate_terminal_report(self):
        """Generate laporan lengkap di terminal"""
        Security77Config.print_header("📋 LAPORAN LENGKAP - SECURITY77 EAGLE EYE")
        
        # 1. File Information
        file_info = self.results.get('file_info', {})
        if file_info:
            Security77Config.print_section("📁 INFORMASI FILE")
            Security77Config.print_info("Nama", file_info.get('name', 'Unknown'))
            Security77Config.print_info("Path", file_info.get('path', 'Unknown'))
            Security77Config.print_info("Ukuran", f"{file_info.get('size', 0):,} bytes")
            Security77Config.print_info("MD5", file_info.get('md5', 'Unknown'))
            Security77Config.print_info("SHA256", file_info.get('sha256', 'Unknown'))
        
        # 2. Metadata Summary
        metadata = self.results.get('metadata_analysis', {})
        if metadata:
            Security77Config.print_section("📊 RINGKASAN METADATA")
            
            # Camera info
            cam_info = metadata.get('camera_info', {})
            if cam_info:
                Security77Config.print_info("Kamera", f"{cam_info.get('make', 'Unknown')} {cam_info.get('model', 'Unknown')}")
            
            # Dates
            dates = metadata.get('dates', [])
            if dates:
                print(f"\n{Fore.YELLOW}Timestamps:{Style.RESET_ALL}")
                for date_info in dates:
                    print(f"  • {date_info['field']}: {date_info['value']}")
            
            # Software
            software = metadata.get('software_used', [])
            if software:
                Security77Config.print_info("Software Terdeteksi", ', '.join(software))
            
            # Anomalies
            anomalies = metadata.get('anomalies', [])
            if anomalies:
                print(f"\n{Fore.RED}⚠ ANOMALI METADATA:{Style.RESET_ALL}")
                for anomaly in anomalies[:3]:  # Tampilkan 3 teratas
                    print(f"  • {anomaly}")
        
        # 3. Visual Analysis
        visual = self.results.get('visual_analysis', {})
        if visual and 'error' not in visual:
            Security77Config.print_section("👁️ ANALISIS VISUAL")
            Security77Config.print_info("Format", visual.get('format', 'Unknown'))
            Security77Config.print_info("Dimensi", f"{visual.get('size', (0, 0))[0]} x {visual.get('size', (0, 0))[1]}")
            Security77Config.print_info("Mode Warna", visual.get('mode', 'Unknown'))
            Security77Config.print_info("Frame", visual.get('frames', 1))
        
        # 4. Forensic Analysis
        forensic = self.results.get('advanced_analysis', {})
        if forensic:
            Security77Config.print_section("🔬 ANALISIS FORENSIK")
            
            # File structure
            fs = forensic.get('file_structure', {})
            if fs:
                Security77Config.print_info("Magic Bytes", fs.get('magic_bytes', 'Unknown'))
            
            # Entropy
            entropy = forensic.get('entropy_analysis', {})
            if entropy:
                ent_value = entropy.get('first_4kb', 0)
                Security77Config.print_info("Entropy", f"{ent_value:.2f}")
                if ent_value > 7.5:
                    Security77Config.print_alert("HIGH", "Entropy tinggi - kemungkinan terenkripsi")
            
            # Embedded files
            embedded = forensic.get('embedded_files', [])
            if embedded:
                print(f"\n{Fore.YELLOW}File Tersembunyi:{Style.RESET_ALL}")
                for emb in embedded[:2]:  # Tampilkan 2 teratas
                    print(f"  • {emb['type']} at offset {emb['offset']}")
            
            # Suspicious patterns
            suspicious = forensic.get('suspicious_patterns', [])
            if suspicious:
                print(f"\n{Fore.RED}Pola Mencurigakan:{Style.RESET_ALL}")
                for pattern in suspicious[:3]:  # Tampilkan 3 teratas
                    print(f"  • {pattern}")
        
        # 5. OSINT & Threat Assessment
        osint = self.results.get('osint_analysis', {})
        if osint:
            Security77Config.print_section("🌐 ANALISIS OSINT & THREAT")
            
            # Device info
            device = osint.get('device_info', {})
            if device:
                Security77Config.print_info("Tipe Perangkat", device.get('type', 'Unknown'))
            
            # Location
            location = osint.get('location_info', {})
            if location and location.get('has_gps'):
                Security77Config.print_info("GPS Data", "Tersedia")
                if location.get('maps_link'):
                    Security77Config.print_info("Google Maps", location['maps_link'])
            
            # Threat assessment
            threat = osint.get('threat_assessment', {})
            if threat:
                score = threat.get('score', 0)
                level = threat.get('risk_level', 'LOW')
                
                # Progress bar untuk threat score
                print(f"\n{Fore.YELLOW}Threat Score: {score}/100{Style.RESET_ALL}")
                bar_length = 50
                filled = int(bar_length * score / 100)
                bar = '█' * filled + '░' * (bar_length - filled)
                print(f"[{bar}] {level}")
                
                # Factors
                factors = threat.get('factors', [])
                if factors:
                    print(f"\n{Fore.CYAN}Faktor Risiko:{Style.RESET_ALL}")
                    for factor in factors:
                        print(f"  • {factor}")
        
        # 6. Summary
        summary = self.results.get('summary', {})
        if summary:
            Security77Config.print_section("🎯 RINGKASAN & REKOMENDASI")
            
            findings = summary.get('forensic_findings', [])
            if findings:
                print(f"\n{Fore.YELLOW}TEMUAN UTAMA:{Style.RESET_ALL}")
                for i, finding in enumerate(findings, 1):
                    print(f"  {i}. {finding}")
            
            recommendations = summary.get('recommendations', [])
            if recommendations:
                print(f"\n{Fore.GREEN}REKOMENDASI:{Style.RESET_ALL}")
                for i, rec in enumerate(recommendations, 1):
                    print(f"  {i}. {rec}")
    
    def generate_html_report(self, output_dir="reports"):
        """Generate laporan HTML"""
        os.makedirs(output_dir, exist_ok=True)
        
        report_file = os.path.join(output_dir, f"security77_report_{self.timestamp}.html")
        
        html_content = self._create_html_content()
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"\n{Fore.GREEN}✅ Laporan HTML disimpan: {report_file}{Style.RESET_ALL}")
        return report_file
    
    def _create_html_content(self):
        """Buat konten HTML untuk laporan"""
        file_info = self.results.get('file_info', {})
        metadata = self.results.get('metadata_analysis', {})
        visual = self.results.get('visual_analysis', {})
        forensic = self.results.get('advanced_analysis', {})
        osint = self.results.get('osint_analysis', {})
        summary = self.results.get('summary', {})
        
        html = f"""
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security77 Eagle Eye - Laporan Forensik</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            padding: 20px;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        
        .header {{
            background: white;
            border-radius: 15px;
            padding: 30px;
            margin-bottom: 30px;
            box-shadow: 0 10px 30px rgba(0,0,0,0.1);
            text-align: center;
        }}
        
        .logo {{
            font-size: 48px;
            color: #4a5568;
            margin-bottom: 20px;
        }}
        
        .title {{
            color: #2d3748;
            margin-bottom: 10px;
            font-size: 28px;
        }}
        
        .subtitle {{
            color: #4a5568;
            font-size: 16px;
        }}
        
        .section {{
            background: white;
            border-radius: 10px;
            padding: 25px;
            margin-bottom: 25px;
            box-shadow: 0 5px 15px rgba(0,0,0,0.05);
        }}
        
        .section-title {{
            color: #2d3748;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 10px;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-top: 20px;
        }}
        
        .info-card {{
            background: #f7fafc;
            border-radius: 8px;
            padding: 20px;
            border: 1px solid #e2e8f0;
        }}
        
        .info-label {{
            color: #4a5568;
            font-weight: 600;
            margin-bottom: 5px;
        }}
        
        .info-value {{
            color: #2d3748;
            font-size: 16px;
            word-break: break-all;
        }}
        
        .alert {{
            padding: 15px;
            border-radius: 8px;
            margin: 10px 0;
            display: flex;
            align-items: center;
            gap: 15px;
        }}
        
        .alert-high {{
            background: #fed7d7;
            border-left: 4px solid #c53030;
            color: #742a2a;
        }}
        
        .alert-medium {{
            background: #feebc8;
            border-left: 4px solid #d69e2e;
            color: #744210;
        }}
        
        .alert-low {{
            background: #c6f6d5;
            border-left: 4px solid #38a169;
            color: #22543d;
        }}
        
        .timeline {{
            position: relative;
            padding-left: 30px;
        }}
        
        .timeline::before {{
            content: '';
            position: absolute;
            left: 10px;
            top: 0;
            bottom: 0;
            width: 2px;
            background: #e2e8f0;
        }}
        
        .timeline-item {{
            position: relative;
            margin-bottom: 25px;
        }}
        
        .timeline-item::before {{
            content: '';
            position: absolute;
            left: -23px;
            top: 5px;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background: #4299e1;
            border: 3px solid white;
            box-shadow: 0 0 0 3px #4299e1;
        }}
        
        .progress-bar {{
            height: 20px;
            background: #e2e8f0;
            border-radius: 10px;
            overflow: hidden;
            margin: 10px 0;
        }}
        
        .progress-fill {{
            height: 100%;
            background: linear-gradient(90deg, #38a169, #68d391);
            border-radius: 10px;
        }}
        
        .footer {{
            text-align: center;
            margin-top: 40px;
            padding: 20px;
            color: white;
            font-size: 14px;
        }}
        
        @media print {{
            body {{
                background: white !important;
            }}
            .section {{
                box-shadow: none !important;
                border: 1px solid #ddd !important;
            }}
        }}
    </style>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.0.0/css/all.min.css">
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <div class="logo">
                <i class="fas fa-eagle"></i>
            </div>
            <h1 class="title">Security77 Eagle Eye</h1>
            <p class="subtitle">Laporan Analisis Forensik Digital</p>
            <p class="subtitle">Dibuat: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <!-- File Information -->
        <div class="section">
            <h2 class="section-title">
                <i class="fas fa-file-alt"></i>
                Informasi File
            </h2>
            <div class="info-grid">
                <div class="info-card">
                    <div class="info-label">Nama File</div>
                    <div class="info-value">{file_info.get('name', 'N/A')}</div>
                </div>
                <div class="info-card">
                    <div class="info-label">Ukuran</div>
                    <div class="info-value">{file_info.get('size', 0):,} bytes</div>
                </div>
                <div class="info-card">
                    <div class="info-label">MD5 Hash</div>
                    <div class="info-value">{file_info.get('md5', 'N/A')}</div>
                </div>
                <div class="info-card">
                    <div class="info-label">SHA256 Hash</div>
                    <div class="info-value">{file_info.get('sha256', 'N/A')}</div>
                </div>
            </div>
        </div>
        
        <!-- Metadata Analysis -->
        <div class="section">
            <h2 class="section-title">
                <i class="fas fa-database"></i>
                Analisis Metadata
            </h2>
            
            {self._generate_metadata_html(metadata)}
        </div>
        
        <!-- Forensic Analysis -->
        <div class="section">
            <h2 class="section-title">
                <i class="fas fa-search"></i>
                Analisis Forensik
            </h2>
            
            {self._generate_forensic_html(forensic)}
        </div>
        
        <!-- Threat Assessment -->
        <div class="section">
            <h2 class="section-title">
                <i class="fas fa-shield-alt"></i>
                Threat Assessment
            </h2>
            
            {self._generate_threat_html(osint)}
        </div>
        
        <!-- Summary & Recommendations -->
        <div class="section">
            <h2 class="section-title">
                <i class="fas fa-clipboard-check"></i>
                Ringkasan & Rekomendasi
            </h2>
            
            {self._generate_summary_html(summary)}
        </div>
        
        <!-- Footer -->
        <div class="footer">
            <p>© 2024 Security77 Eagle Eye Forensic Platform | Versi 3.0</p>
            <p>Laporan ini dibuat secara otomatis untuk keperluan analisis forensik</p>
            <p><strong>RAHASIA - Hanya untuk personel berwenang</strong></p>
        </div>
    </div>
    
    <script>
        // Print functionality
        function printReport() {{
            window.print();
        }}
        
        // Export as JSON
        function exportJSON() {{
            const data = {json.dumps(self.results, indent=2, default=str)};
            const blob = new Blob([data], {{type: 'application/json'}});
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'security77_analysis.json';
            a.click();
            URL.revokeObjectURL(url);
        }}
        
        // Add print button dynamically
        document.addEventListener('DOMContentLoaded', function() {{
            const printBtn = document.createElement('button');
            printBtn.innerHTML = '<i class="fas fa-print"></i> Cetak Laporan';
            printBtn.style.cssText = `
                position: fixed;
                bottom: 30px;
                right: 30px;
                background: #4299e1;
                color: white;
                border: none;
                padding: 15px 25px;
                border-radius: 50px;
                cursor: pointer;
                box-shadow: 0 5px 15px rgba(66, 153, 225, 0.4);
                z-index: 1000;
                display: flex;
                align-items: center;
                gap: 10px;
                font-weight: 600;
            `;
            printBtn.onclick = printReport;
            document.body.appendChild(printBtn);
        }});
    </script>
</body>
</html>
"""
        return html
    
    def _generate_metadata_html(self, metadata):
        """Generate HTML untuk metadata analysis"""
        if not metadata:
            return "<p>Tidak ada metadata ditemukan</p>"
        
        html_parts = []
        
        # Camera info
        cam_info = metadata.get('camera_info', {})
        if cam_info:
            html_parts.append(f"""
            <div class="info-card">
                <div class="info-label">Informasi Kamera</div>
                <div class="info-value">{cam_info.get('make', 'N/A')} {cam_info.get('model', 'N/A')}</div>
            </div>
            """)
        
        # Dates
        dates = metadata.get('dates', [])
        if dates:
            dates_html = "<div class='timeline'>"
            for date_info in dates[:3]:  # Limit to 3
                dates_html += f"""
                <div class="timeline-item">
                    <div class="info-label">{date_info['field']}</div>
                    <div class="info-value">{date_info['value']}</div>
                </div>
                """
            dates_html += "</div>"
            html_parts.append(dates_html)
        
        # Anomalies
        anomalies = metadata.get('anomalies', [])
        if anomalies:
            alerts_html = ""
            for anomaly in anomalies[:2]:  # Limit to 2
                alerts_html += f"""
                <div class="alert alert-medium">
                    <i class="fas fa-exclamation-triangle"></i>
                    <div>{anomaly}</div>
                </div>
                """
            html_parts.append(alerts_html)
        
        # Software
        software = metadata.get('software_used', [])
        if software:
            html_parts.append(f"""
            <div class="info-card">
                <div class="info-label">Software Terdeteksi</div>
                <div class="info-value">{', '.join(software)}</div>
            </div>
            """)
        
        return "".join(html_parts)
    
    def _generate_forensic_html(self, forensic):
        """Generate HTML untuk forensic analysis"""
        if not forensic:
            return "<p>Tidak ada data analisis forensik</p>"
        
        html_parts = []
        
        # File structure
        fs = forensic.get('file_structure', {})
        if fs:
            html_parts.append(f"""
            <div class="info-card">
                <div class="info-label">Magic Bytes</div>
                <div class="info-value">{fs.get('magic_bytes', 'N/A')}</div>
            </div>
            """)
        
        # Entropy
        entropy = forensic.get('entropy_analysis', {})
        if entropy:
            ent_value = entropy.get('first_4kb', 0)
            html_parts.append(f"""
            <div class="info-card">
                <div class="info-label">Entropy (4KB pertama)</div>
                <div class="info-value">{ent_value:.2f} bits</div>
            </div>
            """)
            
            if ent_value > 7.5:
                html_parts.append("""
                <div class="alert alert-high">
                    <i class="fas fa-exclamation-circle"></i>
                    <div>Entropy tinggi - kemungkinan file terenkripsi atau mengandung data tersembunyi</div>
                </div>
                """)
        
        # Embedded files
        embedded = forensic.get('embedded_files', [])
        if embedded:
            html_parts.append("""
            <div class="alert alert-medium">
                <i class="fas fa-file-archive"></i>
                <div>
                    <strong>File tersembunyi terdeteksi:</strong><br>
            """)
            
            for emb in embedded[:2]:
                html_parts.append(f"• {emb['type']} pada offset {emb['offset']}<br>")
            
            html_parts.append("</div></div>")
        
        # Suspicious patterns
        suspicious = forensic.get('suspicious_patterns', [])
        if suspicious:
            html_parts.append("""
            <div class="alert alert-medium">
                <i class="fas fa-search"></i>
                <div>
                    <strong>Pola mencurigakan ditemukan:</strong><br>
            """)
            
            for pattern in suspicious[:3]:
                html_parts.append(f"• {pattern[:50]}...<br>")
            
            html_parts.append("</div></div>")
        
        return "".join(html_parts)
    
    def _generate_threat_html(self, osint):
        """Generate HTML untuk threat assessment"""
        if not osint:
            return "<p>Tidak ada data threat assessment</p>"
        
        threat = osint.get('threat_assessment', {})
        if not threat:
            return "<p>Tidak ada data threat assessment</p>"
        
        score = threat.get('score', 0)
        level = threat.get('risk_level', 'LOW')
        factors = threat.get('factors', [])
        
        # Tentukan alert class berdasarkan level
        alert_class = {
            'HIGH': 'alert-high',
            'MEDIUM': 'alert-medium',
            'LOW': 'alert-low'
        }.get(level, 'alert-low')
        
        html = f"""
        <div class="alert {alert_class}">
            <i class="fas fa-shield-alt"></i>
            <div>
                <strong>Risk Level: {level}</strong><br>
                Threat Score: {score}/100
            </div>
        </div>
        
        <div class="progress-bar">
            <div class="progress-fill" style="width: {score}%;"></div>
        </div>
        
        <div class="info-card">
            <div class="info-label">Faktor Risiko</div>
            <div class="info-value">
        """
        
        if factors:
            html += "<ul style='margin-left: 20px;'>"
            for factor in factors[:5]:  # Limit to 5 factors
                html += f"<li>{factor}</li>"
            html += "</ul>"
        else:
            html += "<p>Tidak ada faktor risiko teridentifikasi</p>"
        
        html += "</div></div>"
        
        return html
    
    def _generate_summary_html(self, summary):
        """Generate HTML untuk summary"""
        if not summary:
            return "<p>Tidak ada data ringkasan</p>"
        
        findings = summary.get('forensic_findings', [])
        recommendations = summary.get('recommendations', [])
        
        html = "<div class='info-grid'>"
        
        # Findings
        html += """
        <div class="info-card">
            <div class="info-label">Temuan Utama</div>
            <div class="info-value">
        """
        
        if findings:
            html += "<ul style='margin-left: 20px;'>"
            for finding in findings[:5]:
                html += f"<li>{finding}</li>"
            html += "</ul>"
        else:
            html += "<p>Tidak ada temuan mencurigakan</p>"
        
        html += "</div></div>"
        
        # Recommendations
        html += """
        <div class="info-card">
            <div class="info-label">Rekomendasi</div>
            <div class="info-value">
        """
        
        if recommendations:
            html += "<ol style='margin-left: 20px;'>"
            for rec in recommendations:
                html += f"<li>{rec}</li>"
            html += "</ol>"
        else:
            html += "<p>Tidak ada rekomendasi tersedia</p>"
        
        html += "</div></div></div>"
        
        return html

# ===================================================================
# MAIN EXECUTION
# ===================================================================

def main():
    """Fungsi utama"""
    Security77Config.print_header("🦅 SECURITY77 EAGLE EYE - FORENSIC IMAGE ANALYZER")
    
    if len(sys.argv) < 2:
        print(f"\n{Fore.RED}❌ Penggunaan:{Style.RESET_ALL} python {sys.argv[0]} <file_gambar> [output_dir]")
        print(f"\n{Fore.YELLOW}📋 Contoh:{Style.RESET_ALL}")
        print(f"  python {sys.argv[0]} foto_suspect.jpg")
        print(f"  python {sys.argv[0]} evidence.png ./laporan/")
        print(f"\n{Fore.CYAN}⚡ Fitur:{Style.RESET_ALL}")
        print("  • Full metadata extraction and analysis")
        print("  • Visual forensic analysis")
        print("  • Advanced hex pattern analysis")
        print("  • OSINT intelligence gathering")
        print("  • Complete terminal output")
        print("  • HTML report generation")
        return
    
    # Get arguments
    image_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "reports"
    
    if not os.path.exists(image_file):
        print(f"\n{Fore.RED}❌ File tidak ditemukan: {image_file}{Style.RESET_ALL}")
        return
    
    print(f"\n{Fore.GREEN}🔍 Menganalisis file: {image_file}{Style.RESET_ALL}")
    
    try:
        # 1. Initialize analyzer
        analyzer = ForensicAnalyzer()
        
        # 2. Perform complete analysis
        results = analyzer.analyze_file(image_file)
        
        if not results:
            print(f"\n{Fore.RED}❌ Analisis gagal. Tidak ada hasil yang diperoleh.{Style.RESET_ALL}")
            return
        
        # 3. Generate terminal report
        print(f"\n{'='*100}")
        print(f"{Fore.CYAN}📊 MENAMPILKAN LAPORAN LENGKAP DI TERMINAL:{Style.RESET_ALL}")
        print('='*100)
        
        report_gen = ReportGenerator(results)
        report_gen.generate_terminal_report()
        
        # 4. Ask about HTML report
        print(f"\n{'='*100}")
        response = input(f"{Fore.YELLOW}📄 Generate HTML report? (y/n): {Style.RESET_ALL}").lower()
        
        if response == 'y':
            html_report = report_gen.generate_html_report(output_dir)
            print(f"\n{Fore.GREEN}✅ Laporan lengkap telah dibuat!{Style.RESET_ALL}")
            print(f"{Fore.CYAN}📁 Terminal Output: {Style.RESET_ALL}Sudah ditampilkan di atas")
            print(f"{Fore.CYAN}📄 HTML Report: {Style.RESET_ALL}{os.path.abspath(html_report)}")
            
            # Offer to open in browser
            open_browser = input(f"\n{Fore.YELLOW}🌐 Buka HTML report di browser? (y/n): {Style.RESET_ALL}").lower()
            if open_browser == 'y':
                import webbrowser
                webbrowser.open(f"file://{os.path.abspath(html_report)}")
        else:
            print(f"\n{Fore.GREEN}✅ Analisis selesai! Output hanya di terminal.{Style.RESET_ALL}")
        
        print(f"\n{Fore.MAGENTA}🎯 Security77 Eagle Eye - Analisis Forensik Selesai{Style.RESET_ALL}")
        
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}⚠️  Analisis dihentikan oleh pengguna.{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}❌ Error: {str(e)}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
