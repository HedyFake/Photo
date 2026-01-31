import sys
import exifread
from datetime import datetime
import requests
import json
import os
from html import escape
import hashlib
import mimetypes
import platform
import math
import struct
import re
import time
from collections import OrderedDict, Counter

# ================================
# DATABASE SIGNATURE EDITING SOFTWARE
# ================================
EDITING_SOFTWARE_SIGNATURES = {
    'ADOBE_PHOTOSHOP': {
        'keywords': ['Photoshop', 'Adobe Photoshop', 'PSD', 'Photoshop CC', 'Adobe'],
        'metadata_tags': ['Image Software', 'EXIF Tag 0xA500'],
        'file_signatures': [b'8BPS', b'Photoshop'],
        'typical_values': ['Adobe Photoshop', 'Photoshop CC', 'Photoshop CS'],
        'confidence': 0.95,
        'forensic_notes': 'Industry standard editing software. Leaves specific metadata patterns.'
    },
    
    'ADOBE_LIGHTROOM': {
        'keywords': ['Lightroom', 'Adobe Lightroom', 'LR'],
        'metadata_tags': ['EXIF Tag 0xA500', 'Image Software'],
        'typical_values': ['Adobe Lightroom', 'Lightroom Classic'],
        'confidence': 0.90,
        'forensic_notes': 'RAW processing software. Often preserves original metadata.'
    },
    
    'GIMP': {
        'keywords': ['GIMP', 'GNU Image Manipulation'],
        'metadata_tags': ['Image Software'],
        'typical_values': ['GIMP', 'GNU Image Manipulation Program'],
        'confidence': 0.85,
        'forensic_notes': 'Open-source editing. May strip or modify metadata.'
    },
    
    'AFFINITY_PHOTO': {
        'keywords': ['Affinity Photo', 'Affinity'],
        'metadata_tags': ['Image Software'],
        'confidence': 0.80,
        'forensic_notes': 'Professional alternative to Photoshop'
    },
    
    'CANON_DPP': {
        'keywords': ['Digital Photo Professional', 'DPP', 'Canon'],
        'metadata_tags': ['Image Software'],
        'confidence': 0.75,
        'forensic_notes': 'Canon proprietary software for RAW development'
    },
    
    'NIKON_CAPTURE': {
        'keywords': ['Capture NX', 'Nikon Capture', 'Nikon'],
        'metadata_tags': ['Image Software'],
        'confidence': 0.75,
        'forensic_notes': 'Nikon proprietary editing software'
    },
    
    'AI_GENERATORS': {
        'keywords': ['DALL-E', 'Midjourney', 'Stable Diffusion', 'AI Generated', 'Dream'],
        'metadata_tags': ['Image Software', 'EXIF Tag 0xA500', 'EXIF Tag 0x9286'],
        'anomaly_patterns': ['AI', 'Generated', 'Synthetic', 'Diffusion'],
        'confidence': 0.70,
        'forensic_notes': 'AI-generated images may have specific metadata patterns or lack certain EXIF data'
    },
    
    'MOBILE_APPS': {
        'keywords': ['VSCO', 'Snapseed', 'Instagram', 'Lightroom Mobile', 'PicsArt'],
        'metadata_tags': ['Image Software'],
        'confidence': 0.65,
        'forensic_notes': 'Mobile editing apps often add specific tags'
    },
    
    'SCREEN_CAPTURE': {
        'keywords': ['Snipping Tool', 'Screenshot', 'Greenshot', 'ShareX'],
        'metadata_tags': ['Image Software', 'EXIF Tag 0xA500'],
        'confidence': 0.60,
        'forensic_notes': 'Screen capture tools have specific metadata patterns'
    }
}

# ================================
# FUNGSI UTILITAS FORENSIK
# ================================
def calculate_forensic_entropy(data_string):
    """Hitung entropi Shannon untuk mengukur kompleksitas metadata"""
    if not data_string:
        return 0.0
    
    entropy = 0.0
    length = len(data_string)
    
    # Hitung frekuensi karakter
    freq = {}
    for char in data_string:
        freq[char] = freq.get(char, 0) + 1
    
    # Hitung entropi Shannon
    for count in freq.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    
    return entropy

def extract_binary_patterns(tag_value):
    """Analisis pola biner dari nilai tag"""
    patterns = {
        'hex_patterns': [],
        'ascii_patterns': [],
        'numeric_patterns': [],
        'control_chars': 0
    }
    
    str_value = str(tag_value)
    
    # Analisis karakter ASCII vs non-ASCII
    for char in str_value:
        code = ord(char)
        if code < 32 or code == 127:
            patterns['control_chars'] += 1
        elif 32 <= code <= 126:
            patterns['ascii_patterns'].append(f"{char}({code:03d})")
    
    # Deteksi pola hex
    hex_chars = set('0123456789ABCDEFabcdef')
    hex_sequences = []
    current_seq = ""
    
    for char in str_value:
        if char in hex_chars:
            current_seq += char
        else:
            if len(current_seq) >= 4:
                hex_sequences.append(current_seq)
            current_seq = ""
    
    if len(current_seq) >= 4:
        hex_sequences.append(current_seq)
    
    patterns['hex_patterns'] = hex_sequences[:5]  # Ambil 5 teratas
    
    return patterns

# ================================
# FUNGSI GPS DENGAN DETAIL LENGKAP
# ================================
def get_detailed_gps_info(lat, lon):
    """Dapatkan informasi GPS detail dengan reverse geocoding"""
    gps_info = {
        'coordinates': {
            'latitude': lat,
            'longitude': lon,
            'decimal': f"{lat:.6f}, {lon:.6f}",
            'dms': convert_to_dms(lat, lon)
        },
        'maps_links': {
            'google_maps': f"https://www.google.com/maps?q={lat},{lon}",
            'openstreetmap': f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=18",
            'bing_maps': f"https://www.bing.com/maps?cp={lat}~{lon}&lvl=18",
            'apple_maps': f"https://maps.apple.com/?q={lat},{lon}&z=18"
        },
        'address': {},
        'geolocation_data': {},
        'accuracy': 'N/A'
    }
    
    # Coba beberapa API geocoding secara berurutan
    geocoding_services = [
        ('Nominatim (OpenStreetMap)', get_address_nominatim),
        ('LocationIQ', get_address_locationiq),
        ('MapQuest', get_address_mapquest)
    ]
    
    for service_name, service_func in geocoding_services:
        try:
            address_data = service_func(lat, lon)
            if address_data and 'address' in address_data:
                gps_info['address'] = address_data['address']
                gps_info['geolocation_data']['service'] = service_name
                gps_info['geolocation_data']['timestamp'] = datetime.now().isoformat()
                
                if 'accuracy' in address_data:
                    gps_info['accuracy'] = address_data['accuracy']
                break
        except Exception as e:
            continue
    
    return gps_info

def get_address_nominatim(lat, lon):
    """Gunakan Nominatim (OpenStreetMap) untuk reverse geocoding"""
    try:
        url = "https://nominatim.openstreetmap.org/reverse"
        params = {
            'format': 'jsonv2',
            'lat': lat,
            'lon': lon,
            'zoom': 18,
            'addressdetails': 1,
            'namedetails': 1,
            'extratags': 1
        }
        headers = {
            'User-Agent': 'ForensicImageAnalyzer/1.0'
        }
        
        response = requests.get(url, params=params, headers=headers, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            address_parts = {
                'full_address': data.get('display_name', ''),
                'road': data.get('address', {}).get('road', ''),
                'neighbourhood': data.get('address', {}).get('neighbourhood', ''),
                'suburb': data.get('address', {}).get('suburb', ''),
                'city': data.get('address', {}).get('city', '') or 
                       data.get('address', {}).get('town', '') or 
                       data.get('address', {}).get('village', ''),
                'county': data.get('address', {}).get('county', ''),
                'state': data.get('address', {}).get('state', ''),
                'country': data.get('address', {}).get('country', ''),
                'postcode': data.get('address', {}).get('postcode', ''),
                'country_code': data.get('address', {}).get('country_code', '').upper()
            }
            
            address_parts = {k: v for k, v in address_parts.items() if v}
            
            return {
                'address': address_parts,
                'accuracy': 'High (OSM Data)',
                'raw_data': data
            }
    except Exception as e:
        return None

def get_address_locationiq(lat, lon):
    """Gunakan LocationIQ untuk reverse geocoding"""
    try:
        url = "https://us1.locationiq.com/v1/reverse.php"
        params = {
            'key': 'pk.19c93e4c8c6c3c7c7c7c7c7c7c7c7c7',
            'lat': lat,
            'lon': lon,
            'format': 'json',
            'zoom': 18,
            'addressdetails': 1,
            'normalizeaddress': 1
        }
        
        response = requests.get(url, params=params, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            address_parts = {
                'full_address': data.get('display_name', ''),
                'road': data.get('address', {}).get('road', ''),
                'neighbourhood': data.get('address', {}).get('neighbourhood', ''),
                'suburb': data.get('address', {}).get('suburb', ''),
                'city': data.get('address', {}).get('city', '') or 
                       data.get('address', {}).get('town', ''),
                'county': data.get('address', {}).get('county', ''),
                'state': data.get('address', {}).get('state', ''),
                'country': data.get('address', {}).get('country', ''),
                'postcode': data.get('address', {}).get('postcode', ''),
                'country_code': data.get('address', {}).get('country_code', '').upper()
            }
            
            address_parts = {k: v for k, v in address_parts.items() if v}
            
            return {
                'address': address_parts,
                'accuracy': 'Medium (LocationIQ)',
                'raw_data': data
            }
    except Exception as e:
        return None

def get_address_mapquest(lat, lon):
    """Gunakan MapQuest untuk reverse geocoding"""
    try:
        url = "http://www.mapquestapi.com/geocoding/v1/reverse"
        params = {
            'key': 'Fmjtd|luurn1u7n9,7a=o5-9wbg1g',
            'location': f"{lat},{lon}",
            'outFormat': 'json',
            'thumbMaps': 'false'
        }
        
        response = requests.get(url, params=params, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            if data.get('results') and data['results'][0].get('locations'):
                location = data['results'][0]['locations'][0]
                
                address_parts = {
                    'full_address': location.get('street', '') + ', ' + location.get('adminArea5', ''),
                    'road': location.get('street', ''),
                    'city': location.get('adminArea5', ''),
                    'county': location.get('adminArea4', ''),
                    'state': location.get('adminArea3', ''),
                    'country': location.get('adminArea1', ''),
                    'postcode': location.get('postalCode', '')
                }
                
                address_parts = {k: v for k, v in address_parts.items() if v}
                
                return {
                    'address': address_parts,
                    'accuracy': 'Medium (MapQuest)',
                    'raw_data': data
                }
    except Exception as e:
        return None

def convert_to_dms(lat, lon):
    """Konversi koordinat decimal ke format DMS (Degrees, Minutes, Seconds)"""
    def dec_to_dms(coord, is_latitude=True):
        direction = 'N' if is_latitude and coord >= 0 else 'S' if is_latitude else 'E' if coord >= 0 else 'W'
        coord = abs(coord)
        
        degrees = int(coord)
        minutes_float = (coord - degrees) * 60
        minutes = int(minutes_float)
        seconds = (minutes_float - minutes) * 60
        
        return f"{degrees}°{minutes}'{seconds:.2f}\"{direction}"
    
    lat_dms = dec_to_dms(lat, True)
    lon_dms = dec_to_dms(lon, False)
    
    return f"{lat_dms}, {lon_dms}"

def extract_gps_coordinates(tags):
    """Ekstrak koordinat GPS dari tags EXIF"""
    if 'GPS GPSLatitude' not in tags or 'GPS GPSLongitude' not in tags:
        return None
    
    try:
        # Ekstrak latitude
        lat_values = tags['GPS GPSLatitude'].values
        lat_ref = tags['GPS GPSLatitudeRef'].values
        
        # Ekstrak longitude
        lon_values = tags['GPS GPSLongitude'].values
        lon_ref = tags['GPS GPSLongitudeRef'].values
        
        # Konversi ke decimal
        def convert_to_decimal(values, ref):
            deg = float(values[0].num) / float(values[0].den) if hasattr(values[0], 'num') else float(values[0])
            min_val = float(values[1].num) / float(values[1].den) if hasattr(values[1], 'num') else float(values[1])
            sec = float(values[2].num) / float(values[2].den) if hasattr(values[2], 'num') else float(values[2])
            
            decimal = deg + (min_val / 60.0) + (sec / 3600.0)
            
            # Handle direction
            if ref in ['S', 'W']:
                decimal = -decimal
            
            return round(decimal, 6)
        
        latitude = convert_to_decimal(lat_values, lat_ref[0] if isinstance(lat_ref, list) else lat_ref)
        longitude = convert_to_decimal(lon_values, lon_ref[0] if isinstance(lon_ref, list) else lon_ref)
        
        # Ekstrak altitude jika ada
        altitude = None
        if 'GPS GPSAltitude' in tags:
            alt_value = tags['GPS GPSAltitude']
            if hasattr(alt_value, 'num'):
                altitude = float(alt_value.num) / float(alt_value.den)
        
        return {
            'latitude': latitude,
            'longitude': longitude,
            'altitude': altitude,
            'raw_data': {
                'lat_values': [str(v) for v in lat_values],
                'lat_ref': str(lat_ref),
                'lon_values': [str(v) for v in lon_values],
                'lon_ref': str(lon_ref)
            }
        }
        
    except Exception as e:
        return None

# ================================
# FUNGSI DETEKSI EDITING SOFTWARE
# ================================
def detect_editing_software(tags, file_analysis):
    """Deteksi software editing yang digunakan berdasarkan metadata"""
    detection_results = {
        'detected_software': [],
        'confidence_scores': {},
        'evidence': {},
        'editing_indicators': [],
        'ai_generation_suspect': False,
        'detailed_analysis': {}
    }
    
    # 1. Analisis dari Image Software tag
    software_tag_value = str(tags.get('Image Software', '')).lower()
    
    for software, signature in EDITING_SOFTWARE_SIGNATURES.items():
        score = 0
        evidence = []
        
        # Cek keyword dalam software tag
        for keyword in signature.get('keywords', []):
            if keyword.lower() in software_tag_value:
                score += 30
                evidence.append(f"Keyword '{keyword}' found in Software tag")
        
        # Cek metadata tags spesifik
        for tag_name in signature.get('metadata_tags', []):
            if tag_name in tags:
                score += 20
                evidence.append(f"Metadata tag '{tag_name}' present")
        
        # Cek typical values
        for typical_value in signature.get('typical_values', []):
            if typical_value.lower() in software_tag_value:
                score += 25
                evidence.append(f"Typical value '{typical_value}' matched")
        
        # Cek file signatures
        if 'file_signatures' in signature and 'header_analysis' in file_analysis:
            header_data = file_analysis['header_analysis'].get('first_128_bytes', '')
            for sig in signature['file_signatures']:
                if sig in header_data.encode('latin-1'):
                    score += 40
                    evidence.append(f"File signature '{sig.hex()}' detected")
        
        # Jika score mencapai threshold, tambahkan ke hasil
        if score >= 30:  # Threshold minimum
            confidence = min(score / 100, signature.get('confidence', 0.7))
            detection_results['detected_software'].append({
                'name': software.replace('_', ' ').title(),
                'confidence': confidence,
                'score': score,
                'evidence': evidence,
                'forensic_notes': signature.get('forensic_notes', '')
            })
            detection_results['confidence_scores'][software] = confidence
    
    # 2. Deteksi berdasarkan pola metadata
    metadata_patterns = analyze_metadata_patterns_for_editing(tags)
    detection_results['editing_indicators'].extend(metadata_patterns['indicators'])
    
    # 3. Deteksi AI generation
    ai_detection = detect_ai_generation(tags, file_analysis)
    if ai_detection['confidence'] > 0.5:
        detection_results['ai_generation_suspect'] = True
        detection_results['ai_analysis'] = ai_detection
    
    # 4. Analisis anomaly patterns
    anomalies = detect_editing_anomalies(tags, file_analysis)
    detection_results['anomalies'] = anomalies
    
    # 5. Analisis detail untuk laporan
    detection_results['detailed_analysis'] = {
        'software_tag_value': software_tag_value,
        'total_software_indicators': len(detection_results['detected_software']),
        'ai_detection_score': ai_detection.get('confidence', 0) * 100,
        'anomaly_score': anomalies.get('overall_confidence', 0) * 100
    }
    
    return detection_results

def analyze_metadata_patterns_for_editing(tags):
    """Analisis pola metadata untuk deteksi editing"""
    patterns = {
        'indicators': [],
        'suspicious_patterns': [],
        'modification_timeline': [],
        'detailed_evidence': {}
    }
    
    # Cek software tags
    software_tags = []
    for tag_name, tag_value in tags.items():
        if 'Software' in tag_name:
            software_tags.append(f"{tag_name}: {tag_value}")
            patterns['indicators'].append(f"Software tag found: {tag_name}")
    
    if software_tags:
        patterns['suspicious_patterns'].append(f"Multiple software tags: {len(software_tags)}")
        patterns['detailed_evidence']['software_tags'] = software_tags
    
    # Cek Photoshop specific tags
    photoshop_tags = ['EXIF Tag 0xA500', 'EXIF Tag 0x9286', 'EXIF Tag 0xA501']
    found_ps_tags = []
    for tag in photoshop_tags:
        if tag in tags:
            found_ps_tags.append(tag)
    
    if found_ps_tags:
        patterns['indicators'].append(f"Photoshop-specific tags: {', '.join(found_ps_tags)}")
        patterns['detailed_evidence']['photoshop_tags'] = found_ps_tags
    
    # Cek timestamp discrepancies
    date_tags = ['EXIF DateTimeOriginal', 'EXIF DateTimeDigitized', 'Image DateTime']
    dates = {}
    
    for tag in date_tags:
        if tag in tags:
            dates[tag] = str(tags[tag])
    
    if len(dates) >= 2:
        # Analisis perbedaan waktu
        try:
            parsed_dates = {}
            for tag, value in dates.items():
                if ':' in value and len(value) >= 19:
                    dt = datetime.strptime(value[:19], '%Y:%m:%d %H:%M:%S')
                    parsed_dates[tag] = dt
            
            if len(parsed_dates) >= 2:
                times = list(parsed_dates.values())
                time_diffs = []
                
                for i in range(len(times)-1):
                    diff = abs((times[i+1] - times[i]).total_seconds())
                    time_diffs.append(diff)
                
                if any(diff > 3600 for diff in time_diffs):  # > 1 hour
                    max_diff = max(time_diffs)
                    patterns['indicators'].append(f"Time discrepancy: {max_diff/3600:.1f} hours")
                    patterns['modification_timeline'].append({
                        'type': 'timestamp_discrepancy',
                        'max_difference_hours': max_diff/3600,
                        'details': f"Max difference: {max_diff/3600:.1f} hours"
                    })
                    
                    # Detail timeline
                    patterns['detailed_evidence']['timeline'] = []
                    for tag, dt in parsed_dates.items():
                        patterns['detailed_evidence']['timeline'].append({
                            'tag': tag,
                            'datetime': dt.isoformat(),
                            'display': dt.strftime('%Y-%m-%d %H:%M:%S')
                        })
        except Exception as e:
            patterns['indicators'].append(f"Timestamp parsing error: {str(e)}")
    
    # Cek compression anomalies
    if 'Image Compression' in tags:
        comp_value = str(tags['Image Compression'])
        if comp_value not in ['6', '7']:  # JPEG biasanya 6 atau 7
            patterns['indicators'].append(f"Non-standard compression: {comp_value}")
            patterns['detailed_evidence']['compression'] = comp_value
    
    return patterns

def detect_ai_generation(tags, file_analysis):
    """Deteksi kemungkinan gambar dihasilkan oleh AI"""
    detection = {
        'confidence': 0.0,
        'indicators': [],
        'evidence': [],
        'patterns_found': [],
        'detailed_analysis': {},
        'score_breakdown': {}
    }
    
    score = 0
    max_score = 100
    score_details = {}
    
    # 1. Cek metadata anomalies untuk AI
    if 'Image Make' not in tags or str(tags.get('Image Make', '')).strip() == '':
        score += 15
        score_details['no_camera_make'] = 15
        detection['indicators'].append("No camera make information")
        detection['patterns_found'].append('no_camera_make')
    
    if 'Image Model' not in tags or str(tags.get('Image Model', '')).strip() == '':
        score += 10
        score_details['no_camera_model'] = 10
        detection['indicators'].append("No camera model information")
    
    if 'EXIF BodySerialNumber' not in tags:
        score += 10
        score_details['no_serial_number'] = 10
        detection['indicators'].append("No device serial number")
        detection['patterns_found'].append('no_serial_number')
    
    if 'GPS GPSLatitude' not in tags:
        score += 5
        score_details['no_gps_data'] = 5
        detection['indicators'].append("No GPS data")
        detection['patterns_found'].append('missing_gps')
    
    # 2. Cek software indicators untuk AI
    software_value = str(tags.get('Image Software', '')).lower()
    ai_keywords = ['dall', 'midjourney', 'stable diffusion', 'ai', 'generated', 'synthetic', 'dream', 'wombo', 'nightcafe']
    
    ai_keyword_found = None
    for keyword in ai_keywords:
        if keyword in software_value:
            score += 25
            score_details['ai_keyword'] = 25
            detection['evidence'].append(f"AI keyword '{keyword}' found in software tag")
            detection['patterns_found'].append('software_indicators')
            ai_keyword_found = keyword
            break
    
    # 3. Cek maker notes patterns
    maker_note_count = sum(1 for tag in tags.keys() if 'maker' in tag.lower())
    if maker_note_count == 0:
        score += 10
        score_details['no_maker_notes'] = 10
        detection['indicators'].append(f"No maker notes (unusual for camera photos)")
        detection['detailed_analysis']['maker_notes_count'] = 0
    else:
        detection['detailed_analysis']['maker_notes_count'] = maker_note_count
    
    # 4. Cek apakah ada tag khusus AI
    ai_specific_tags = ['EXIF Tag 0x9286', 'EXIF Tag 0xA500']
    ai_tags_found = [tag for tag in ai_specific_tags if tag in tags]
    if ai_tags_found:
        score += 20
        score_details['ai_specific_tags'] = 20
        detection['evidence'].append(f"AI-specific tags found: {', '.join(ai_tags_found)}")
        detection['detailed_analysis']['ai_tags'] = ai_tags_found
    
    # 5. Analisis dari header file
    if 'header_analysis' in file_analysis:
        entropy = file_analysis['header_analysis'].get('entropy_first_512', 0)
        detection['detailed_analysis']['header_entropy'] = entropy
        
        if entropy > 7.5:  # Entropi tinggi mungkin AI
            score += 15
            score_details['high_entropy'] = 15
            detection['evidence'].append(f"High entropy in file header: {entropy:.2f} bits")
            detection['patterns_found'].append('compression_patterns')
    
    # Hitung confidence score
    detection['confidence'] = score / max_score
    detection['score'] = score
    detection['max_score'] = max_score
    detection['score_breakdown'] = score_details
    
    # Interpretasi
    if detection['confidence'] >= 0.7:
        detection['conclusion'] = "TINGGI - Kemungkinan besar dihasilkan AI"
        detection['risk_level'] = "HIGH"
    elif detection['confidence'] >= 0.5:
        detection['conclusion'] = "SEDANG - Kemungkinan dihasilkan AI"
        detection['risk_level'] = "MEDIUM"
    elif detection['confidence'] >= 0.3:
        detection['conclusion'] = "RENDAH - Kemungkinan kecil dihasilkan AI"
        detection['risk_level'] = "LOW"
    else:
        detection['conclusion'] = "SANGAT RENDAH - Tidak seperti dihasilkan AI"
        detection['risk_level'] = "VERY LOW"
    
    return detection

def detect_editing_anomalies(tags, file_analysis):
    """Deteksi anomaly yang mengindikasikan editing"""
    anomalies = {
        'metadata_inconsistencies': [],
        'compression_artifacts': [],
        'color_anomalies': [],
        'overall_confidence': 0.0,
        'detailed_findings': {}
    }
    
    anomaly_score = 0
    max_anomaly_score = 100
    score_details = {}
    
    # 1. Metadata inconsistencies
    # Cek multiple software mentions
    software_count = sum(1 for tag in tags.keys() if 'software' in tag.lower())
    if software_count > 1:
        anomaly_score += 20
        score_details['multiple_software'] = 20
        anomalies['metadata_inconsistencies'].append(f"Multiple software tags: {software_count}")
        anomalies['detailed_findings']['software_count'] = software_count
    
    # Cek Photoshop-specific tags
    photoshop_tags = ['EXIF Tag 0xA500', 'EXIF Tag 0x9286']
    found_ps_tags = [tag for tag in photoshop_tags if tag in tags]
    if found_ps_tags:
        anomaly_score += 30
        score_details['photoshop_tags'] = 30
        anomalies['metadata_inconsistencies'].append(
            f"Photoshop-specific tags: {', '.join(found_ps_tags)}"
        )
        anomalies['detailed_findings']['photoshop_tags'] = found_ps_tags
    
    # 2. Color space anomalies
    if 'EXIF ColorSpace' in tags:
        color_space = str(tags['EXIF ColorSpace'])
        anomalies['detailed_findings']['color_space'] = color_space
        
        if color_space not in ['1', '65535', '0x1', '0xFFFF']:
            anomaly_score += 15
            score_details['unusual_color_space'] = 15
            anomalies['color_anomalies'].append(f"Unusual color space: {color_space}")
    
    # 3. Compression anomalies
    if 'Image Compression' in tags:
        compression = str(tags['Image Compression'])
        anomalies['detailed_findings']['compression'] = compression
        
        if compression not in ['6', '7', '1']:  # 6/7 = JPEG, 1 = Uncompressed
            anomaly_score += 15
            score_details['non_standard_compression'] = 15
            anomalies['compression_artifacts'].append(f"Non-standard compression: {compression}")
    
    # Hitung overall confidence
    anomalies['overall_confidence'] = anomaly_score / max_anomaly_score
    anomalies['anomaly_score'] = anomaly_score
    anomalies['max_anomaly_score'] = max_anomaly_score
    anomalies['score_details'] = score_details
    
    # Interpretasi
    if anomalies['overall_confidence'] >= 0.7:
        anomalies['interpretation'] = "BUKTI KUAT editing/manipulasi"
        anomalies['risk_level'] = "HIGH"
    elif anomalies['overall_confidence'] >= 0.5:
        anomalies['interpretation'] = "Bukti sedang editing/manipulasi"
        anomalies['risk_level'] = "MEDIUM"
    elif anomalies['overall_confidence'] >= 0.3:
        anomalies['interpretation'] = "Bukti lemah editing/manipulasi"
        anomalies['risk_level'] = "LOW"
    else:
        anomalies['interpretation'] = "Tidak cukup bukti editing"
        anomalies['risk_level'] = "VERY LOW"
    
    return anomalies

# ================================
# FUNGSI ANALISIS METADATA DETAIL
# ================================
def analyze_tag_statistics_detail(tags):
    """Analisis statistik detail dari semua tag"""
    stats = {
        'total_tags': len(tags),
        'by_namespace': {},
        'tag_lengths': [],
        'unique_prefixes': set(),
        'data_types': {},
        'hex_tags': 0,
        'maker_tags': 0,
        'device_tags': 0,
        'camera_tags': 0,
        'image_prop_tags': 0,
        'advanced_tags': 0,
        'maker_note_tags': 0,
        'temporal_tags': 0,
        'gps_tags': 0,
        'software_tags': 0,
        'detailed_categories': {}
    }
    
    tag_details = []
    
    for tag_name, tag_value in tags.items():
        # Analisis namespace
        namespace = tag_name.split()[0] if ' ' in tag_name else 'Unknown'
        stats['by_namespace'][namespace] = stats['by_namespace'].get(namespace, 0) + 1
        
        # Kumpulkan prefix unik
        if ' ' in tag_name:
            prefix = tag_name.split()[0]
            stats['unique_prefixes'].add(prefix)
        
        # Hitung panjang data
        value_str = str(tag_value)
        stats['tag_lengths'].append(len(value_str))
        
        # Deteksi tipe data
        value_type = type(tag_value).__name__
        stats['data_types'][value_type] = stats['data_types'].get(value_type, 0) + 1
        
        # Hitung tag hex dan maker
        if '0x' in tag_name.lower():
            stats['hex_tags'] += 1
        if 'maker' in tag_name.lower():
            stats['maker_tags'] += 1
            stats['maker_note_tags'] += 1
        
        # Hitung kategori khusus
        if any(x in tag_name.lower() for x in ['make', 'model', 'serial', 'owner', 'artist', 'copyright']):
            stats['device_tags'] += 1
            stats['detailed_categories']['device'] = stats['detailed_categories'].get('device', 0) + 1
        
        if any(x in tag_name.lower() for x in ['fnumber', 'exposure', 'iso', 'focal', 'whitebalance', 'flash', 'aperture', 'shutter']):
            stats['camera_tags'] += 1
            stats['detailed_categories']['camera'] = stats['detailed_categories'].get('camera', 0) + 1
        
        if any(x in tag_name.lower() for x in ['width', 'height', 'resolution', 'compression', 'colorspace', 'bits', 'pixel']):
            stats['image_prop_tags'] += 1
            stats['detailed_categories']['image_properties'] = stats['detailed_categories'].get('image_properties', 0) + 1
        
        if 'exif' in tag_name.lower() and tag_name not in ['EXIF DateTimeOriginal', 'EXIF DateTimeDigitized']:
            if not any(x in tag_name.lower() for x in ['make', 'model', 'fnumber', 'exposure', 'iso']):
                stats['advanced_tags'] += 1
                stats['detailed_categories']['advanced'] = stats['detailed_categories'].get('advanced', 0) + 1
        
        if any(x in tag_name.lower() for x in ['datetime', 'date', 'time']):
            stats['temporal_tags'] += 1
            stats['detailed_categories']['temporal'] = stats['detailed_categories'].get('temporal', 0) + 1
        
        if 'gps' in tag_name.lower():
            stats['gps_tags'] += 1
            stats['detailed_categories']['gps'] = stats['detailed_categories'].get('gps', 0) + 1
        
        if 'software' in tag_name.lower():
            stats['software_tags'] += 1
            stats['detailed_categories']['software'] = stats['detailed_categories'].get('software', 0) + 1
        
        # Simpan detail setiap tag
        tag_detail = {
            'name': tag_name,
            'raw_value': str(tag_value),
            'value_type': value_type,
            'length': len(value_str),
            'entropy': calculate_forensic_entropy(value_str),
            'binary_patterns': extract_binary_patterns(tag_value),
            'namespace': namespace
        }
        
        tag_details.append(tag_detail)
    
    # Hitung statistik tambahan
    if stats['tag_lengths']:
        stats['avg_length'] = sum(stats['tag_lengths']) / len(stats['tag_lengths'])
        stats['max_length'] = max(stats['tag_lengths'])
        stats['min_length'] = min(stats['tag_lengths'])
        
        # Hitung entropi rata-rata
        if tag_details:
            stats['avg_entropy'] = sum(tag['entropy'] for tag in tag_details) / len(tag_details)
    
    stats['unique_prefix_count'] = len(stats['unique_prefixes'])
    
    return stats, tag_details

def analyze_file_structure(image_path):
    """Analisis struktur file secara forensik"""
    analysis = {
        'basic_info': {},
        'header_analysis': {},
        'file_signature': {},
        'anomalies': [],
        'file_integrity': {}
    }
    
    try:
        # Info dasar file
        file_stats = os.stat(image_path)
        file_size = file_stats.st_size
        analysis['basic_info'] = {
            'size_bytes': file_size,
            'size_formatted': f"{file_size / 1024:.2f} KB" if file_size < 1024*1024 else f"{file_size / (1024*1024):.2f} MB",
            'created': datetime.fromtimestamp(file_stats.st_ctime).isoformat(),
            'modified': datetime.fromtimestamp(file_stats.st_mtime).isoformat(),
            'accessed': datetime.fromtimestamp(file_stats.st_atime).isoformat(),
            'inode': file_stats.st_ino,
            'permissions': oct(file_stats.st_mode)[-3:],
            'device_id': file_stats.st_dev
        }
        
        # Hitung hash file untuk integritas
        with open(image_path, 'rb') as f:
            file_content = f.read()
            analysis['file_integrity']['md5'] = hashlib.md5(file_content).hexdigest()
            analysis['file_integrity']['sha256'] = hashlib.sha256(file_content).hexdigest()
        
        # Analisis header file
        with open(image_path, 'rb') as f:
            header = f.read(512)
            
            # Deteksi signature file
            if header.startswith(b'\xFF\xD8\xFF'):
                analysis['file_signature']['type'] = 'JPEG'
                analysis['file_signature']['magic_bytes'] = 'FF D8 FF'
                analysis['file_signature']['description'] = 'Standard JPEG/JFIF image'
                
                # Deteksi APP segments
                app_segments = []
                pos = 2
                while pos < len(header) - 1:
                    if header[pos] == 0xFF and header[pos+1] >= 0xE0 and header[pos+1] <= 0xEF:
                        app_num = header[pos+1] - 0xE0
                        app_segments.append({
                            'number': app_num,
                            'hex': f"APP{app_num} (0xFF{header[pos+1]:02X})"
                        })
                    pos += 1
                if app_segments:
                    analysis['header_analysis']['jpeg_app_segments'] = app_segments
                    
            elif header.startswith(b'\x89PNG\r\n\x1a\n'):
                analysis['file_signature']['type'] = 'PNG'
                analysis['file_signature']['magic_bytes'] = '89 50 4E 47 0D 0A 1A 0A'
                analysis['file_signature']['description'] = 'Portable Network Graphics'
                
            elif header.startswith(b'II*\x00'):
                analysis['file_signature']['type'] = 'TIFF'
                analysis['file_signature']['magic_bytes'] = '49 49 2A 00'
                analysis['file_signature']['description'] = 'Tagged Image File Format (Little-endian)'
                
            elif header.startswith(b'MM\x00*'):
                analysis['file_signature']['type'] = 'TIFF'
                analysis['file_signature']['magic_bytes'] = '4D 4D 00 2A'
                analysis['file_signature']['description'] = 'Tagged Image File Format (Big-endian)'
                
            else:
                analysis['file_signature']['type'] = 'Unknown'
                analysis['file_signature']['magic_bytes'] = ' '.join(f'{b:02X}' for b in header[:8])
                analysis['file_signature']['description'] = 'Unrecognized file format'
            
            # Analisis potongan file
            analysis['header_analysis']['first_128_bytes_hex'] = ' '.join(f'{b:02X}' for b in header[:128])
            analysis['header_analysis']['entropy_first_512'] = calculate_forensic_entropy(
                header[:512].decode('latin-1', errors='ignore')
            )
            
            # Deteksi EXIF header
            if b'Exif' in header or b'EXIF' in header:
                analysis['header_analysis']['exif_header_detected'] = True
                exif_pos = header.find(b'Exif') if b'Exif' in header else header.find(b'EXIF')
                analysis['header_analysis']['exif_position'] = exif_pos
        
        # Deteksi anomali
        file_ext = os.path.splitext(image_path)[1].lower()
        expected_extensions = {
            'JPEG': ['.jpg', '.jpeg', '.jpe', '.jfif', '.jif'],
            'PNG': ['.png'],
            'TIFF': ['.tiff', '.tif']
        }
        
        if analysis['file_signature']['type'] in expected_extensions:
            expected = expected_extensions[analysis['file_signature']['type']]
            if file_ext not in expected:
                analysis['anomalies'].append(
                    f"Extension mismatch: {file_ext} for {analysis['file_signature']['type']} file"
                )
        
        if file_size < 1024:
            analysis['anomalies'].append(f"Suspiciously small file size: {file_size} bytes")
        elif file_size > 100 * 1024 * 1024:
            analysis['anomalies'].append(f"Unusually large file size: {file_size/1024/1024:.1f} MB")
            
    except Exception as e:
        analysis['error'] = f"File structure analysis failed: {str(e)}"
    
    return analysis

# ================================
# FUNGSI UTAMA DENGAN OUTPUT LENGKAP
# ================================
def main():
    print("\n" + "=" * 120)
    print("🕵️‍♂️  SISTEM ANALISIS FORENSIK METADATA FOTO - DETEKSI EDITING & AI")
    print("=" * 120)
    
    if len(sys.argv) < 2:
        print("\n❌ Penggunaan: python forensic_full_output.py <file_gambar>")
        print("\nContoh:")
        print("  python forensic_full_output.py bukti_foto.jpg")
        print("\n📢 SEMUA OUTPUT AKAN DITAMPILKAN DI LAYAR")
        print("=" * 120)
        return
    
    image_path = sys.argv[1]
    
    if not os.path.exists(image_path):
        print(f"\n❌ File tidak ditemukan: {image_path}")
        return
    
    try:
        print(f"\n📁 FILE YANG DIANALISIS:")
        print(f"  • Nama File    : {os.path.basename(image_path)}")
        print(f"  • Path Lengkap : {os.path.abspath(image_path)}")
        print(f"  • Waktu Analisis: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
        # Analisis struktur file
        print(f"\n🔍 ANALISIS STRUKTUR FILE:")
        print("-" * 80)
        file_analysis = analyze_file_structure(image_path)
        
        if 'basic_info' in file_analysis:
            basic = file_analysis['basic_info']
            print(f"  • Ukuran File   : {basic['size_formatted']}")
            print(f"  • Dibuat        : {basic['created']}")
            print(f"  • Dimodifikasi  : {basic['modified']}")
            print(f"  • Hash MD5      : {file_analysis['file_integrity']['md5']}")
            print(f"  • Hash SHA256   : {file_analysis['file_integrity']['sha256'][:32]}...")
        
        if 'file_signature' in file_analysis:
            sig = file_analysis['file_signature']
            print(f"  • Tipe File     : {sig['type']}")
            print(f"  • Deskripsi     : {sig['description']}")
        
        # Baca metadata EXIF
        print(f"\n📖 MEMBACA METADATA EXIF:")
        print("-" * 80)
        with open(image_path, 'rb') as f:
            tags = exifread.process_file(f, details=True)
        
        if not tags:
            print("  ❌ Tidak ada metadata EXIF yang ditemukan!")
            return
        
        print(f"  ✅ Ditemukan {len(tags)} tag metadata")
        
        # Analisis statistik detail
        print(f"\n📊 ANALISIS STATISTIK METADATA:")
        print("-" * 80)
        metadata_stats, tag_details = analyze_tag_statistics_detail(tags)
        
        categories = {
            'Total Tag Metadata': metadata_stats.get('total_tags', 0),
            'Info Perangkat': metadata_stats.get('device_tags', 0),
            'Pengaturan Kamera': metadata_stats.get('camera_tags', 0),
            'Properti Gambar': metadata_stats.get('image_prop_tags', 0),
            'Metadata Lanjut': metadata_stats.get('advanced_tags', 0),
            'Maker Notes': metadata_stats.get('maker_note_tags', 0),
            'Data GPS': metadata_stats.get('gps_tags', 0),
            'Tag Software': metadata_stats.get('software_tags', 0)
        }
        
        total_tags = metadata_stats.get('total_tags', 1)
        
        for category, count in categories.items():
            percentage = (count / total_tags) * 100
            bar_length = int(percentage / 2)
            bar = '█' * bar_length + '░' * (50 - bar_length)
            print(f"  • {category:25} : {count:4d} tag | {percentage:6.2f}% | {bar}")
        
        # ======================= ANALISIS GPS DETAIL =======================
        print(f"\n🧭 ANALISIS DATA GPS:")
        print("-" * 80)
        
        gps_coords = extract_gps_coordinates(tags)
        
        if gps_coords:
            lat = gps_coords['latitude']
            lon = gps_coords['longitude']
            altitude = gps_coords.get('altitude')
            
            print(f"  ✅ DATA GPS DITEMUKAN")
            print(f"  • Koordinat Decimal : {lat:.6f}, {lon:.6f}")
            print(f"  • Koordinat DMS     : {convert_to_dms(lat, lon)}")
            
            if altitude:
                print(f"  • Altitude          : {altitude:.2f} meter")
            
            # Dapatkan informasi alamat detail
            print(f"  • Mendapatkan informasi alamat...")
            gps_info = get_detailed_gps_info(lat, lon)
            
            # Tampilkan informasi alamat
            if gps_info['address']:
                address = gps_info['address']
                print(f"\n  📍 INFORMASI LOKASI DETAIL:")
                print(f"     {'Alamat Lengkap':20} : {address.get('full_address', 'Tidak tersedia')}")
                
                if address.get('road'):
                    print(f"     {'Jalan':20} : {address['road']}")
                if address.get('neighbourhood'):
                    print(f"     {'Lingkungan':20} : {address['neighbourhood']}")
                if address.get('suburb'):
                    print(f"     {'Kecamatan':20} : {address['suburb']}")
                if address.get('city'):
                    print(f"     {'Kota/Kabupaten':20} : {address['city']}")
                if address.get('county'):
                    print(f"     {'Kabupaten':20} : {address['county']}")
                if address.get('state'):
                    print(f"     {'Provinsi':20} : {address['state']}")
                if address.get('country'):
                    print(f"     {'Negara':20} : {address['country']}")
                if address.get('postcode'):
                    print(f"     {'Kode Pos':20} : {address['postcode']}")
                
                print(f"     {'Akurasi':20} : {gps_info['accuracy']}")
            
            # Tampilkan link maps
            print(f"\n  🔗 LINK PETA:")
            maps = gps_info['maps_links']
            print(f"     • Google Maps     : {maps['google_maps']}")
            print(f"     • OpenStreetMap   : {maps['openstreetmap']}")
            print(f"     • Bing Maps       : {maps['bing_maps']}")
            print(f"     • Apple Maps      : {maps['apple_maps']}")
            
            # Tampilkan informasi GPS tambahan
            print(f"\n  📡 INFORMASI GPS TAMBAHAN:")
            if 'GPS GPSAltitudeRef' in tags:
                alt_ref = str(tags['GPS GPSAltitudeRef'])
                print(f"     • Referensi Altitude : {'Di bawah permukaan laut' if alt_ref == '1' else 'Di atas permukaan laut'}")
            
            if 'GPS GPSImgDirection' in tags:
                direction = tags['GPS GPSImgDirection']
                if hasattr(direction, 'num'):
                    dir_value = float(direction.num) / float(direction.den)
                    print(f"     • Arah Gambar       : {dir_value:.1f}°")
            
            if 'GPS GPSSpeed' in tags:
                speed = tags['GPS GPSSpeed']
                if hasattr(speed, 'num'):
                    speed_value = float(speed.num) / float(speed.den)
                    print(f"     • Kecepatan         : {speed_value:.1f} knot")
        
        else:
            print(f"  ❌ TIDAK ADA DATA GPS")
            print(f"  • Foto ini tidak mengandung informasi lokasi GPS")
        
        # ======================= DETEKSI EDITING SOFTWARE =======================
        print(f"\n🛠️  DETEKSI SOFTWARE EDITING:")
        print("-" * 80)
        
        editing_detection = detect_editing_software(tags, file_analysis)
        
        if editing_detection['detected_software']:
            print(f"  ✅ SOFTWARE EDITING TERDETEKSI:")
            for software in editing_detection['detected_software']:
                confidence_percent = software['confidence'] * 100
                print(f"  • {software['name']} ({confidence_percent:.1f}% confidence)")
                for evidence in software['evidence'][:2]:
                    print(f"    ↳ {evidence}")
                if 'forensic_notes' in software:
                    print(f"    ↳ Catatan Forensik: {software['forensic_notes']}")
        else:
            print(f"  • Tidak ada software editing yang terdeteksi secara eksplisit")
        
        # ======================= DETEKSI AI GENERATION =======================
        print(f"\n🤖 DETEKSI GENERASI AI:")
        print("-" * 80)
        
        if editing_detection.get('ai_generation_suspect'):
            ai_analysis = editing_detection.get('ai_analysis', {})
            confidence_percent = ai_analysis.get('confidence', 0) * 100
            
            print(f"  ⚠️  KECURIGAAN GENERASI AI: {confidence_percent:.1f}%")
            print(f"  • Kesimpulan: {ai_analysis.get('conclusion', 'Unknown')}")
            print(f"  • Level Risiko: {ai_analysis.get('risk_level', 'UNKNOWN')}")
            
            if ai_analysis.get('indicators'):
                print(f"  • Indikator yang ditemukan:")
                for indicator in ai_analysis['indicators'][:3]:
                    print(f"    ↳ {indicator}")
        else:
            print(f"  • Tidak ada indikasi gambar dihasilkan AI")
        
        # ======================= ANALISIS ANOMALI EDITING =======================
        print(f"\n🔍 ANALISIS ANOMALI EDITING:")
        print("-" * 80)
        
        if editing_detection.get('anomalies'):
            anomalies = editing_detection['anomalies']
            anomaly_conf = anomalies.get('overall_confidence', 0) * 100
            
            print(f"  • Confidence Anomali: {anomaly_conf:.1f}%")
            print(f"  • Interpretasi: {anomalies.get('interpretation', 'Unknown')}")
            
            if anomalies.get('metadata_inconsistencies'):
                print(f"  • Inconsistensi Metadata:")
                for inconsistency in anomalies['metadata_inconsistencies'][:2]:
                    print(f"    ↳ {inconsistency}")
            
            if anomalies.get('color_anomalies'):
                print(f"  • Anomali Warna:")
                for anomaly in anomalies['color_anomalies'][:2]:
                    print(f"    ↳ {anomaly}")
        
        # ======================= INFORMASI PERANGKAT DETAIL =======================
        print(f"\n📱 INFORMASI PERANGKAT KAMERA:")
        print("-" * 80)
        
        device_info_found = False
        
        if 'Image Make' in tags:
            print(f"  • Merek Kamera   : {tags['Image Make']}")
            device_info_found = True
        
        if 'Image Model' in tags:
            print(f"  • Model Kamera   : {tags['Image Model']}")
            device_info_found = True
        
        if 'EXIF BodySerialNumber' in tags:
            print(f"  • Serial Number  : {tags['EXIF BodySerialNumber']}")
            device_info_found = True
        
        if 'EXIF LensModel' in tags:
            print(f"  • Model Lensa    : {tags['EXIF LensModel']}")
            device_info_found = True
        
        if 'EXIF FocalLength' in tags:
            focal = tags['EXIF FocalLength']
            if hasattr(focal, 'num'):
                focal_value = float(focal.num) / float(focal.den)
                print(f"  • Focal Length   : {focal_value:.1f} mm")
                device_info_found = True
        
        if not device_info_found:
            print(f"  • Informasi perangkat terbatas atau tidak tersedia")
        
        # ======================= PENGATURAN KAMERA DETAIL =======================
        print(f"\n⚙️  PENGATURAN KAMERA SAAT PEMOTRETAN:")
        print("-" * 80)
        
        camera_settings_found = False
        
        # Aperture
        if 'EXIF FNumber' in tags:
            fnumber = tags['EXIF FNumber']
            if hasattr(fnumber, 'num'):
                aperture = float(fnumber.num) / float(fnumber.den)
                print(f"  • Aperture       : f/{aperture:.1f}")
                camera_settings_found = True
        
        # Shutter Speed
        if 'EXIF ExposureTime' in tags:
            exposure = tags['EXIF ExposureTime']
            if hasattr(exposure, 'num') and exposure.den != 0:
                shutter = float(exposure.num) / float(exposure.den)
                if shutter < 1:
                    print(f"  • Shutter Speed  : 1/{int(1/shutter)} detik")
                else:
                    print(f"  • Shutter Speed  : {shutter:.1f} detik")
                camera_settings_found = True
        
        # ISO
        if 'EXIF ISOSpeedRatings' in tags:
            print(f"  • ISO            : {tags['EXIF ISOSpeedRatings']}")
            camera_settings_found = True
        
        # White Balance
        if 'EXIF WhiteBalance' in tags:
            wb = str(tags['EXIF WhiteBalance'])
            wb_text = 'Auto' if wb == '0' else 'Manual' if wb == '1' else wb
            print(f"  • White Balance  : {wb_text}")
            camera_settings_found = True
        
        # Flash
        if 'EXIF Flash' in tags:
            flash = str(tags['EXIF Flash'])
            flash_text = 'Tidak menyala' if flash == '0' else 'Menyala' if flash == '1' else flash
            print(f"  • Flash          : {flash_text}")
            camera_settings_found = True
        
        if not camera_settings_found:
            print(f"  • Pengaturan kamera terbatas atau tidak tersedia")
        
        # ======================= INFORMASI WAKTU DETAIL =======================
        print(f"\n🕐 INFORMASI WAKTU DAN TANGGAL:")
        print("-" * 80)
        
        time_info_found = False
        
        if 'EXIF DateTimeOriginal' in tags:
            print(f"  • Waktu Pengambilan : {tags['EXIF DateTimeOriginal']}")
            time_info_found = True
        
        if 'EXIF DateTimeDigitized' in tags:
            print(f"  • Waktu Digitalisasi: {tags['EXIF DateTimeDigitized']}")
            time_info_found = True
        
        if 'Image DateTime' in tags:
            print(f"  • Waktu Modifikasi  : {tags['Image DateTime']}")
            time_info_found = True
        
        if 'GPS GPSDate' in tags and 'GPS GPSTimeStamp' in tags:
            gps_date = str(tags['GPS GPSDate'])
            gps_time = tags['GPS GPSTimeStamp'].values
            if len(gps_time) >= 3:
                hour = int(float(gps_time[0].num) / float(gps_time[0].den))
                minute = int(float(gps_time[1].num) / float(gps_time[1].den))
                second = int(float(gps_time[2].num) / float(gps_time[2].den))
                print(f"  • Waktu GPS        : {gps_date} {hour:02d}:{minute:02d}:{second:02d}")
                time_info_found = True
        
        if not time_info_found:
            print(f"  • Informasi waktu terbatas atau tidak tersedia")
        
        # ======================= INFORMASI FILE STRUCTURE =======================
        print(f"\n📡 INFRASTRUKTUR FILE:")
        print("-" * 80)
        
        if 'header_analysis' in file_analysis and 'jpeg_app_segments' in file_analysis['header_analysis']:
            segments = file_analysis['header_analysis']['jpeg_app_segments']
            print(f"  • JPEG APP Segments : {len(segments)} segments")
            for seg in segments[:3]:
                print(f"    ↳ {seg['hex']}")
        
        if 'header_analysis' in file_analysis and 'exif_header_detected' in file_analysis['header_analysis']:
            print(f"  • Header EXIF       : Ditemukan di byte {file_analysis['header_analysis']['exif_position']}")
        
        if 'anomalies' in file_analysis and file_analysis['anomalies']:
            print(f"  • Anomali File      : {len(file_analysis['anomalies'])} ditemukan")
            for anomaly in file_analysis['anomalies'][:2]:
                print(f"    ↳ {anomaly}")
        
        # ======================= KESIMPULAN DAN REKOMENDASI =======================
        print(f"\n🎯 KESIMPULAN FORENSIK:")
        print("-" * 80)
        
        conclusions = []
        
        # Kesimpulan berdasarkan analisis
        if metadata_stats.get('total_tags', 0) < 50:
            conclusions.append("• Metadata sangat minimal - kemungkinan telah di-strip atau dihapus")
        elif metadata_stats.get('total_tags', 0) > 150:
            conclusions.append("• Metadata sangat lengkap - kemungkinan foto asli/original")
        
        if metadata_stats.get('maker_note_tags', 0) > 50:
            conclusions.append(f"• Maker notes ekstensif ({metadata_stats['maker_note_tags']} tags) - indikasi foto dari kamera asli")
        
        if metadata_stats.get('gps_tags', 0) > 0 and gps_coords:
            conclusions.append("• Data GPS tersedia - lokasi fisik dapat ditelusuri")
        
        if editing_detection['detected_software']:
            top_software = max(editing_detection['detected_software'], 
                              key=lambda x: x['confidence'], 
                              default=None)
            if top_software:
                conclusions.append(f"• Kemungkinan diedit dengan: {top_software['name']} ({top_software['confidence']*100:.1f}% confidence)")
        
        if editing_detection.get('ai_generation_suspect'):
            ai_conf = editing_detection.get('ai_analysis', {}).get('confidence', 0) * 100
            if ai_conf > 60:
                conclusions.append(f"• TINGKAT TINGGI kemungkinan gambar dihasilkan AI ({ai_conf:.1f}%)")
        
        if editing_detection.get('anomalies', {}).get('overall_confidence', 0) > 0.6:
            conclusions.append("• Ada bukti editing/manipulasi yang signifikan")
        
        # Tampilkan semua kesimpulan
        if conclusions:
            for i, conclusion in enumerate(conclusions, 1):
                print(f"  {i}. {conclusion}")
        else:
            print(f"  • Tidak ada kesimpulan khusus - metadata tampak normal")
        
        # ======================= REKOMENDASI INVESTIGASI =======================
        print(f"\n💡 REKOMENDASI INVESTIGASI LANJUTAN:")
        print("-" * 80)
        
        recommendations = []
        
        # Rekomendasi berdasarkan temuan
        if metadata_stats.get('maker_note_tags', 0) > 30:
            recommendations.append("1. Analisis maker notes untuk device fingerprinting")
        
        if gps_coords:
            recommendations.append("2. Verifikasi lokasi GPS dengan sumber lain")
            recommendations.append("3. Analisis timeline berdasarkan data GPS")
        
        if editing_detection.get('ai_generation_suspect'):
            recommendations.append("4. Gunakan tool deteksi AI khusus untuk konfirmasi")
            recommendations.append("5. Analisis visual untuk artefak AI")
        
        if editing_detection['detected_software']:
            recommendations.append("6. Cari metadata spesifik software editing")
        
        if metadata_stats.get('hex_tags', 0) > 0:
            recommendations.append("7. Investigasi tag hex/custom untuk data tersembunyi")
        
        # Rekomendasi umum
        recommendations.append("8. Bandingkan dengan foto lain dari perangkat yang sama")
        recommendations.append("9. Lakukan reverse image search untuk cek originalitas")
        recommendations.append("10. Gunakan tool forensik seperti Autopsy atau FTK")
        
        # Tampilkan rekomendasi
        for i, rec in enumerate(recommendations[:10], 1):
            print(f"  {i}. {rec}")
        
        # ======================= RINGKASAN AKHIR =======================
        print(f"\n📋 RINGKASAN AKHIR:")
        print("-" * 80)
        
        print(f"  • Total Metadata       : {metadata_stats.get('total_tags', 0)} tag")
        print(f"  • Maker Notes          : {metadata_stats.get('maker_note_tags', 0)} tag")
        print(f"  • Camera Settings      : {metadata_stats.get('camera_tags', 0)} tag")
        print(f"  • Device Info          : {metadata_stats.get('device_tags', 0)} tag")
        print(f"  • Data GPS             : {metadata_stats.get('gps_tags', 0)} tag")
        
        if editing_detection['detected_software']:
            soft_names = [s['name'] for s in editing_detection['detected_software']]
            print(f"  • Software Terdeteksi  : {', '.join(soft_names[:2])}")
        
        if editing_detection.get('ai_generation_suspect'):
            ai_conf = editing_detection.get('ai_analysis', {}).get('confidence', 0) * 100
            print(f"  • AI Generation        : {ai_conf:.1f}% confidence")
        
        print(f"  • File Type            : {file_analysis.get('file_signature', {}).get('type', 'Unknown')}")
        print(f"  • File Size            : {file_analysis.get('basic_info', {}).get('size_formatted', 'Unknown')}")
        
        print(f"\n" + "=" * 120)
        print("✅ ANALISIS SELESAI - Semua output ditampilkan di layar")
        print("=" * 120)
        
    except Exception as e:
        print(f"\n❌ ERROR: {str(e)}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
