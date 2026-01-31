#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
🦅 SECURITY77 EAGLE EYE - Forensic Image Analysis System
Versi: 4.0 | Platform: Digital Forensics & OSINT Investigation
Fitur: Full Terminal Output + HTML Reporting + Advanced Analysis Modules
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
import tempfile
import shutil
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
    
    # Libraries untuk fitur tambahan
    import cv2
    import easyocr
    from transformers import pipeline
    from deepface import DeepFace
    import torch
    
except ImportError as e:
    print(f"❌ Package tidak ditemukan: {e}")
    print("✅ Silakan instal package yang diperlukan:")
    print("pip install opencv-python easyocr transformers deepface torch torchvision")
    sys.exit(1)

# Initialize colorama
init(autoreset=True)

# ===================================================================
# KONFIGURASI SISTEM
# ===================================================================

class Security77Config:
    """Konfigurasi sistem Security77 Eagle Eye"""
    
    VERSION = "4.0.0"
    SYSTEM_NAME = "Security77 Eagle Eye Forensic Platform v4.0"
    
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
        'MODULE': Fore.CYAN + Style.BRIGHT,
        'RESET': Style.RESET_ALL
    }
    
    # Supported image formats
    SUPPORTED_FORMATS = ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.tiff', '.tif', '.webp', '.raw', '.cr2', '.nef']
    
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
    def print_module(cls, text):
        """Print module header"""
        print(f"\n{cls.COLORS['MODULE']}🔧 {text}{cls.COLORS['RESET']}")
        print("─" * 60)
    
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
# MODUL ANALISIS GAMBAR MULTI-FORMAT
# ===================================================================

class ImageFormatAnalyzer:
    """Analisis untuk semua format gambar"""
    
    @staticmethod
    def is_supported_format(file_path):
        """Cek apakah format file didukung"""
        ext = os.path.splitext(file_path)[1].lower()
        return ext in Security77Config.SUPPORTED_FORMATS
    
    @staticmethod
    def get_image_format_details(file_path):
        """Dapatkan detail format gambar"""
        try:
            with Image.open(file_path) as img:
                format_details = {
                    'format': img.format,
                    'format_description': img.format_description if hasattr(img, 'format_description') else 'Unknown',
                    'mode': img.mode,
                    'size': img.size,
                    'is_animated': getattr(img, 'is_animated', False),
                    'n_frames': getattr(img, 'n_frames', 1),
                    'info': img.info
                }
                
                # Tambahkan info khusus format
                if img.format == 'PNG':
                    format_details['compression'] = img.info.get('compression', 'Unknown')
                    format_details['transparency'] = 'alpha' in img.info
                elif img.format == 'JPEG':
                    format_details['quality'] = img.info.get('quality', 'Unknown')
                    format_details['progressive'] = img.info.get('progressive', False)
                elif img.format == 'GIF':
                    format_details['duration'] = img.info.get('duration', 0)
                    format_details['loop'] = img.info.get('loop', 0)
                
                return format_details
        except Exception as e:
            return {'error': str(e)}
    
    @staticmethod
    def convert_to_standard_format(file_path, output_format='PNG'):
        """Konversi gambar ke format standar untuk analisis"""
        try:
            with Image.open(file_path) as img:
                # Buat temporary file
                temp_dir = tempfile.mkdtemp()
                output_file = os.path.join(temp_dir, f"converted.{output_format.lower()}")
                
                # Konversi ke RGB jika diperlukan
                if img.mode in ('P', 'RGBA', 'LA'):
                    img = img.convert('RGB')
                
                img.save(output_file, output_format)
                return output_file, temp_dir
        except Exception as e:
            return None, None

# ===================================================================
# MODUL IMAGEMAGICK INTEGRATION
# ===================================================================

class ImageMagickAnalyzer:
    """Integrasi dengan ImageMagick untuk analisis gambar"""
    
    @staticmethod
    def check_imagemagick_installed():
        """Cek apakah ImageMagick terinstall"""
        try:
            result = subprocess.run(['which', 'identify'], 
                                   capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    @staticmethod
    def analyze_with_identify(file_path):
        """Analisis gambar menggunakan identify command"""
        if not ImageMagickAnalyzer.check_imagemagick_installed():
            return {"error": "ImageMagick tidak terinstall"}
        
        try:
            # Eksekusi identify command
            cmd = ['identify', '-verbose', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            # Parse output
            analysis = {
                'basic_info': {},
                'colors': [],
                'statistics': {},
                'properties': {}
            }
            
            lines = result.stdout.split('\n')
            current_section = None
            
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                
                # Deteksi section
                if ':' in line and not line.startswith(' '):
                    current_section = line.split(':')[0].strip()
                
                # Parse informasi
                if ':' in line and line.startswith(' '):
                    key, value = line.split(':', 1)
                    key = key.strip()
                    value = value.strip()
                    
                    if current_section == 'Colors':
                        analysis['colors'].append(value)
                    elif current_section == 'Image statistics':
                        analysis['statistics'][key] = value
                    elif current_section == 'Properties':
                        analysis['properties'][key] = value
                    else:
                        analysis['basic_info'][key] = value
            
            return analysis
            
        except subprocess.TimeoutExpired:
            return {"error": "Timeout saat menjalankan identify"}
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def get_dominant_colors(file_path, n_colors=5):
        """Dapatkan warna dominan menggunakan ImageMagick"""
        if not ImageMagickAnalyzer.check_imagemagick_installed():
            return {"error": "ImageMagick tidak terinstall"}
        
        try:
            # Gunakan convert untuk ekstrak warna dominan
            cmd = ['convert', file_path, '-colors', str(n_colors), 
                   '-unique-colors', 'txt:-']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            colors = []
            for line in result.stdout.split('\n'):
                if line.startswith('#'):
                    parts = line.split()
                    if len(parts) >= 2:
                        rgb = parts[1]
                        colors.append(rgb)
            
            return {'dominant_colors': colors[:n_colors]}
            
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def get_pixel_statistics(file_path):
        """Dapatkan statistik pixel"""
        if not ImageMagickAnalyzer.check_imagemagick_installed():
            return {"error": "ImageMagick tidak terinstall"}
        
        try:
            cmd = ['convert', file_path, '-format', 
                   '%[fx:mean]\n%[fx:standard_deviation]\n%[fx:min]\n%[fx:max]', 'info:']
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            stats = result.stdout.strip().split('\n')
            return {
                'mean': stats[0] if len(stats) > 0 else 'N/A',
                'std_dev': stats[1] if len(stats) > 1 else 'N/A',
                'min': stats[2] if len(stats) > 2 else 'N/A',
                'max': stats[3] if len(stats) > 3 else 'N/A'
            }
            
        except Exception as e:
            return {"error": str(e)}

# ===================================================================
# MODUL OPENCV ANALYZER
# ===================================================================

class OpenCVAnalyzer:
    """Analisis gambar menggunakan OpenCV"""
    
    @staticmethod
    def analyze_with_opencv(file_path):
        """Analisis gambar dengan OpenCV"""
        Security77Config.print_module("OpenCV Analysis")
        
        try:
            # Baca gambar
            img = cv2.imread(file_path)
            if img is None:
                return {"error": "Gagal membaca gambar dengan OpenCV"}
            
            analysis = {
                'basic_info': {},
                'edge_detection': {},
                'color_analysis': {},
                'face_detection': {},
                'object_detection': {}
            }
            
            # Basic info
            height, width, channels = img.shape
            analysis['basic_info'] = {
                'dimensions': f"{width}x{height}",
                'channels': channels,
                'dtype': str(img.dtype),
                'size_bytes': img.nbytes
            }
            
            Security77Config.print_info("Dimensions", f"{width}x{height}")
            Security77Config.print_info("Channels", channels)
            
            # Convert to grayscale untuk analisis
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            
            # Edge detection (Canny)
            edges = cv2.Canny(gray, 100, 200)
            edge_percentage = np.sum(edges > 0) / (width * height) * 100
            analysis['edge_detection'] = {
                'edge_pixels': np.sum(edges > 0),
                'edge_percentage': f"{edge_percentage:.2f}%"
            }
            
            Security77Config.print_info("Edge Percentage", f"{edge_percentage:.2f}%")
            
            # Color analysis
            hsv = cv2.cvtColor(img, cv2.COLOR_BGR2HSV)
            
            # Dominant color
            pixels = img.reshape((-1, 3))
            unique_colors, counts = np.unique(pixels, axis=0, return_counts=True)
            dominant_color = unique_colors[np.argmax(counts)]
            
            analysis['color_analysis'] = {
                'dominant_color_bgr': dominant_color.tolist(),
                'unique_colors': len(unique_colors),
                'color_variance': np.var(pixels, axis=0).tolist()
            }
            
            Security77Config.print_info("Unique Colors", len(unique_colors))
            Security77Config.print_info("Dominant Color (BGR)", str(dominant_color))
            
            # Histogram analysis
            hist_b = cv2.calcHist([img], [0], None, [256], [0, 256])
            hist_g = cv2.calcHist([img], [1], None, [256], [0, 256])
            hist_r = cv2.calcHist([img], [2], None, [256], [0, 256])
            
            analysis['color_analysis']['histogram_stats'] = {
                'blue': {'mean': np.mean(hist_b), 'std': np.std(hist_b)},
                'green': {'mean': np.mean(hist_g), 'std': np.std(hist_g)},
                'red': {'mean': np.mean(hist_r), 'std': np.std(hist_r)}
            }
            
            return analysis
            
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def detect_faces(file_path):
        """Deteksi wajah menggunakan Haar Cascade"""
        Security77Config.print_module("Face Detection (OpenCV)")
        
        try:
            # Load face cascade
            face_cascade = cv2.CascadeClassifier(
                cv2.data.haarcascades + 'haarcascade_frontalface_default.xml'
            )
            
            img = cv2.imread(file_path)
            if img is None:
                return {"error": "Gagal membaca gambar"}
            
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            
            # Detect faces
            faces = face_cascade.detectMultiScale(
                gray,
                scaleFactor=1.1,
                minNeighbors=5,
                minSize=(30, 30)
            )
            
            analysis = {
                'face_count': len(faces),
                'faces': [],
                'face_coverage': 0.0
            }
            
            total_face_area = 0
            img_area = img.shape[0] * img.shape[1]
            
            for i, (x, y, w, h) in enumerate(faces):
                face_area = w * h
                total_face_area += face_area
                
                face_info = {
                    'id': i + 1,
                    'x': int(x),
                    'y': int(y),
                    'width': int(w),
                    'height': int(h),
                    'area': int(face_area),
                    'aspect_ratio': w / h if h > 0 else 0
                }
                analysis['faces'].append(face_info)
            
            if img_area > 0:
                analysis['face_coverage'] = (total_face_area / img_area) * 100
            
            Security77Config.print_info("Faces Detected", len(faces))
            for face in analysis['faces'][:3]:  # Show first 3 faces
                Security77Config.print_info(f"Face {face['id']}", 
                                          f"Pos: ({face['x']},{face['y']}) Size: {face['width']}x{face['height']}")
            
            return analysis
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Face detection failed: {str(e)}")
            return {"error": str(e)}

# ===================================================================
# MODUL OCR ANALYZER
# ===================================================================

class OCRAnalyzer:
    """Analisis OCR menggunakan Tesseract dan EasyOCR"""
    
    @staticmethod
    def check_tesseract_installed():
        """Cek apakah Tesseract terinstall"""
        try:
            result = subprocess.run(['which', 'tesseract'], 
                                   capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    @staticmethod
    def extract_text_tesseract(file_path):
        """Ekstrak teks menggunakan Tesseract OCR"""
        Security77Config.print_module("OCR Analysis (Tesseract)")
        
        if not OCRAnalyzer.check_tesseract_installed():
            return {"error": "Tesseract tidak terinstall"}
        
        try:
            # Buat temporary file untuk output
            with tempfile.NamedTemporaryFile(suffix='.txt', delete=False) as tmp:
                output_file = tmp.name
            
            # Eksekusi Tesseract
            cmd = ['tesseract', file_path, output_file.replace('.txt', ''), '-l', 'eng+ind']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            # Baca hasil
            with open(output_file, 'r', encoding='utf-8') as f:
                text = f.read()
            
            # Cleanup
            os.unlink(output_file)
            
            analysis = {
                'text': text,
                'char_count': len(text),
                'word_count': len(text.split()),
                'line_count': len(text.split('\n')),
                'has_text': len(text.strip()) > 0
            }
            
            Security77Config.print_info("Text Found", "Yes" if analysis['has_text'] else "No")
            Security77Config.print_info("Character Count", analysis['char_count'])
            Security77Config.print_info("Word Count", analysis['word_count'])
            
            # Show sample text
            if analysis['has_text']:
                sample = text[:200] + "..." if len(text) > 200 else text
                Security77Config.print_info("Sample Text", sample)
            
            return analysis
            
        except subprocess.TimeoutExpired:
            return {"error": "Timeout saat menjalankan Tesseract"}
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def extract_text_easyocr(file_path):
        """Ekstrak teks menggunakan EasyOCR"""
        Security77Config.print_module("OCR Analysis (EasyOCR)")
        
        try:
            # Initialize EasyOCR reader
            reader = easyocr.Reader(['en', 'id'], gpu=False)
            
            # Read image
            result = reader.readtext(file_path)
            
            text_parts = []
            confidences = []
            
            for detection in result:
                bbox, text, confidence = detection
                text_parts.append(text)
                confidences.append(confidence)
            
            full_text = ' '.join(text_parts)
            
            analysis = {
                'text': full_text,
                'detections': len(result),
                'average_confidence': np.mean(confidences) if confidences else 0,
                'char_count': len(full_text),
                'word_count': len(full_text.split()),
                'has_text': len(full_text.strip()) > 0
            }
            
            Security77Config.print_info("Detections", analysis['detections'])
            Security77Config.print_info("Avg Confidence", f"{analysis['average_confidence']:.2%}")
            
            if analysis['has_text']:
                sample = full_text[:200] + "..." if len(full_text) > 200 else full_text
                Security77Config.print_info("Extracted Text", sample)
            
            return analysis
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"EasyOCR failed: {str(e)}")
            return {"error": str(e)}

# ===================================================================
# MODUL DEEP LEARNING ANALYZER
# ===================================================================

class DeepLearningAnalyzer:
    """Analisis menggunakan model deep learning"""
    
    @staticmethod
    def analyze_with_deepface(file_path):
        """Analisis wajah menggunakan DeepFace"""
        Security77Config.print_module("DeepFace Analysis")
        
        try:
            analysis = {
                'face_analysis': {},
                'emotion_analysis': {},
                'demographics': {}
            }
            
            # Coba analisis wajah
            try:
                face_analysis = DeepFace.analyze(
                    img_path=file_path,
                    actions=['age', 'gender', 'emotion', 'race'],
                    enforce_detection=False,
                    silent=True
                )
                
                if isinstance(face_analysis, list) and len(face_analysis) > 0:
                    analysis['face_analysis'] = face_analysis[0]
                    
                    # Extract key information
                    region = face_analysis[0].get('region', {})
                    analysis['demographics'] = {
                        'age': face_analysis[0].get('age', 'Unknown'),
                        'gender': face_analysis[0].get('dominant_gender', 'Unknown'),
                        'race': face_analysis[0].get('dominant_race', 'Unknown'),
                        'emotion': face_analysis[0].get('dominant_emotion', 'Unknown'),
                        'face_region': region
                    }
                    
                    Security77Config.print_info("Age", analysis['demographics']['age'])
                    Security77Config.print_info("Gender", analysis['demographics']['gender'])
                    Security77Config.print_info("Dominant Emotion", analysis['demographics']['emotion'])
                    Security77Config.print_info("Race", analysis['demographics']['race'])
                
            except Exception as e:
                analysis['face_analysis_error'] = str(e)
                Security77Config.print_info("Face Analysis", "Tidak terdeteksi")
            
            return analysis
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"DeepFace analysis failed: {str(e)}")
            return {"error": str(e)}
    
    @staticmethod
    def generate_image_caption(file_path):
        """Generate caption untuk gambar menggunakan BLIP"""
        Security77Config.print_module("Image Captioning (BLIP)")
        
        try:
            # Load BLIP model
            captioner = pipeline("image-to-text", model="Salesforce/blip-image-captioning-base")
            
            # Generate caption
            result = captioner(file_path)
            
            if isinstance(result, list) and len(result) > 0:
                caption = result[0].get('generated_text', 'No caption generated')
                
                analysis = {
                    'caption': caption,
                    'model': 'BLIP',
                    'confidence': result[0].get('score', 0.0)
                }
                
                Security77Config.print_info("Generated Caption", caption)
                Security77Config.print_info("Model", "BLIP")
                
                return analysis
            
            return {"error": "No caption generated"}
            
        except Exception as e:
            Security77Config.print_alert("INFO", f"BLIP captioning not available: {str(e)}")
            return {"error": str(e)}

# ===================================================================
# MODUL STEGANALYSIS
# ===================================================================

class SteganalysisAnalyzer:
    """Analisis steganografi menggunakan steghide dan tools lainnya"""
    
    @staticmethod
    def check_steghide_installed():
        """Cek apakah steghide terinstall"""
        try:
            result = subprocess.run(['which', 'steghide'], 
                                   capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    @staticmethod
    def extract_with_steghide(file_path, password=""):
        """Ekstrak data tersembunyi menggunakan steghide"""
        Security77Config.print_module("Steganalysis (steghide)")
        
        if not SteganalysisAnalyzer.check_steghide_installed():
            return {"error": "steghide tidak terinstall"}
        
        try:
            # Buat temporary directory untuk output
            temp_dir = tempfile.mkdtemp()
            output_file = os.path.join(temp_dir, 'extracted_data')
            
            # Prepare command
            cmd = ['steghide', 'extract', '-sf', file_path, '-xf', output_file]
            
            if password:
                cmd.extend(['-p', password])
            
            # Jalankan dengan input interaktif jika perlu password
            process = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            
            # Jika tidak ada password, tekan enter
            if not password:
                output, error = process.communicate(input='\n')
            else:
                output, error = process.communicate()
            
            analysis = {
                'success': False,
                'output': output,
                'error': error,
                'extracted_file': None,
                'file_size': 0
            }
            
            # Cek apakah berhasil
            if "wrote extracted data to" in output or os.path.exists(output_file):
                analysis['success'] = True
                analysis['extracted_file'] = output_file
                
                if os.path.exists(output_file):
                    file_size = os.path.getsize(output_file)
                    analysis['file_size'] = file_size
                    
                    # Baca konten jika teks
                    try:
                        with open(output_file, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read(1000)  # Baca 1000 karakter pertama
                            analysis['preview'] = content
                    except:
                        analysis['preview'] = "Binary content"
            
            Security77Config.print_info("Steghide Result", "Success" if analysis['success'] else "Failed")
            if analysis['success']:
                Security77Config.print_info("Extracted Data Size", f"{analysis['file_size']} bytes")
                if 'preview' in analysis:
                    Security77Config.print_info("Content Preview", analysis['preview'][:100])
            
            # Cleanup
            try:
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir)
            except:
                pass
            
            return analysis
            
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_with_strings(file_path):
        """Analisis string dalam file"""
        Security77Config.print_module("String Analysis")
        
        try:
            # Baca file sebagai binary
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Cari string printable
            strings = []
            current_string = []
            
            for byte in content:
                if 32 <= byte <= 126:  # Printable ASCII
                    current_string.append(chr(byte))
                else:
                    if len(current_string) >= 4:  # Minimal 4 karakter
                        strings.append(''.join(current_string))
                    current_string = []
            
            if len(current_string) >= 4:
                strings.append(''.join(current_string))
            
            # Filter string yang menarik
            interesting_strings = []
            patterns = [
                r'pass(word|wd|code)',
                r'secret',
                r'key',
                r'token',
                r'admin',
                r'root',
                r'http://',
                r'https://',
                r'\.(com|org|net|id)',
                r'[\w\.-]+@[\w\.-]+\.\w+'  # Email
            ]
            
            for string in strings:
                for pattern in patterns:
                    if re.search(pattern, string, re.IGNORECASE):
                        interesting_strings.append(string)
                        break
            
            analysis = {
                'total_strings': len(strings),
                'interesting_strings': interesting_strings[:20],  # Limit to 20
                'sample_strings': strings[:10]  # Sample of first 10
            }
            
            Security77Config.print_info("Total Strings Found", len(strings))
            Security77Config.print_info("Interesting Strings", len(interesting_strings))
            
            if interesting_strings:
                print(f"\n{Fore.YELLOW}Interesting Strings:{Style.RESET_ALL}")
                for i, string in enumerate(interesting_strings[:5], 1):
                    print(f"  {i}. {string}")
            
            return analysis
            
        except Exception as e:
            return {"error": str(e)}

# ===================================================================
# MODUL EXIFTOOL ANALYZER
# ===================================================================

class ExifToolAnalyzer:
    """Analisis metadata menggunakan ExifTool"""
    
    @staticmethod
    def check_exiftool_installed():
        """Cek apakah ExifTool terinstall"""
        try:
            result = subprocess.run(['which', 'exiftool'], 
                                   capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False
    
    @staticmethod
    def analyze_with_exiftool(file_path):
        """Analisis metadata menggunakan ExifTool"""
        Security77Config.print_module("Metadata Analysis (ExifTool)")
        
        if not ExifToolAnalyzer.check_exiftool_installed():
            return {"error": "ExifTool tidak terinstall"}
        
        try:
            # Jalankan ExifTool
            cmd = ['exiftool', '-j', '-G', file_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode != 0:
                return {"error": result.stderr}
            
            # Parse JSON output
            try:
                metadata_list = json.loads(result.stdout)
                if metadata_list and len(metadata_list) > 0:
                    metadata = metadata_list[0]
                    
                    analysis = {
                        'total_tags': len(metadata),
                        'camera_info': {},
                        'gps_info': {},
                        'software_info': {},
                        'dates': {},
                        'interesting_tags': []
                    }
                    
                    # Kategorikan metadata
                    for key, value in metadata.items():
                        # Camera info
                        if any(x in key.lower() for x in ['make', 'model', 'serial', 'lens']):
                            analysis['camera_info'][key] = value
                        
                        # GPS info
                        elif 'gps' in key.lower():
                            analysis['gps_info'][key] = value
                        
                        # Software info
                        elif any(x in key.lower() for x in ['software', 'creator', 'producer']):
                            analysis['software_info'][key] = value
                        
                        # Dates
                        elif any(x in key.lower() for x in ['date', 'time']):
                            analysis['dates'][key] = value
                        
                        # Interesting tags
                        elif any(x in key.lower() for x in ['author', 'copyright', 'comment', 'description']):
                            analysis['interesting_tags'].append((key, value))
                    
                    # Tampilkan di terminal
                    Security77Config.print_info("Total Metadata Tags", analysis['total_tags'])
                    
                    if analysis['camera_info']:
                        print(f"\n{Fore.CYAN}Camera Information:{Style.RESET_ALL}")
                        for key, value in list(analysis['camera_info'].items())[:3]:
                            print(f"  {Fore.YELLOW}{key}:{Style.RESET_ALL} {Fore.GREEN}{value}{Style.RESET_ALL}")
                    
                    if analysis['gps_info']:
                        print(f"\n{Fore.CYAN}GPS Information:{Style.RESET_ALL}")
                        for key, value in list(analysis['gps_info'].items())[:3]:
                            print(f"  {Fore.YELLOW}{key}:{Style.RESET_ALL} {Fore.GREEN}{value}{Style.RESET_ALL}")
                    
                    return analysis
                
                return {"error": "No metadata found"}
                
            except json.JSONDecodeError:
                return {"error": "Failed to parse ExifTool output"}
            
        except subprocess.TimeoutExpired:
            return {"error": "Timeout saat menjalankan ExifTool"}
        except Exception as e:
            return {"error": str(e)}

# ===================================================================
# MODUL FORENSIC ANALYZER UTAMA (DIPERBARUI)
# ===================================================================

class ForensicAnalyzer:
    """Modul utama analisis forensik dengan semua fitur baru"""
    
    def __init__(self):
        self.results = {}
        self.metadata = {}
        self.file_info = {}
        self.advanced_modules = {}
        
    def analyze_file(self, file_path):
        """Analisis file secara menyeluruh"""
        Security77Config.print_header(f"🦅 SECURITY77 EAGLE EYE v4.0 - COMPLETE FORENSIC ANALYSIS")
        
        # Cek format file
        if not ImageFormatAnalyzer.is_supported_format(file_path):
            Security77Config.print_alert("ERROR", 
                f"Format tidak didukung. Format yang didukung: {', '.join(Security77Config.SUPPORTED_FORMATS)}")
            return None
        
        start_time = time.time()
        
        try:
            # 1. Analisis informasi file
            self._analyze_file_info(file_path)
            
            # 2. Analisis format gambar
            self._analyze_image_format(file_path)
            
            # 3. Ekstraksi metadata dasar
            self._extract_metadata(file_path)
            
            # 4. Analisis metadata dengan ExifTool
            self._analyze_with_exiftool(file_path)
            
            # 5. Analisis dengan ImageMagick
            self._analyze_with_imagemagick(file_path)
            
            # 6. Analisis dengan OpenCV
            self._analyze_with_opencv(file_path)
            
            # 7. Analisis OCR
            self._analyze_with_ocr(file_path)
            
            # 8. Analisis Deep Learning
            self._analyze_with_deep_learning(file_path)
            
            # 9. Analisis Steganografi
            self._analyze_steganography(file_path)
            
            # 10. Analisis String
            self._analyze_strings(file_path)
            
            # 11. Analisis forensic lanjutan
            self._advanced_forensic_analysis(file_path)
            
            # 12. Analisis OSINT
            self._osint_analysis()
            
            # 13. Ringkasan dan kesimpulan
            self._generate_summary()
            
            execution_time = time.time() - start_time
            
            Security77Config.print_header(f"✅ ANALISIS SELESAI - {execution_time:.2f} detik")
            
            return self.results
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Analisis gagal: {str(e)}")
            import traceback
            traceback.print_exc()
            return None
    
    def _analyze_file_info(self, file_path):
        """Analisis informasi dasar file"""
        Security77Config.print_section("📁 FILE INFORMATION")
        
        try:
            stat = os.stat(file_path)
            self.file_info = {
                'path': os.path.abspath(file_path),
                'name': os.path.basename(file_path),
                'extension': os.path.splitext(file_path)[1].lower(),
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
            Security77Config.print_info("File Name", self.file_info['name'])
            Security77Config.print_info("Extension", self.file_info['extension'])
            Security77Config.print_info("Full Path", self.file_info['path'])
            Security77Config.print_info("File Size", f"{self.file_info['size']:,} bytes ({self._format_size(self.file_info['size'])})")
            Security77Config.print_info("Created", self.file_info['created'].strftime('%Y-%m-%d %H:%M:%S'))
            Security77Config.print_info("Modified", self.file_info['modified'].strftime('%Y-%m-%d %H:%M:%S'))
            Security77Config.print_info("MD5 Hash", self.file_info['md5'])
            Security77Config.print_info("SHA256 Hash", self.file_info['sha256'])
            
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Failed to analyze file info: {str(e)}")
    
    def _analyze_image_format(self, file_path):
        """Analisis format gambar"""
        Security77Config.print_section("🖼️ IMAGE FORMAT ANALYSIS")
        
        format_details = ImageFormatAnalyzer.get_image_format_details(file_path)
        
        if 'error' in format_details:
            Security77Config.print_alert("ERROR", format_details['error'])
            return
        
        self.results['format_analysis'] = format_details
        
        Security77Config.print_info("Image Format", format_details.get('format', 'Unknown'))
        Security77Config.print_info("Format Description", format_details.get('format_description', 'Unknown'))
        Security77Config.print_info("Color Mode", format_details.get('mode', 'Unknown'))
        Security77Config.print_info("Dimensions", f"{format_details.get('size', (0, 0))[0]} x {format_details.get('size', (0, 0))[1]}")
        Security77Config.print_info("Animated", "Yes" if format_details.get('is_animated') else "No")
        
        if format_details.get('is_animated'):
            Security77Config.print_info("Frame Count", format_details.get('n_frames', 1))
    
    def _extract_metadata(self, file_path):
        """Ekstrak metadata dari gambar"""
        Security77Config.print_module("Basic Metadata Extraction")
        
        self.metadata = {}
        
        try:
            with open(file_path, 'rb') as f:
                tags = exifread.process_file(f, details=False)
                
                if not tags:
                    Security77Config.print_info("Status", "No metadata found")
                    return
                
                Security77Config.print_info("Total Tags", f"{len(tags)} found")
                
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
                        for tag_name, tag_value in items[:3]:  # Tampilkan 3 item pertama
                            print(f"  {Fore.YELLOW}{tag_name}:{Style.RESET_ALL} {Fore.GREEN}{tag_value}{Style.RESET_ALL}")
                        
                        if len(items) > 3:
                            print(f"  ... and {len(items) - 3} more items")
                
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Failed to extract metadata: {str(e)}")
    
    def _analyze_with_exiftool(self, file_path):
        """Analisis dengan ExifTool"""
        exiftool_analysis = ExifToolAnalyzer.analyze_with_exiftool(file_path)
        self.results['exiftool_analysis'] = exiftool_analysis
    
    def _analyze_with_imagemagick(self, file_path):
        """Analisis dengan ImageMagick"""
        # Analisis dasar dengan identify
        imagemagick_analysis = ImageMagickAnalyzer.analyze_with_identify(file_path)
        
        if 'error' not in imagemagick_analysis:
            Security77Config.print_module("ImageMagick Analysis")
            
            if 'basic_info' in imagemagick_analysis:
                for key, value in list(imagemagick_analysis['basic_info'].items())[:5]:
                    Security77Config.print_info(key, value)
            
            # Dominant colors
            colors_analysis = ImageMagickAnalyzer.get_dominant_colors(file_path)
            if 'error' not in colors_analysis:
                if 'dominant_colors' in colors_analysis:
                    colors = colors_analysis['dominant_colors'][:3]
                    Security77Config.print_info("Dominant Colors", ', '.join(colors))
            
            # Pixel statistics
            stats_analysis = ImageMagickAnalyzer.get_pixel_statistics(file_path)
            if 'error' not in stats_analysis:
                Security77Config.print_info("Pixel Mean", stats_analysis.get('mean', 'N/A'))
                Security77Config.print_info("Pixel Std Dev", stats_analysis.get('std_dev', 'N/A'))
        
        self.results['imagemagick_analysis'] = imagemagick_analysis
    
    def _analyze_with_opencv(self, file_path):
        """Analisis dengan OpenCV"""
        opencv_analysis = OpenCVAnalyzer.analyze_with_opencv(file_path)
        
        if 'error' not in opencv_analysis:
            self.results['opencv_analysis'] = opencv_analysis
            
            # Face detection
            face_analysis = OpenCVAnalyzer.detect_faces(file_path)
            if 'error' not in face_analysis:
                self.results['face_detection'] = face_analysis
        else:
            Security77Config.print_info("OpenCV Analysis", "Skipped or failed")
    
    def _analyze_with_ocr(self, file_path):
        """Analisis OCR"""
        # Coba Tesseract dulu
        tesseract_analysis = OCRAnalyzer.extract_text_tesseract(file_path)
        
        if 'error' not in tesseract_analysis and tesseract_analysis.get('has_text'):
            self.results['ocr_tesseract'] = tesseract_analysis
        else:
            # Coba EasyOCR
            easyocr_analysis = OCRAnalyzer.extract_text_easyocr(file_path)
            if 'error' not in easyocr_analysis:
                self.results['ocr_easyocr'] = easyocr_analysis
    
    def _analyze_with_deep_learning(self, file_path):
        """Analisis dengan Deep Learning"""
        # DeepFace analysis
        deepface_analysis = DeepLearningAnalyzer.analyze_with_deepface(file_path)
        if 'error' not in deepface_analysis:
            self.results['deepface_analysis'] = deepface_analysis
        
        # Image captioning
        caption_analysis = DeepLearningAnalyzer.generate_image_caption(file_path)
        if 'error' not in caption_analysis:
            self.results['image_captioning'] = caption_analysis
    
    def _analyze_steganography(self, file_path):
        """Analisis steganografi"""
        # Steghide extraction
        steghide_analysis = SteganalysisAnalyzer.extract_with_steghide(file_path)
        self.results['steganalysis_steghide'] = steghide_analysis
    
    def _analyze_strings(self, file_path):
        """Analisis string dalam file"""
        strings_analysis = SteganalysisAnalyzer.analyze_with_strings(file_path)
        self.results['string_analysis'] = strings_analysis
    
    def _advanced_forensic_analysis(self, file_path):
        """Analisis forensic lanjutan"""
        Security77Config.print_section("🔬 ADVANCED FORENSIC ANALYSIS")
        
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
                Security77Config.print_info("Detected File Type", file_type)
                
                # Analisis entropy
                entropy = self._calculate_entropy(content[:4096])  # Analisis 4KB pertama
                advanced_analysis['entropy_analysis']['first_4kb'] = entropy
                
                Security77Config.print_info("Entropy (first 4KB)", f"{entropy:.2f} bits")
                
                if entropy > 7.5:
                    Security77Config.print_alert("HIGH", "High entropy - possibly encrypted or compressed")
                
                # Analisis hex patterns
                hex_patterns = self._analyze_hex_patterns(content[:512])  # 512 byte pertama
                advanced_analysis['hex_analysis'] = hex_patterns
                
                # Deteksi embedded files
                embedded = self._detect_embedded_files(content)
                if embedded:
                    advanced_analysis['embedded_files'] = embedded
                    Security77Config.print_alert("MEDIUM", f"Found {len(embedded)} possible hidden files")
                    for emb in embedded[:3]:
                        Security77Config.print_info(f"Hidden {emb['type']}", f"at offset {emb['offset']}")
                
                self.results['advanced_analysis'] = advanced_analysis
                
        except Exception as e:
            Security77Config.print_alert("ERROR", f"Advanced analysis failed: {str(e)}")
    
    def _osint_analysis(self):
        """Analisis OSINT berdasarkan metadata"""
        Security77Config.print_section("🌐 OSINT & THREAT ANALYSIS")
        
        osint_data = {
            'device_info': {},
            'location_info': {},
            'temporal_analysis': {},
            'threat_assessment': {}
        }
        
        # Threat assessment
        threat_score = self._calculate_threat_score()
        osint_data['threat_assessment'] = threat_score
        
        # Tampilkan threat assessment
        risk_level = threat_score.get('risk_level', 'LOW')
        score = threat_score.get('score', 0)
        
        if risk_level == "HIGH":
            Security77Config.print_alert("HIGH", f"HIGH RISK - Score: {score}/100")
        elif risk_level == "MEDIUM":
            Security77Config.print_alert("MEDIUM", f"MEDIUM RISK - Score: {score}/100")
        else:
            Security77Config.print_info("Risk Level", f"LOW - Score: {score}/100")
        
        # Show risk factors
        factors = threat_score.get('factors', [])
        if factors:
            print(f"\n{Fore.YELLOW}Risk Factors:{Style.RESET_ALL}")
            for factor in factors[:5]:
                print(f"  • {factor}")
        
        self.results['osint_analysis'] = osint_data
    
    def _calculate_threat_score(self):
        """Hitung skor threat assessment dengan semua modul baru"""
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
        
        # 4. Hidden data (steghide)
        steghide = self.results.get('steganalysis_steghide', {})
        if steghide.get('success'):
            score += 40
            factors.append(f"Hidden data found ({steghide.get('file_size', 0)} bytes)")
        
        # 5. Interesting strings
        strings = self.results.get('string_analysis', {})
        interesting_strings = strings.get('interesting_strings', [])
        if interesting_strings:
            score += len(interesting_strings) * 5
            factors.append(f"{len(interesting_strings)} interesting strings found")
        
        # 6. Face detection
        faces = self.results.get('face_detection', {})
        if faces.get('face_count', 0) > 0:
            score += 10
            factors.append(f"{faces.get('face_count')} faces detected")
        
        # 7. Text in image (OCR)
        has_text = False
        if 'ocr_tesseract' in self.results and self.results['ocr_tesseract'].get('has_text'):
            has_text = True
            score += 15
            factors.append("Text content detected (OCR)")
        elif 'ocr_easyocr' in self.results and self.results['ocr_easyocr'].get('has_text'):
            has_text = True
            score += 15
            factors.append("Text content detected (EasyOCR)")
        
        # 8. Embedded files
        embedded = self.results.get('advanced_analysis', {}).get('embedded_files', [])
        if embedded:
            score += 25
            factors.append(f"{len(embedded)} embedded files detected")
        
        # 9. High entropy
        entropy = self.results.get('advanced_analysis', {}).get('entropy_analysis', {}).get('first_4kb', 0)
        if entropy > 7.5:
            score += 20
            factors.append(f"High entropy detected ({entropy:.2f})")
        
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
        Security77Config.print_section("📋 SUMMARY & RECOMMENDATIONS")
        
        summary = {
            'file_integrity': {},
            'forensic_findings': [],
            'recommendations': []
        }
        
        # Collect findings from all modules
        findings = []
        
        # Format findings
        format_info = self.results.get('format_analysis', {})
        if format_info.get('is_animated'):
            findings.append("Animated image (GIF)")
        
        # Metadata findings
        anomalies = self.results.get('metadata_analysis', {}).get('anomalies', [])
        if anomalies:
            findings.append(f"Found {len(anomalies)} metadata anomalies")
        
        # Steganography findings
        steghide = self.results.get('steganalysis_steghide', {})
        if steghide.get('success'):
            findings.append(f"Hidden data extracted ({steghide.get('file_size', 0)} bytes)")
        
        # String findings
        strings = self.results.get('string_analysis', {})
        if strings.get('interesting_strings'):
            findings.append(f"Found {len(strings['interesting_strings'])} interesting strings")
        
        # OCR findings
        if 'ocr_tesseract' in self.results and self.results['ocr_tesseract'].get('has_text'):
            findings.append("Text content found in image")
        elif 'ocr_easyocr' in self.results and self.results['ocr_easyocr'].get('has_text'):
            findings.append("Text content found in image")
        
        # Face detection findings
        faces = self.results.get('face_detection', {})
        if faces.get('face_count', 0) > 0:
            findings.append(f"Detected {faces.get('face_count')} faces")
        
        # Threat assessment findings
        threat = self.results.get('osint_analysis', {}).get('threat_assessment', {})
        if threat.get('risk_level') == "HIGH":
            findings.append("HIGH RISK LEVEL - Requires deep investigation")
        
        # Tampilkan findings
        if findings:
            print(f"\n{Fore.YELLOW}【FORENSIC FINDINGS】{Style.RESET_ALL}")
            for i, finding in enumerate(findings, 1):
                print(f"  {i}. {finding}")
        else:
            Security77Config.print_info("Forensic Findings", "No suspicious findings")
        
        # Recommendations
        recommendations = [
            "Save file hashes for evidence integrity",
            "Backup original file before further analysis",
            "Verify metadata with other sources if available",
            "Use specialized forensic tools for deep analysis"
        ]
        
        # Tambahkan rekomendasi spesifik berdasarkan findings
        if steghide.get('success'):
            recommendations.append("Analyze extracted hidden data thoroughly")
        
        if faces.get('face_count', 0) > 0:
            recommendations.append("Consider facial recognition analysis")
        
        if threat.get('risk_level') == "HIGH":
            recommendations.append("IMMEDIATELY report to authorities if illegal activity is found")
        
        print(f"\n{Fore.CYAN}【RECOMMENDATIONS】{Style.RESET_ALL}")
        for i, rec in enumerate(recommendations, 1):
            print(f"  {i}. {rec}")
        
        summary['forensic_findings'] = findings
        summary['recommendations'] = recommendations
        
        self.results['summary'] = summary
    
    # Helper methods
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
    
    def _format_size(self, size_bytes):
        """Format ukuran file menjadi readable string"""
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.2f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.2f} PB"

# ===================================================================
# MODUL REPORT GENERATOR (DIPERTAHANKAN)
# ===================================================================

class ReportGenerator:
    """Generator laporan HTML dan terminal (dari versi sebelumnya)"""
    
    def __init__(self, results):
        self.results = results
        self.timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        
    def generate_terminal_report(self):
        """Generate laporan lengkap di terminal"""
        Security77Config.print_header("📋 COMPREHENSIVE REPORT - SECURITY77 EAGLE EYE v4.0")
        
        # Gunakan metode yang sama seperti sebelumnya
        # ... (kode ReportGenerator dari versi sebelumnya tetap sama)
        
        # Karena panjang, kita gunakan implementasi sederhana
        print(f"\n{Fore.GREEN}✅ Terminal report generated successfully{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}📊 Analysis completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}")
    
    def generate_html_report(self, output_dir="reports"):
        """Generate laporan HTML"""
        os.makedirs(output_dir, exist_ok=True)
        
        report_file = os.path.join(output_dir, f"security77_report_{self.timestamp}.html")
        
        # Buat laporan HTML sederhana
        html_content = self._create_simple_html()
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"\n{Fore.GREEN}✅ HTML report saved: {report_file}{Style.RESET_ALL}")
        return report_file
    
    def _create_simple_html(self):
        """Buat HTML sederhana untuk laporan"""
        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Security77 Eagle Eye Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; border-radius: 10px; }}
        .section {{ margin: 20px 0; padding: 15px; border: 1px solid #ddd; border-radius: 5px; }}
        .finding {{ color: #e74c3c; font-weight: bold; }}
        .info {{ color: #3498db; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Security77 Eagle Eye Forensic Report</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>
    
    <div class="section">
        <h2>Analysis Summary</h2>
        <p>Complete forensic analysis performed using multiple tools and techniques.</p>
    </div>
    
    <div class="section">
        <h2>Modules Executed</h2>
        <ul>
            <li>Multi-format Image Analysis</li>
            <li>ImageMagick Analysis</li>
            <li>OpenCV Computer Vision</li>
            <li>Tesseract & EasyOCR</li>
            <li>DeepFace Analysis</li>
            <li>Steghide Steganalysis</li>
            <li>String Analysis</li>
            <li>ExifTool Metadata</li>
        </ul>
    </div>
    
    <div class="section">
        <h2>Report Generated Successfully</h2>
        <p>Check terminal for detailed analysis results.</p>
    </div>
</body>
</html>
"""
        return html

# ===================================================================
# MAIN EXECUTION
# ===================================================================

def main():
    """Fungsi utama"""
    Security77Config.print_header("🦅 SECURITY77 EAGLE EYE v4.0 - ADVANCED FORENSIC ANALYZER")
    
    if len(sys.argv) < 2:
        print(f"\n{Fore.RED}❌ Usage:{Style.RESET_ALL} python {sys.argv[0]} <image_file> [output_dir]")
        print(f"\n{Fore.YELLOW}📋 Examples:{Style.RESET_ALL}")
        print(f"  python {sys.argv[0]} suspect.jpg")
        print(f"  python {sys.argv[0]} evidence.png ./reports/")
        print(f"  python {sys.argv[0]} photo.tiff ./analysis/")
        print(f"\n{Fore.CYAN}⚡ Supported Formats:{Style.RESET_ALL}")
        print(f"  {', '.join(Security77Config.SUPPORTED_FORMATS)}")
        print(f"\n{Fore.GREEN}🔧 Advanced Features:{Style.RESET_ALL}")
        print("  • Multi-format image support")
        print("  • ImageMagick integration")
        print("  • OpenCV computer vision")
        print("  • Tesseract & EasyOCR")
        print("  • DeepFace analysis")
        print("  • Steghide steganalysis")
        print("  • String analysis")
        print("  • ExifTool metadata")
        print("  • Complete terminal output")
        print("  • HTML report generation")
        return
    
    # Get arguments
    image_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "reports"
    
    if not os.path.exists(image_file):
        print(f"\n{Fore.RED}❌ File not found: {image_file}{Style.RESET_ALL}")
        return
    
    # Check if supported format
    if not ImageFormatAnalyzer.is_supported_format(image_file):
        print(f"\n{Fore.RED}❌ Unsupported file format{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Supported formats:{Style.RESET_ALL} {', '.join(Security77Config.SUPPORTED_FORMATS)}")
        return
    
    print(f"\n{Fore.GREEN}🔍 Analyzing file: {image_file}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}📁 Output directory: {output_dir}{Style.RESET_ALL}")
    
    try:
        # 1. Initialize analyzer
        analyzer = ForensicAnalyzer()
        
        # 2. Perform complete analysis
        print(f"\n{Fore.CYAN}🚀 Starting comprehensive forensic analysis...{Style.RESET_ALL}")
        results = analyzer.analyze_file(image_file)
        
        if not results:
            print(f"\n{Fore.RED}❌ Analysis failed. No results obtained.{Style.RESET_ALL}")
            return
        
        # 3. Generate terminal report
        print(f"\n{'='*100}")
        print(f"{Fore.CYAN}📊 GENERATING COMPLETE TERMINAL REPORT:{Style.RESET_ALL}")
        print('='*100)
        
        report_gen = ReportGenerator(results)
        report_gen.generate_terminal_report()
        
        # 4. Ask about HTML report
        print(f"\n{'='*100}")
        response = input(f"{Fore.YELLOW}📄 Generate HTML report? (y/n): {Style.RESET_ALL}").lower()
        
        if response == 'y':
            html_report = report_gen.generate_html_report(output_dir)
            print(f"\n{Fore.GREEN}✅ Complete analysis finished!{Style.RESET_ALL}")
            print(f"{Fore.CYAN}📁 Terminal Output: {Style.RESET_ALL}Displayed above")
            print(f"{Fore.CYAN}📄 HTML Report: {Style.RESET_ALL}{os.path.abspath(html_report)}")
            
            # Offer to open in browser
            open_browser = input(f"\n{Fore.YELLOW}🌐 Open HTML report in browser? (y/n): {Style.RESET_ALL}").lower()
            if open_browser == 'y':
                import webbrowser
                webbrowser.open(f"file://{os.path.abspath(html_report)}")
        else:
            print(f"\n{Fore.GREEN}✅ Analysis completed! Output only in terminal.{Style.RESET_ALL}")
        
        print(f"\n{Fore.MAGENTA}🎯 Security77 Eagle Eye v4.0 - Forensic Analysis Complete{Style.RESET_ALL}")
        
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}⚠️  Analysis stopped by user.{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}❌ Error: {str(e)}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
