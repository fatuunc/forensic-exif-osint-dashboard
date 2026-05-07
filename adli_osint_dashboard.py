import streamlit as st
import requests
import base64
import json
import exifread
import hashlib
from datetime import datetime
import math
from PIL import Image, ImageEnhance
import io
import pandas as pd
import folium
import streamlit.components.v1 as components

# ==========================================
# API KEY: Streamlit Cloud'da "Secrets" panelinden eklenir.
# Lokal için: .streamlit/secrets.toml dosyasına yaz.
# ==========================================
OPENROUTER_API_KEY = st.secrets.get("OPENROUTER_API_KEY", "")

# Uygulama Ayarları
st.set_page_config(page_title="Adli Bilişim GEOINT & AI Merkezi", page_icon="🕵️", layout="wide")

st.markdown("""
<style>
    .stApp {
        background-color: #0e1117;
        color: #00ffcc;
        font-family: 'Courier New', Courier, monospace;
    }
    h1, h2, h3 {
        color: #00ffcc;
        border-bottom: 1px solid #00ffcc;
        padding-bottom: 10px;
    }
    .report-box {
        background-color: #1a1c23;
        padding: 20px;
        border-radius: 10px;
        border-left: 5px solid #00ffcc;
        margin-top: 20px;
        color: #e2e8f0;
    }
    .stButton>button {
        background-color: #00ffcc;
        color: #000;
        font-weight: bold;
        border: none;
        border-radius: 5px;
    }
    .stButton>button:hover {
        background-color: #00ccaa;
        color: #000;
    }
    .creator-text {
        text-align: right;
        font-style: italic;
        color: #888;
        font-size: 1.1em;
        margin-top: -50px;
        margin-bottom: 30px;
        font-weight: bold;
        letter-spacing: 1px;
    }
</style>
""", unsafe_allow_html=True)

st.title("🕵️ Adli Bilişim OSINT/GEOINT Analiz Merkezi")
st.markdown("<div class='creator-text'>Hazırlayan: FATİH TUNÇ</div>", unsafe_allow_html=True)
st.markdown("Bu modül, Exif verisi olmasa bile (örn. WhatsApp'tan gönderilmiş) fotoğrafları yapay zeka ile analiz ederek **iklim, coğrafya, mimari ve zaman tahmini** yapar.")

def calculate_sha256(file_bytes):
    return hashlib.sha256(file_bytes).hexdigest()

def extract_exif(file_bytes):
    try:
        tags = exifread.process_file(io.BytesIO(file_bytes))
        extracted = {}
        for tag in tags.keys():
            if tag not in ('JPEGThumbnail', 'TIFFThumbnail', 'Filename', 'EXIF MakerNote'):
                extracted[tag] = str(tags[tag])
        return extracted, tags
    except Exception as e:
        return None, None

def convert_to_degrees(value):
    try:
        d = float(value.values[0].num) / float(value.values[0].den)
        m = float(value.values[1].num) / float(value.values[1].den)
        s = float(value.values[2].num) / float(value.values[2].den)
        return d + (m / 60.0) + (s / 3600.0)
    except Exception:
        return None

def dms_to_decimal(dms_values, ref):
    try:
        if hasattr(dms_values[0], 'num'):
            d = float(dms_values[0].num) / (float(dms_values[0].den) or 1)
            m = float(dms_values[1].num) / (float(dms_values[1].den) or 1)
            s = float(dms_values[2].num) / (float(dms_values[2].den) or 1)
        else:
            d, m, s = float(dms_values[0]), float(dms_values[1]), float(dms_values[2])
        decimal = d + (m / 60.0) + (s / 3600.0)
        if str(ref).strip().upper() in ['S', 'W']: decimal = -decimal
        return float(decimal)
    except: 
        return 0.0

def calculate_distance(coord1, coord2):
    R = 6371.0 
    lat1, lon1 = math.radians(coord1[0]), math.radians(coord1[1])
    lat2, lon2 = math.radians(coord2[0]), math.radians(coord2[1])
    dlat, dlon = lat2 - lat1, lon2 - lon1
    a = math.sin(dlat / 2)**2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2)**2
    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    return R * c

def get_gps_coordinates(tags):
    try:
        if not tags:
            return None
            
        lat = None
        lon = None

        if 'GPS GPSLatitude' in tags and 'GPS GPSLatitudeRef' in tags:
            lat = convert_to_degrees(tags['GPS GPSLatitude'])
            if tags['GPS GPSLatitudeRef'].values[0] != 'N':
                lat = -lat

        if 'GPS GPSLongitude' in tags and 'GPS GPSLongitudeRef' in tags:
            lon = convert_to_degrees(tags['GPS GPSLongitude'])
            if tags['GPS GPSLongitudeRef'].values[0] != 'E':
                lon = -lon

        if lat is not None and lon is not None:
            return lat, lon
        return None
    except Exception:
        return None

def get_full_forensic_metadata_from_bytes(file_bytes, filename):
    try:
        tags = exifread.process_file(io.BytesIO(file_bytes))
        
        if 'GPS GPSLatitude' in tags and 'GPS GPSLongitude' in tags:
            lat = dms_to_decimal(tags['GPS GPSLatitude'].values, str(tags.get('GPS GPSLatitudeRef', 'N')))
            lon = dms_to_decimal(tags['GPS GPSLongitude'].values, str(tags.get('GPS GPSLongitudeRef', 'E')))
            
            alt_tag = tags.get('GPS GPSAltitude')
            altitude = "Bilinmiyor"
            if alt_tag and hasattr(alt_tag.values[0], 'num'):
                altitude = f"{float(alt_tag.values[0].num) / (float(alt_tag.values[0].den) or 1):.1f} m"
            
            width = tags.get('EXIF ExifImageWidth', 'Bilinmiyor')
            length = tags.get('EXIF ExifImageLength', 'Bilinmiyor')
            resolution = f"{width} x {length}" if width != 'Bilinmiyor' else "Bilinmiyor"

            size_mb = len(file_bytes) / (1024*1024)

            metadata = {
                "file": filename,
                "size": f"{size_mb:.2f} MB",
                "lat": float(lat), "lon": float(lon),
                "altitude": altitude,
                "datetime": str(tags.get('EXIF DateTimeOriginal', 'Zaman Damgası Yok')),
                "make": str(tags.get('Image Make', 'Bilinmiyor')),
                "model": str(tags.get('Image Model', 'Bilinmiyor')),
                "software": str(tags.get('Image Software', 'Orijinal (Düzenleme Tespit Edilmedi)')),
                "exposure": str(tags.get('EXIF ExposureTime', 'Bilinmiyor')),
                "iso": str(tags.get('EXIF ISOSpeedRatings', 'Bilinmiyor')),
                "resolution": resolution,
                "hash": calculate_sha256(file_bytes)
            }
            
            try:
                metadata["dt_obj"] = datetime.strptime(metadata["datetime"], '%Y:%m:%d %H:%M:%S')
            except: 
                metadata["dt_obj"] = datetime.min
            
            return metadata
    except Exception as e:
        return None
    return None

def analyze_with_ai(base64_image):
    if OPENROUTER_API_KEY == "BURAYA_API_KEY_YAPISTIR" or not OPENROUTER_API_KEY:
        st.error("Lütfen kodun içine (Satır 14) OpenRouter API Key'inizi yapıştırın!")
        return None
        
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "http://localhost:8501", 
        "X-Title": "Adli Bilisim AI App" 
    }
    
    # AŞAMA 1: Vision modeli ile İngilizce analiz (modeller İngilizce'de çok daha başarılı)
    vision_system_prompt = """
    You are a senior digital forensics and OSINT/GEOINT specialist. Your task is to produce a DETAILED, PROFESSIONAL forensic intelligence report based solely on visible evidence in the image.

    For each of the 4 categories below, write a thorough, objective analysis (4-7 sentences each). Do NOT guess wildly; base every claim on observable visual evidence. If something is truly not visible, state "Not visible."

    Respond STRICTLY in this format:

    1. CLIMATE & VEGETATION:
    Identify the climate zone (temperate, tropical, arid, alpine, etc.) based on visible flora. Describe the vegetation type (deciduous, coniferous, mixed, cultivated), density, and health. Note seasonal indicators (leaf color, snow, bare branches, flowering). Assess soil type or ground cover if visible. Estimate the geographic region or hemisphere if possible.

    2. LIGHT & SHADOWS:
    Determine the approximate time of day based on shadow length, direction, and sun angle. Assess whether the sky is clear, overcast, or partially cloudy. Estimate the season based on light quality and sun elevation angle. Note the direction of the primary light source (azimuth estimation). Identify any inconsistencies in shadow direction or lighting that may indicate composite imagery.

    3. ARCHITECTURE & CULTURE:
    Describe building style, materials, and era (e.g., Soviet-era concrete, Ottoman stone, modern glass). Identify any visible signage, language on signs, or text artifacts that reveal country or region. Note vehicle makes, license plate formats, road markings, or traffic infrastructure. Assess clothing styles, crowd behavior, or cultural symbols visible. Estimate the population density and urban/rural classification of the area.

    4. MANIPULATION ANOMALIES:
    Examine all edges, shadows, and boundaries for signs of splicing or compositing. Check for inconsistent noise levels, JPEG artifacts, or blur differences between regions. Look for perspective inconsistencies (objects that do not conform to the implied vanishing points). Assess lighting consistency across all objects in the frame. Provide a final integrity verdict: AUTHENTIC / SUSPICIOUS / MANIPULATED with reasoning.
    """
    
    vision_models = [
        "qwen/qwen-2-vl-72b-instruct:free",
        "meta-llama/llama-3.2-90b-vision-instruct:free",
        "nvidia/nemotron-nano-12b-v2-vl:free"
    ]
    
    vision_error = ""
    used_vision_model = ""
    english_analysis = None
    
    for v_model in vision_models:
        vision_payload = {
            "model": v_model,
            "messages": [
                {"role": "system", "content": vision_system_prompt},
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": "Analyze this image."},
                        {"type": "image_url", "image_url": {"url": f"data:image/jpeg;base64,{base64_image}"}}
                    ]
                }
            ]
        }
        
        try:
            vision_response = requests.post("https://openrouter.ai/api/v1/chat/completions", headers=headers, json=vision_payload)
            vision_data = vision_response.json()
            
            if "choices" in vision_data and len(vision_data["choices"]) > 0:
                english_analysis = vision_data["choices"][0]["message"]["content"]
                used_vision_model = v_model
                break
            else:
                vision_error = str(vision_data.get('error', vision_data))
        except Exception as e:
            vision_error = str(e)
            continue
    
    if not english_analysis:
        return f"🔴 Görsel Analiz Hatası: Tüm modeller denendi, yanıt alınamadı. (Son Hata: {vision_error})"
    
    # AŞAMA 2: Google Translate ile kusursuz Türkçe çeviri
    try:
        from deep_translator import GoogleTranslator
        
        translated = GoogleTranslator(source='en', target='tr').translate(english_analysis)
        
        # Google Translate başlıkları farklı çevirebilir, hepsini Türkçe standart başlığa çevir
        replacements = [
            # İngilizce orijinal → Türkçe standart
            ("1. CLIMATE & VEGETATION:",           "---\n\n### 🌿 1. İklim ve Bitki Örtüsü\n"),
            ("1. İKLİM VE BİTKİ ÖRTÜSİ:",          "---\n\n### 🌿 1. İklim ve Bitki Örtüsü\n"),
            ("1. İKLİM VE BİTKİ ÖRTÜSÜ:",          "---\n\n### 🌿 1. İklim ve Bitki Örtüsü\n"),
            ("1. İKLİM VE BİTKİLER:",               "---\n\n### 🌿 1. İklim ve Bitki Örtüsü\n"),
            ("2. LIGHT & SHADOWS:",                 "\n### ☀️ 2. Işık ve Gölgeler\n"),
            ("2. IŞIK VE GÖLGELER:",                "\n### ☀️ 2. Işık ve Gölgeler\n"),
            ("2. IŞIK VE GÖLGE:",                   "\n### ☀️ 2. Işık ve Gölgeler\n"),
            ("3. ARCHITECTURE & CULTURE:",          "\n### 🏛️ 3. Mimari ve Kültürel İzler\n"),
            ("3. MİMARLIK VE KÜLTÜR:",              "\n### 🏛️ 3. Mimari ve Kültürel İzler\n"),
            ("3. MİMARİ VE KÜLTÜR:",                "\n### 🏛️ 3. Mimari ve Kültürel İzler\n"),
            ("3. MİMARİ VE KÜLTÜREL İZLER:",        "\n### 🏛️ 3. Mimari ve Kültürel İzler\n"),
            ("4. MANIPULATION ANOMALIES:",          "\n### 🔬 4. Manipülasyon Analizi\n"),
            ("4. MANİPÜLASYON ANOMALİLERİ:",        "\n### 🔬 4. Manipülasyon Analizi\n"),
            ("4. MANİPÜLASYON ANOMALIES:",          "\n### 🔬 4. Manipülasyon Analizi\n"),
            ("4. MANİPÜLASYON:",                    "\n### 🔬 4. Manipülasyon Analizi\n"),
        ]
        
        for original, replacement in replacements:
            translated = translated.replace(original, replacement)
        
        formatted_report = f"""
🟢 **Kullanılan Model:** `{used_vision_model}` | **Çeviri:** Google Translate

# 🕵️ Adli Bilişim Görsel İstihbarat Raporu

{translated}

---
*Bu rapor CMK 134 uyumlu adli bilişim standartlarına göre yapay zeka destekli olarak hazırlanmıştır.*
"""
        return formatted_report
    
    except Exception as e:
        return f"⚠️ **Kullanılan Model:** `{used_vision_model}` | Çeviri başarısız ({str(e)}), İngilizce rapor:\n\n---\n\n{english_analysis}"



# Arayüz Düzeni

col1, col2 = st.columns([1, 2])

with col1:
    st.subheader("📁 Kanıt Yükleme")
    uploaded_files = st.file_uploader("Fotoğraf(lar) seçin (JPG, PNG)", type=["jpg", "jpeg", "png", "heic"], accept_multiple_files=True)
    
    selected_file = None
    if uploaded_files:
        if len(uploaded_files) > 1:
            st.success(f"{len(uploaded_files)} adet dosya yüklendi. Sağdaki '🔗 Toplu Rota Takibi' sekmesinden rota çizebilirsiniz.")
            file_names = [f.name for f in uploaded_files]
            selected_file_name = st.selectbox("📌 Tekil İnceleme İçin Görsel Seçin:", file_names)
            selected_file = next(f for f in uploaded_files if f.name == selected_file_name)
        else:
            selected_file = uploaded_files[0]
            
        if selected_file is not None:
            file_bytes = selected_file.getvalue()
            
            # Önizleme
            try:
                image = Image.open(io.BytesIO(file_bytes))
                st.image(image, caption=f"Önizleme: {selected_file.name}", use_container_width=True)
            except:
                st.error("Görsel önizlemesi yüklenemedi.")
            
            # Bütünlük (Chain of Custody için kritik)
            file_hash = calculate_sha256(file_bytes)
            st.success(f"**Dijital Mühür (SHA-256):**\n\n`{file_hash}`")
            st.caption("Adli bilişim standartları gereği yüklenen dosyanın değişmezliği bu hash ile kanıtlanır.")

with col2:
    if uploaded_files:
        tab1, tab2, tab3, tab4, tab5 = st.tabs([
            "🤖 AI Görsel İstihbarat", 
            "📊 Klasik Metadata (EXIF)", 
            "🗺️ Tekil Harita", 
            "🔬 Adli Görsel İyileştirme",
            "🔗 Toplu Rota Takibi"
        ])
        
        if selected_file:
            # Extract EXIF tags once
            exif_data_extracted, raw_tags = extract_exif(file_bytes)
            
            with tab1:
                st.subheader("GEOINT & OSINT Çıkarımı")
                st.info("Bu işlem OpenRouter Vision AI kullanarak görselden konum, çevre ve saat tahmini yapar. Sosyal medyadan indirilmiş (EXIF'siz) görsellerde bile sonuç verir.")
                
                if st.button("🚀 Derin Yapay Zeka Analizini Başlat"):
                    with st.spinner("AI fotoğrafı inceliyor... (Ücretsiz model kullanıldığı için bu işlem 10-30 saniye sürebilir)"):
                        base64_img = base64.b64encode(file_bytes).decode("utf-8")
                        ai_report = analyze_with_ai(base64_img)
                        
                        if ai_report:
                            st.markdown('<div class="report-box">', unsafe_allow_html=True)
                            st.markdown(ai_report)
                            st.markdown('</div>', unsafe_allow_html=True)
            
            with tab2:
                st.subheader("Gizli Meta Veri Analizi")
                if exif_data_extracted:
                    st.write(f"**{len(exif_data_extracted)}** adet meta veri bulundu:")
                    st.json(exif_data_extracted)
                else:
                    st.warning("Bu görselde okunabilir EXIF meta verisi bulunamadı. (Muhtemelen WhatsApp, Telegram veya Twitter üzerinden gönderildiği için metadata temizlenmiş.)")
                    
            with tab3:
                st.subheader("🗺️ GPS Konum Analizi (Tekil)")
                st.info("Eğer fotoğrafta GPS meta verisi varsa, çekildiği konum harita üzerinde gösterilecektir.")
                
                coords = get_gps_coordinates(raw_tags)
                if coords:
                    lat, lon = coords
                    st.success(f"📍 **Konum Tespit Edildi!**\n\n**Enlem:** `{lat:.6f}` | **Boylam:** `{lon:.6f}`")
                    
                    # Haritayı gösterme
                    try:
                        df_map = pd.DataFrame({'lat': [lat], 'lon': [lon]})
                        st.map(df_map, zoom=12)
                    except Exception as e:
                        st.error(f"Harita yüklenirken hata oluştu: {str(e)}")
                    
                    # Google Maps Link
                    st.markdown(f"📍 [Konumu Google Haritalar'da Aç](https://www.google.com/maps/search/?api=1&query={lat},{lon})", unsafe_allow_html=True)
                else:
                    st.warning("Bu görselde GPS konum verisi bulunamadı. Görsel konumu gizlenmiş veya cihaz konumu kapalıyken çekilmiş olabilir.")
                    
            with tab4:
                st.subheader("🔬 Adli Görsel İyileştirme")
                st.info("Karanlık çekilmiş veya detayları zor görünen fotoğrafları aydınlatıp kontrastını artırarak plaka, yüz veya obje tespiti yapabilirsiniz.")
                
                if image is not None:
                    try:
                        enh_col1, enh_col2 = st.columns(2)
                        with enh_col1:
                            brightness = st.slider("Parlaklık (Brightness)", 0.1, 3.0, 1.0, 0.1)
                        with enh_col2:
                            contrast = st.slider("Kontrast (Contrast)", 0.1, 3.0, 1.0, 0.1)
                            
                        # İyileştirmeleri uygula
                        enhancer_brightness = ImageEnhance.Brightness(image)
                        img_bright = enhancer_brightness.enhance(brightness)
                        
                        enhancer_contrast = ImageEnhance.Contrast(img_bright)
                        img_final = enhancer_contrast.enhance(contrast)
                        
                        st.image(img_final, caption="İyileştirilmiş Görsel", use_container_width=True)
                        
                    except Exception as e:
                        st.error(f"Görsel iyileştirme sırasında hata oluştu: {str(e)}")
                        
                # Tersine Görsel Arama Linkleri
                st.markdown("### 🔍 Tersine Görsel Arama")
                st.markdown("Aşağıdaki platformlarda görseli manuel aratarak daha önce nerede paylaşıldığını bulabilirsiniz:")
                col_s1, col_s2, col_s3 = st.columns(3)
                with col_s1:
                    st.markdown("[🖼️ Google Görseller](https://images.google.com/)")
                with col_s2:
                    st.markdown("[🖼️ Yandex Görsel](https://yandex.com/images/)")
                with col_s3:
                    st.markdown("[🖼️ TinEye Arama](https://tineye.com/)")

        with tab5:
            st.subheader("🔗 Toplu Rota Takibi (Birden Fazla Dosya İçin)")
            if len(uploaded_files) < 2:
                st.info("Toplu rota analizi için en az 2 adet fotoğraf yüklemelisiniz. Soldaki yükleme ekranından çoklu seçim yapabilirsiniz.")
            else:
                st.markdown("Yüklenen fotoğrafların kronolojik sırasına göre rota analizi yapılacaktır.")
                if st.button("🗺️ Rota Analizini Başlat"):
                    with st.spinner("Tüm fotoğrafların meta verileri taranıyor ve rota oluşturuluyor..."):
                        veriler = []
                        for f in uploaded_files:
                            m_bytes = f.getvalue()
                            meta = get_full_forensic_metadata_from_bytes(m_bytes, f.name)
                            if meta:
                                veriler.append(meta)
                        
                        if len(veriler) > 1:
                            # Zaman sırasına diz
                            veriler.sort(key=lambda x: x['dt_obj'])
                            koordinatlar = [(v['lat'], v['lon']) for v in veriler]
                            
                            # Temiz ve profesyonel harita teması
                            harita = folium.Map(location=koordinatlar[0], zoom_start=15, tiles="cartodbpositron")
                            
                            # ===== ÖZEL CSS (MODERN, ŞIK, ANİMASYONLU) =====
                            css = """
                            <style>
                            @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
                            
                            /* Modern Tooltip (Mouse Hover) */
                            .modern-tooltip {
                                background-color: #ffffff !important;
                                border: none !important;
                                border-radius: 8px !important;
                                box-shadow: 0 4px 20px rgba(0, 0, 0, 0.15) !important;
                                font-family: 'Inter', sans-serif !important;
                                padding: 10px 15px !important;
                                color: #333 !important;
                                opacity: 0;
                                animation: fadeInScale 0.2s ease-out forwards;
                            }
                            
                            /* Modern Popup (Tıklama) */
                            .leaflet-popup-content-wrapper {
                                background: #ffffff !important;
                                border-radius: 12px !important;
                                box-shadow: 0 8px 30px rgba(0, 0, 0, 0.12) !important;
                                padding: 0 !important;
                            }
                            .leaflet-popup-content {
                                margin: 0 !important;
                                width: 380px !important;
                                font-family: 'Inter', sans-serif !important;
                            }
                            .leaflet-popup-tip {
                                background: #ffffff !important;
                                box-shadow: 0 8px 30px rgba(0, 0, 0, 0.12) !important;
                            }
                            
                            /* Popup İçerik Tasarımı */
                            .popup-header {
                                background: #f8f9fa;
                                padding: 15px;
                                border-top-left-radius: 12px;
                                border-top-right-radius: 12px;
                                border-bottom: 1px solid #e9ecef;
                                display: flex;
                                align-items: center;
                            }
                            .popup-body {
                                padding: 15px;
                            }
                            .data-table {
                                width: 100%;
                                border-collapse: collapse;
                                font-size: 13px;
                            }
                            .data-table td {
                                padding: 8px 0;
                                border-bottom: 1px solid #f1f3f5;
                                color: #495057;
                            }
                            .data-table td:first-child {
                                font-weight: 600;
                                color: #212529;
                                width: 40%;
                            }
                            .hash-box {
                                margin-top: 15px;
                                background: #f8f9fa;
                                border: 1px solid #e9ecef;
                                border-radius: 6px;
                                padding: 10px;
                                font-family: 'Courier New', monospace;
                                font-size: 11px;
                                color: #d63384;
                                word-break: break-all;
                            }
                            
                            /* Animasyonlar */
                            @keyframes fadeInScale {
                                0% { opacity: 0; transform: scale(0.9); }
                                100% { opacity: 1; transform: scale(1); }
                            }
                            </style>
                            """
                            harita.get_root().header.add_child(folium.Element(css))

                            total_dist = 0.0
                            for idx, veri in enumerate(veriler):
                                step_dist = 0.0
                                if idx > 0:
                                    step_dist = calculate_distance(koordinatlar[idx-1], koordinatlar[idx])
                                    total_dist += step_dist
                                
                                renk_kodu = "#10b981" if idx == 0 else "#ef4444" if idx == len(veriler)-1 else "#3b82f6"
                                ikon_renk = "green" if idx == 0 else "red" if idx == len(veriler)-1 else "blue"
                                
                                popup_html = f'''
                                <div style="width: 100%;">
                                    <div class="popup-header">
                                        <div style="width: 12px; height: 12px; border-radius: 50%; background-color: {renk_kodu}; margin-right: 10px;"></div>
                                        <h3 style="margin: 0; font-size: 16px; color: #212529; font-weight: 700;">Kanıt Dosyası #{idx+1}</h3>
                                    </div>
                                    <div class="popup-body">
                                        <table class="data-table">
                                            <tr><td>Dosya Adı</td><td>{veri['file']} ({veri['size']})</td></tr>
                                            <tr><td>Tarih / Saat</td><td>{veri['datetime']}</td></tr>
                                            <tr><td>Cihaz Modeli</td><td>{veri['make']} {veri['model']}</td></tr>
                                            <tr><td>Koordinatlar</td><td>{veri['lat']:.5f}, {veri['lon']:.5f}</td></tr>
                                            <tr><td>GPS Rakım</td><td>{veri['altitude']}</td></tr>
                                            <tr><td>Kat Edilen Mesafe</td><td><b>{step_dist:.3f} KM</b> (Önceki noktadan)</td></tr>
                                            <tr><td>Çözünürlük</td><td>{veri['resolution']}</td></tr>
                                            <tr><td>ISO / Pozlama</td><td>ISO {veri['iso']} - {veri['exposure']}s</td></tr>
                                            <tr><td>Yazılım İzi</td><td>{veri['software']}</td></tr>
                                        </table>
                                        
                                        <div style="margin-top: 15px; font-size: 12px; font-weight: 600; color: #495057;">SHA-256 Dijital Mühür (Bütünlük):</div>
                                        <div class="hash-box">{veri['hash']}</div>
                                    </div>
                                </div>
                                '''
                                
                                tooltip_html = f'''
                                <div style="text-align: left;">
                                    <div style="font-weight: 700; font-size: 14px; margin-bottom: 5px; color: {renk_kodu};">📍 Nokta #{idx+1}</div>
                                    <div style="font-size: 12px; color: #666;"><b>Dosya:</b> {veri['file']}</div>
                                    <div style="font-size: 12px; color: #666;"><b>Zaman:</b> {veri['datetime']}</div>
                                    <div style="font-size: 11px; margin-top: 6px; color: #999; font-style: italic;">Detaylı analiz için tıklayın.</div>
                                </div>
                                '''
                                
                                folium.Marker(
                                    [veri['lat'], veri['lon']], 
                                    popup=folium.Popup(popup_html, max_width=400),
                                    tooltip=folium.Tooltip(tooltip_html, class_name='modern-tooltip'),
                                    icon=folium.Icon(color=ikon_renk, icon="info-sign", prefix="glyphicon")
                                ).add_to(harita)
                            
                            folium.PolyLine(
                                koordinatlar, 
                                color="#2563eb", 
                                weight=5, 
                                opacity=0.7, 
                                dash_array='8, 10', 
                                line_cap='round'
                            ).add_to(harita)
                            
                            panel_html = f'''
                                 <div style="position: fixed; top: 20px; left: 50px; width: 320px; 
                                             background: rgba(255, 255, 255, 0.95); border: 1px solid #e2e8f0; z-index:9999; 
                                             padding: 20px; border-radius: 12px; font-family: 'Inter', sans-serif; 
                                             box-shadow: 0 10px 25px rgba(0,0,0,0.08); backdrop-filter: blur(5px);">
                                     <div style="display: flex; align-items: center; margin-bottom: 12px;">
                                         <div style="background: #2563eb; color: white; padding: 4px 8px; border-radius: 6px; font-size: 12px; font-weight: bold; margin-right: 10px;">VAKA ID</div>
                                         <span style="font-size: 13px; color: #64748b; font-weight: 600;">STREAMLIT-ADLI-01</span>
                                     </div>
                                     <h2 style="margin: 0 0 15px 0; font-size: 18px; color: #0f172a; font-weight: 800;">Adli Rota Analiz Raporu</h2>
                                     
                                     <div style="display: flex; justify-content: space-between; margin-bottom: 8px; font-size: 14px;">
                                         <span style="color: #64748b;">İncelenen Delil:</span>
                                         <span style="font-weight: 600; color: #0f172a;">{len(veriler)} Dosya</span>
                                     </div>
                                     <div style="display: flex; justify-content: space-between; margin-bottom: 15px; font-size: 14px;">
                                         <span style="color: #64748b;">Toplam Mesafe:</span>
                                         <span style="font-weight: 600; color: #0f172a;">{total_dist:.3f} KM</span>
                                     </div>
                                     
                                     <div style="background: #f0fdf4; border: 1px solid #bbf7d0; padding: 10px; border-radius: 8px; margin-bottom: 15px;">
                                         <span style="color: #166534; font-size: 12px; font-weight: 700;">✓ CMK 134 STANDARTLARINA UYGUN</span>
                                     </div>
                                 </div>
                                 '''
                            harita.get_root().html.add_child(folium.Element(panel_html))

                            st.success(f"{len(veriler)} dosyadan başarılı şekilde rota çıkarıldı! Toplam Mesafe: **{total_dist:.3f} KM**")
                            
                            # Folium haritasını Streamlit içinde göster
                            components.html(harita._repr_html_(), height=600)
                            
                            # İndirme Butonu
                            st.download_button(
                                label="📥 Raporu HTML Olarak İndir (Çevrimdışı Görüntüleme İçin)",
                                data=harita._repr_html_(),
                                file_name="ADLI_ROTA_RAPORU.html",
                                mime="text/html"
                            )
                        elif len(veriler) == 1:
                            st.warning(f"Yüklenen {len(uploaded_files)} dosyadan sadece 1 tanesinde geçerli GPS verisi bulundu. Rota çizmek için en az 2 noktaya ihtiyaç vardır.")
                        else:
                            st.error("Yüklenen dosyalarda geçerli GPS koordinat verisi bulunamadı.")
    else:
        st.info("Lütfen analize başlamak için sol taraftan bir kanıt dosyası yükleyin.")
