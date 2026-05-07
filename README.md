# 🕵️ Adli Bilişim EXIF Analizi ve Rota Takibi

CMK 134 uyumlu, yapay zeka destekli adli bilişim görsel analiz ve rota takip platformu.

## Özellikler

- 🤖 **AI Görsel İstihbarat:** OpenRouter Vision AI ile fotoğraflardan iklim, mimari, ışık ve manipülasyon analizi (EXIF olmasa bile çalışır)
- 📊 **Klasik EXIF Metadata:** Gizli meta veri analizi ve SHA-256 dijital mühür
- 🗺️ **Tekil GPS Haritası:** EXIF GPS verisini interaktif haritada gösterme
- 🔗 **Toplu Rota Takibi:** Birden fazla fotoğraftan kronolojik rota çıkarımı (Folium + CMK paneli)
- 🔬 **Adli Görsel İyileştirme:** Parlaklık/kontrast ayarı ile plaka, yüz ve obje tespiti

## Kurulum (Lokal)

```bash
pip install -r requirements.txt
streamlit run adli_osint_dashboard.py
```

Lokal çalıştırmadan önce `.streamlit/secrets.toml` dosyasına API key'inizi ekleyin:

```toml
OPENROUTER_API_KEY = "sk-or-v1-..."
```

## Canlı Demo

[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://forensic-exif-osint-dashboard.streamlit.app)

## Geliştirici

**Fatih Tunç** — Adli Bilişim Projesi
