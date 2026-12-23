# CryptoShield — Gelişmiş Kriptoloji ve Güvenlik Laboratuvarı

**Ders Projesi:** Kriptoloji (Bilgisayar Mühendisliği, 4. Sınıf)  
**Sürüm:** 1.0.0  
**Dil:** Python 3.10+ (macOS üzerinde Tk 8.6+ önerilir)

CryptoShield; klasik şifreleri, modern kimlik doğrulamalı şifrelemeyi, açık anahtarlı kriptografiyi, dijital imzaları, özet/HMAC doğrulamasını, steganografiyi, temel kriptanalizi ve performans ölçümünü bir araya getiren yerel bir masaüstü kriptoloji laboratuvarıdır.

---

## Özellikler ve Laboratuvar Modülleri

1. **Genel Bakış (Komuta Merkezi):** Oturum anahtar durumu, güvenli son işlem günlüğü, desteklenen standartlar ve hızlı erişim.
2. **AES-256-GCM Metin Laboratuvarı:** PBKDF2-HMAC-SHA256 (600.000 yineleme, rastgele tuz) ve 96-bit rastgele nonce ile kimlik doğrulamalı metin şifreleme/çözme (`CS1:` biçimi).
3. **Hibrit Dosya Şifreleme:** Dosya verisini AES-256-GCM ile şifreler, oturum anahtarını alıcının açık anahtarıyla RSA-OAEP-SHA256 üzerinden sarar ve paketi göndericinin özel anahtarıyla RSA-PSS-SHA256 ile imzalar (`CSHY2` biçimi).
4. **RSA Anahtar Yönetimi:** RSA-2048/3072/4096 anahtar çifti üretimi, yerel kimlik anahtarı ile güvenilen eş açık anahtarının ayrıştırılması, SHA-256 parmak izi doğrulaması, şifreli PKCS#8 PEM dışa/içe aktarma ve oturum kilitleme.
5. **Özet & HMAC:** Metin ve dosyalar için SHA-256 özeti; sabit zamanlı (`hmac.compare_digest`) HMAC-SHA256 üretimi ve doğrulaması.
6. **Klasik Şifreler:** Eğitim amaçlı Caesar, Atbash ve Vigenère şifreleme/çözme.
7. **Kriptanaliz:** Caesar 26 kaydırma kaba kuvvet taraması, ASCII harf frekans analizi ve Shannon entropisi hesaplaması.
8. **PNG LSB Steganografi:** RGB piksellerinin en anlamsız bitlerine UTF-8 mesaj gizleme ve çıkarma (alfa kanalı korunur).
9. **Performans Testi:** Yerel bellek içi AES-256-GCM şifreleme + çözme aktarım hızı (MiB/s) ölçümü.

---

## Kullanılan Teknolojiler

- **Python 3.10+** ve **Tkinter / ttk** (koyu lacivert/antrasit masaüstü arayüzü)
- **`cryptography`:** OpenSSL tabanlı AES-256-GCM, RSA-OAEP, RSA-PSS, PKCS#8 ve PBKDF2
- **`Pillow`:** PNG piksel ve alfa kanalı işleme
- **`PyInstaller`:** Windows `.exe` ve macOS `.app` paketleme

---

## Kurulum ve Çalıştırma (macOS)

> **Önemli Not:** Güncel macOS sürümlerinde sistemle gelen `/usr/bin/python3` (Python 3.9 / Tk 8.5) Tkinter pencerelerini boş çizmektedir. Arayüzün sorunsuz çalışması için **Python 3.11+ ve Tk 8.6+** (ör. `brew install python@3.11 python-tk@3.11` veya python.org kurulumu) kullanın.

```bash
/opt/homebrew/opt/python@3.11/bin/python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
PYTHONPATH=src python -m cryptoshield.main
```

## Windows EXE Derleme

Windows üzerinde `build_windows.bat` betiğini çalıştırabilir veya projeyi GitHub'a gönderip **Actions → Build Windows EXE** iş akışını tetikleyerek `CryptoShield-Windows-EXE` çıktısını indirebilirsiniz.

---

## Testleri Çalıştırma

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

---

## Proje Mimarisi

```text
src/cryptoshield/
├── main.py                  # Uygulama giriş noktası ve günlükleme (logging)
├── crypto/
│   ├── modern.py            # AES-256-GCM, RSA-OAEP/PSS, Hibrit CSHY2, SHA-256, HMAC
│   ├── classical.py         # Caesar, Atbash, Vigenère, frekans, Shannon entropisi
│   ├── stego.py             # PNG RGB LSB steganografi (alfa korumalı)
│   └── benchmark.py         # AES-256-GCM performans ölçümü
└── ui/
    ├── app.py               # Ana pencere, sabit sol menü ve oturum yönetimi
    ├── theme.py             # Koyu tema renk paleti ve ttk stilleri
    ├── state.py             # Kimlik/eş anahtar rolleri ve güvenli oturum durumu
    ├── widgets.py           # Kaydırılabilir sekmeler, ipuçları ve arka plan iş parçacıkları
    └── tabs/                # 9 laboratuvar sekmesinin modüler görünümleri
tests/                       # Birim, steganografi, oturum ve yerelleştirme testleri
docs/                        # Teknik rapor ve algoritma notları
```

---

## Güvenlik Notları

- AES-256-GCM her şifrelemede yeni bir rastgele 96-bit nonce kullanır ve ek kimlik doğrulamalı veri (AAD) ile bütünlüğü korur.
- Parola tabanlı AES anahtarları PBKDF2-HMAC-SHA256 (600.000 yineleme) ve 128-bit rastgele tuz ile türetilir.
- Hibrit dosya çözme işleminde, AES anahtarı açılmadan önce paketin RSA-PSS imzası, sürümü, algoritma kimliği ve Base64 alanları sıkı biçimde doğrulanır.
- Özel anahtar dışa aktarımları şifreli PKCS#8 PEM formatındadır; koruma parolasını kaybetmeyin.
- Açık anahtarların gerçekliğini doğrulamak için **Anahtar Yönetimi** sekmesindeki SHA-256 parmak izlerini güvenli bir kanaldan karşılaştırın.
- Steganografi veriyi gizler, şifrelemez; gizli içerikleri önce AES-256-GCM ile şifreleyin.
- Caesar, Atbash ve Vigenère yalnızca tarihsel eğitim araçlarıdır; gerçek verileri korumak için kullanılmamalıdır.
