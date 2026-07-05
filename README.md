# Antivirus.py

Basit, açık kaynaklı bir Python antivirüs tarama aracı. Belirttiğiniz dizinleri tarar ve isteğe bağlı olarak VirusTotal API'si üzerinden dosyaları otomatik kontrol eder.

## Özellikler

- Tüm dizinleri (ve alt dizinleri) tarayabilme
- VirusTotal API entegrasyonu ile otomatik dosya kontrolü (API key girildiğinde)

## Kurulum

git clone <repo-url>
cd <repo-adi>
pip install -r requirements.txt

## Kullanım

python antivirus.py --path /taranacak/dizin --api-key YOUR_VIRUSTOTAL_API_KEY

(Not: gerçek komut/parametre isimlerini kendi script'indeki argparse tanımına göre güncelle.)

VirusTotal entegrasyonu opsiyoneldir; API key verilmeden de temel dizin taraması çalışır.

## VirusTotal API Key Alma

1. virustotal.com üzerinden ücretsiz hesap oluştur.
2. Profil > API Key bölümünden kendi key'ini al.
3. Key'i yukarıdaki komutta parametre olarak ver.

## Katkıda Bulunma

Pull request'lere ve issue'lara açığım.

## Lisans

MIT License (tercih ettiğin lisansla değiştirebilirsin)

## Uyarı

Bu proje eğitim ve kişisel kullanım amaçlıdır; kritik/production ortamlarda kullanılmadan önce kapsamlı test edilmesi önerilir.
