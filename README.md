# Cisco Config Toolkit

Cisco Packet Tracer'dan alınan `show running-config` metinlerini denetleyen ve
`devices.yaml` envanterinden Packet Tracer'a yapıştırılabilir başlangıç
komutları üreten bir Python eğitim projesi.

## Gereksinimler

- Python 3.10 veya üzeri
- Cisco Packet Tracer
- VS Code (isteğe bağlı)

GNS3, sanal makine, SSH bağlantısı veya gerçek cihaz gerekmez. Araç config
dosyalarını yerel olarak okur; cihazlara bağlanmaz.

## Kurulum

PowerShell'de proje klasörüne geçip bağımlılıkları kur:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Komutlar

YAML'dan cihaz komutlarını üret:

```powershell
python main.py generate
```

Üretilen dosyaları `generated/` klasöründe bul. Komutları Packet Tracer'da
uyguladıktan sonra her cihazda `show running-config` çalıştır; çıktıyı
`configs/R1.txt`, `configs/R2.txt`, `configs/SW1.txt` ve `configs/SW2.txt`
olarak kaydet.

Tüm config dosyalarını denetle ve HTML/JSON raporu üret:

```powershell
python main.py audit --label before
```

Düzeltmeleri Packet Tracer'da uygulayıp yeni çıktıları `configs/` içine
kaydet, sonra:

```powershell
python main.py audit --label after
python main.py compare before after
```

HTML ve JSON raporları `reports/` klasörüne yazılır. Terminal çıktısında her
kontrol `[GEÇTİ]`, `[KALDI]` veya `[DOĞRULANAMADI]` olarak gösterilir.

## Packet Tracer topolojisi

`devices.yaml`, iki router (R1/R2), iki 2960 switch (SW1/SW2) ve dört PC
için örnek yapılandırma üretir:

- SW1 VLAN 10, SW2 VLAN 20 kullanır.
- Her switch'e ikişer PC access portlarından bağlanır.
- Router-switch bağlantıları trunk; router'larda 802.1Q alt arayüzleri vardır.
- Router'lar arasındaki `10.0.12.0/30` bağlantısı üzerinde OSPF çalışır.
- Uç LAN'lar `192.168.10.0/24` ve `192.168.20.0/24` ağlarıdır.

Örnek PC adresleri:

| PC | VLAN | IP / Maske | Varsayılan ağ geçidi |
|---|---:|---|---|
| PC1 | 10 | 192.168.10.11 / 255.255.255.0 | 192.168.10.1 |
| PC2 | 10 | 192.168.10.12 / 255.255.255.0 | 192.168.10.1 |
| PC3 | 20 | 192.168.20.11 / 255.255.255.0 | 192.168.20.1 |
| PC4 | 20 | 192.168.20.12 / 255.255.255.0 | 192.168.20.1 |

`devices.yaml` içindeki arayüz adları Packet Tracer'da seçtiğin router/switch
modelleriyle aynı olmalı. Bazı modeller farklı arayüz adları gösterebilir.

## Denetimler ve kapsam

- `rules.yaml` içindeki enable secret, password encryption, VTY SSH, MOTD
  banner ve domain-name kuralları
- Varsayılan hostname kontrolü
- Envanterde kullanılmıyor işaretli arayüzlerde `shutdown` kontrolü
- Kullanılan switch access portlarında port-security kontrolü
- Birden fazla cihaz config'inde yinelenen IPv4 adresleri
- Router arayüz IP'lerinin OSPF `network`/wildcard komutlarıyla eşleşmesi
- `devices.yaml` içindeki bağlantı uçlarının aynı subnet'te olması
- Cihaz başına özet skor ve düzeltme komutlu HTML raporu

Kullanılmayan portları belirlemek için envanterdeki `used` değerleri gerekir.
Fiziksel bağlantılar ve OSPF beklenen kapsamı da `devices.yaml` içindeki
envanter ve `links` verisiyle tarif edilir. RSA anahtarı çoğunlukla
`show running-config` çıktısında görünmediğinden, bu kontrol kesin sonuç
uydurmak yerine `DOĞRULANAMADI` verir. Packet Tracer'da
`show crypto key mypubkey rsa` komutuyla ayrıca doğrula.

## Bilerek güvensiz laboratuvar ayarları

Başlangıç config'i eğitim amacıyla bilerek aşağıdaki zayıflıkları içerir:
Telnet açık, `enable secret` yok, örnek parolalar düz metin, banner yok,
password-encryption etkin değil, port-security yok ve envanterdeki
kullanılmayan switch portları kapatılmıyor. Bunları yalnızca izole Packet
Tracer laboratuvarında kullan. Gerçek ağlarda veya gerçek parolalarla
kullanma.

`service password-encryption` IOS parolaları güçlü biçimde korumaz; bu araç
komutun varlığını denetler, güvenli parola saklaması sunduğunu iddia etmez.

## Testler

```powershell
python -m unittest discover -s tests -v
```

## GitHub portföyüne hazırlık

İlk doğrulanmış sürümden sonra GitHub deposuna yükle ve sürüm etiketi oluştur:

```powershell
git init
git add .
git commit -m "Build Cisco config toolkit"
git tag -a v1.0 -m "Cisco Config Toolkit v1.0"
```
